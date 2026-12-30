package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Use the configured servers first. gokrb5's fallback SRV lookup has
// no context, so perform that lookup within the same budget as the dial.
func (p *Gokrb5TokenProvider) kdcs(ctx context.Context, realm string) (int, map[int]string, error) {
	cfg := *p.cfg
	cfg.LibDefaults.DNSLookupKDC = false
	n, addrs, err := cfg.GetKDCs(realm, true)
	if n > 0 || !p.cfg.LibDefaults.DNSLookupKDC {
		return n, addrs, err
	}
	resolver := p.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	// LookupSRV sorts by priority and randomises by weight within it.
	_, servers, err := resolver.LookupSRV(ctx, "kerberos", "tcp", realm)
	if err != nil {
		return 0, nil, err
	}
	if len(servers) == 0 {
		return 0, nil, errors.New("no KDC available")
	}
	for i, srv := range servers {
		if srv.Target == "." {
			return 0, nil, errors.New("realm has no Kerberos service")
		}
		addrs[i+1] = net.JoinHostPort(srv.Target, strconv.Itoa(int(srv.Port)))
	}
	return len(servers), addrs, nil
}

// gokrb5's client transport can retry an authenticated AS request without
// consulting the account guard. Use its message creation and verification
// with a single TCP send and a shared deadline for the entire attempt.
func (p *Gokrb5TokenProvider) roundTrip(ctx context.Context, a *ticketAttempt, realm string, req interface{ Marshal() ([]byte, error) }, proof bool) ([]byte, error) {
	wire, err := req.Marshal()
	if err != nil {
		return nil, err
	}
	n, addrs, err := p.kdcs(ctx, realm)
	if err != nil {
		return nil, err
	}
	addresses := make([]string, n)
	for i := range addresses {
		addresses[i] = addrs[i+1]
	}
	return p.sendKDC(ctx, a, realm, addresses, wire, proof)
}

func (p *Gokrb5TokenProvider) sendKDC(ctx context.Context, a *ticketAttempt, realm string, addresses []string, wire []byte, proof bool) ([]byte, error) {
	if a.lastRealm == realm {
		for i, addr := range addresses {
			if addr == a.lastKDC {
				addresses[0], addresses[i] = addr, addresses[0]
				break
			}
		}
	}
	last := errors.New("no KDC available")
	for i, addr := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		serverCtx := ctx
		cancel := func() {}
		if i < len(addresses)-1 {
			serverCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		reply, err := exchangeTCP(serverCtx, a, addr, wire, proof)
		cancel()
		var problem messages.KRBError
		if err == nil || errors.As(err, &problem) {
			a.lastRealm, a.lastKDC = realm, addr
			return reply, err
		}
		// Once a proof might have reached a KDC it cannot be retried.
		if proof && a.proof {
			return nil, err
		}
		last = err
	}
	return nil, last
}

func exchangeTCP(ctx context.Context, a *ticketAttempt, addr string, wire []byte, proof bool) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(wire) > maxKDCMessage {
		return nil, errors.New("oversized KDC request")
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(wire))) //nolint:gosec // limited to 16 MiB above
	written, err := conn.Write(append(buf, wire...))
	if written > 0 {
		a.sent = true
		a.proof = a.proof || proof
	}
	if err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(buf)
	if size == 0 || size > maxKDCMessage {
		return nil, errors.New("invalid KDC reply size")
	}
	reply := make([]byte, size)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var problem messages.KRBError
	if problem.Unmarshal(reply) == nil {
		problem.EText = "" // never log server-supplied text
		return nil, problem
	}
	return reply, nil
}

func (p *Gokrb5TokenProvider) serviceRealm(spn types.PrincipalName) string {
	// The parser folds mapping keys to lower case. Preserve the SPN itself.
	host := spn.NameString[len(spn.NameString)-1]
	return p.cfg.ResolveRealm(strings.ToLower(host))
}

// A recent login can satisfy gokrb5's clock check even if the new
// ticket starts outside the tolerance. Only an omitted start inherits
// the authentication time. Skew never extends the end of a ticket.
func (p *Gokrb5TokenProvider) checkGrant(part messages.EncKDCRepPart, now time.Time) error {
	start := part.StartTime
	if start.IsZero() {
		start = part.AuthTime
	}
	if now.Sub(start).Abs() > p.cfg.LibDefaults.Clockskew {
		return errors.New("ticket start exceeds configured clockskew")
	}
	if !now.Before(part.EndTime) {
		return errors.New("expired ticket")
	}
	// Such a key would fail every use until the ticket ends. A refused grant
	// is a counted failure and replaces nothing that we hold (BREAKER-8).
	if size := sessionKeySizes[part.Key.KeyType]; size == 0 || len(part.Key.KeyValue) != size {
		return errUnusableKey
	}
	return nil
}

const maxKDCMessage = 1 << 24

var errUnusableKey = errors.New("ticket has an unusable session key")

// sessionKeySizes holds the key lengths in octets of the types that gokrb5
// supports. It accepts an RC4 key of any length, and the length that it gives
// for aes256-cts-hmac-sha384-192 is not that of a session key.
var sessionKeySizes = map[int32]int{
	etypeID.DES3_CBC_SHA1_KD:           24,
	etypeID.AES128_CTS_HMAC_SHA1_96:    16,
	etypeID.AES256_CTS_HMAC_SHA1_96:    32,
	etypeID.AES128_CTS_HMAC_SHA256_128: 16,
	etypeID.AES256_CTS_HMAC_SHA384_192: 32,
	etypeID.RC4_HMAC:                   16,
}

var errKDCReply = errors.New("invalid Kerberos reply")

// A library panic must follow the same settlement path as a rejected
// reply. Never log a panic value, which may contain private input.
func recoverKDCReply(err *error) {
	if recover() != nil {
		*err = errKDCReply
	}
}

func (p *Gokrb5TokenProvider) exchange(ctx context.Context, a *ticketAttempt) (err error) {
	defer recoverKDCReply(&err)
	if a.tgt.due(p.now()) || a.tgt.doubt {
		if !a.spent && !a.password.barsLogin() {
			if err := p.login(ctx, a); err != nil {
				var problem messages.KRBError
				if !a.tgt.usable(p.now()) || (!errors.As(err, &problem) && !a.password.barsLogin()) {
					return err
				}
			}
		}
	}
	if !a.tgt.usable(p.now()) {
		return errors.New("no usable TGT")
	}
	cl := client.NewWithPassword(p.user, p.realm, "", p.cfg, p.settings...)
	defer cl.Destroy()
	spn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, p.spn)
	tgt, realm := a.tgt, p.realm
	targetRealm := p.serviceRealm(spn)
	for range 6 {
		want := spn
		if targetRealm != "" && targetRealm != realm {
			want = types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", targetRealm}}
		}
		req, err := messages.NewTGSReq(cl.Credentials.CName(), realm, p.cfg, tgt.ticket, tgt.part.Key, want, false)
		if err != nil {
			return err
		}
		wire, err := p.roundTrip(ctx, a, realm, &req, false)
		if err != nil {
			var problem messages.KRBError
			if tgt == a.tgt && errors.As(err, &problem) {
				switch problem.ErrorCode {
				case errorcode.KDC_ERR_TGT_REVOKED, errorcode.KRB_AP_ERR_TKT_EXPIRED:
					a.tgt = nil
				case errorcode.KRB_AP_ERR_BAD_INTEGRITY, errorcode.KRB_AP_ERR_BADKEYVER:
					a.tgt.doubt = true
				}
			}
			return err
		}
		var rep messages.TGSRep
		if err := rep.Unmarshal(wire); err != nil {
			return err
		}
		if err := rep.DecryptEncPart(tgt.part.Key); err != nil {
			return err
		}
		if ok, err := rep.Verify(p.cfg, req); !ok {
			return err
		}
		ticket := heldTicket{ticket: rep.Ticket, part: rep.DecryptedEncPart}
		if err := p.checkGrant(ticket.part, p.now()); err != nil {
			return err
		}
		names := rep.Ticket.SName.NameString
		if len(names) == 2 && names[0] == "krbtgt" && !rep.Ticket.SName.Equal(spn) {
			if want.Equal(spn) {
				targetRealm = ""
			}
			tgt, realm = &ticket, names[1]
			continue
		}
		mint, err := newTokenMint(cl, rep.Ticket, ticket.part.Key)
		if err != nil {
			return errUnusableKey
		}
		a.service = &serviceTicket{heldTicket: ticket, mint: mint}
		return nil
	}
	return errors.New("too many service referrals")
}

func (p *Gokrb5TokenProvider) login(ctx context.Context, a *ticketAttempt) error {
	cfg := *p.cfg
	cfg.LibDefaults.RenewLifetime = 0
	name := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, p.user)
	req, err := messages.NewASReqForTGT(p.realm, &cfg, name)
	if err != nil {
		return err
	}
	types.UnsetFlag(&req.ReqBody.KDCOptions, flags.Renewable)
	types.UnsetFlag(&req.ReqBody.KDCOptions, flags.RenewableOK)
	req.ReqBody.RTime = time.Time{}
	realm := p.realm
	wire, err := p.roundTrip(ctx, a, realm, &req, false)
	for range 5 {
		var referral messages.KRBError
		if !errors.As(err, &referral) || referral.ErrorCode != errorcode.KDC_ERR_WRONG_REALM || referral.CRealm == "" {
			break
		}
		realm = referral.CRealm
		wire, err = p.roundTrip(ctx, a, realm, &req, false)
	}
	if a.sent && a.tgt != nil {
		a.tgt.doubt = false
	}
	var challenge messages.KRBError
	if err != nil && (!errors.As(err, &challenge) || challenge.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED) {
		return err
	}

	pass, _ := p.passwordFor(ctx, a)
	if a.password.barsLogin() || a.spent || ctx.Err() != nil {
		clear(pass)
		return errors.New("password login unavailable")
	}
	// gokrb5 takes a string, which Go cannot reliably erase.
	cl := client.NewWithPassword(p.user, p.realm, string(pass), p.cfg, p.settings...)
	clear(pass)
	defer cl.Destroy()
	var key types.EncryptionKey
	defer func() { clear(key.KeyValue) }()
	if err != nil {
		if key, err = addPreauth(cl, &req, &challenge); err != nil {
			return err
		}
		wire, err = p.roundTrip(ctx, a, realm, &req, true)
		if err != nil {
			if isPasswordRejection(err) {
				a.password = passwordRejectedNow
			}
			return err
		}
	}
	var rep messages.ASRep
	if err := rep.Unmarshal(wire); err != nil {
		return err
	}
	ok, err := rep.Verify(p.cfg, replyCredentials(&rep, key, cl.Credentials), req)
	// Verify populates the decrypted reply before checking the KDC clock.
	// A reply bound to this login confirms the proof even if local policy
	// rejects the ticket. A missing or unrelated reply still costs a proof.
	part := rep.DecryptedEncPart
	if a.proof && !part.AuthTime.IsZero() && part.Nonce == req.ReqBody.Nonce {
		a.password = passwordAccepted
	}
	if !ok {
		return err
	}
	if err := p.checkGrant(part, p.now()); err != nil {
		return err
	}
	a.tgt = &heldTicket{ticket: rep.Ticket, part: part}
	return nil
}

func addPreauth(cl *client.Client, req *messages.ASReq, challenge *messages.KRBError) (key types.EncryptionKey, err error) {
	var hints types.PADataSequence
	if err := hints.Unmarshal(challenge.EData); err != nil {
		return key, err
	}
	var id int32
	for _, hint := range hints {
		switch hint.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := hint.GetETypeInfo2()
			if err != nil {
				return key, err
			}
			if len(info) > 0 {
				id = info[0].EType
			}
		case patype.PA_ETYPE_INFO:
			info, err := hint.GetETypeInfo()
			if err != nil {
				return key, err
			}
			if len(info) > 0 && id == 0 {
				id = info[0].EType
			}
		}
	}
	if !slices.Contains(req.ReqBody.EType, id) {
		return key, errors.New("KDC requested a type outside default_tkt_enctypes")
	}
	et, err := crypto.GetEtype(id)
	if err != nil {
		return key, err
	}
	key, kvno, err := cl.Key(et, 0, challenge)
	if err != nil {
		return key, err
	}
	// Key reads the hints again and can select a different type.
	if !slices.Contains(req.ReqBody.EType, key.KeyType) {
		return key, errors.New("proof type outside default_tkt_enctypes")
	}
	ts, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return key, err
	}
	encrypted, err := crypto.GetEncryptedData(ts, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, kvno)
	if err != nil {
		return key, err
	}
	value, err := encrypted.Marshal()
	if err != nil {
		return key, err
	}
	req.PAData = append(req.PAData, types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: value})
	return key, nil
}

// replyCredentials gives gokrb5 the key of the proof, if it opens the reply too.
// To open the reply is what counts, whatever salt the reply names. From the
// password gokrb5 would derive a key again, as the reply describes it.
func replyCredentials(rep *messages.ASRep, key types.EncryptionKey, password *credentials.Credentials) *credentials.Credentials {
	if len(key.KeyValue) == 0 || key.KeyType != rep.EncPart.EType {
		return password
	}
	if _, err := crypto.DecryptEncPart(rep.EncPart, key, keyusage.AS_REP_ENCPART); err != nil {
		return password
	}
	kt := keytab.New()
	kt.Entries = slices.Grow(kt.Entries, 1)[:1]
	entry := &kt.Entries[0]
	entry.Principal.Realm, entry.Principal.Components = rep.CRealm, rep.CName.NameString
	entry.Key, entry.KVNO, entry.Timestamp = key, uint32(rep.EncPart.KVNO), time.Unix(1, 0) //nolint:gosec // gokrb5 compares it in this form
	return credentials.NewFromPrincipalName(rep.CName, rep.CRealm).WithKeytab(kt)
}
