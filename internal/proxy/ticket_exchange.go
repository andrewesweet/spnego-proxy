package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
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
	_, servers, err := net.DefaultResolver.LookupSRV(ctx, "kerberos", "tcp", realm)
	if err != nil {
		return 0, nil, err
	}
	for i, srv := range servers {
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
	var conn net.Conn
	var d net.Dialer
	for i := 1; i <= n; i++ {
		conn, err = d.DialContext(ctx, "tcp", addrs[i])
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("no KDC available")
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
	if len(wire) > 1<<24 {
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
	if size == 0 || size > 1<<24 {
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

func (p *Gokrb5TokenProvider) exchange(ctx context.Context, a *ticketAttempt) error {
	if a.tgt.due(time.Now()) || a.tgt.doubt {
		if !a.spent && !a.missing && !a.marked {
			if err := p.login(ctx, a); err != nil {
				var problem messages.KRBError
				if !a.tgt.usable(time.Now()) || (!errors.As(err, &problem) && !a.missing && !a.marked) {
					return err
				}
			}
		}
	}
	if !a.tgt.usable(time.Now()) {
		return errors.New("no usable TGT")
	}
	cl := client.NewWithPassword(p.user, p.realm, "", p.cfg, p.settings...)
	defer cl.Destroy()
	spn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, p.spn)
	tgt, realm := a.tgt, p.realm
	for range 6 {
		req, err := messages.NewTGSReq(cl.Credentials.CName(), realm, p.cfg, tgt.ticket, tgt.part.Key, spn, false)
		if err != nil {
			return err
		}
		wire, err := p.roundTrip(ctx, a, realm, &req, false)
		if err != nil {
			var problem messages.KRBError
			if tgt == a.tgt && errors.As(err, &problem) {
				switch problem.ErrorCode {
				case 20, 32:
					a.tgt = nil
				case 31, 44:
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
		if !ticket.usable(time.Now()) {
			return errors.New("expired ticket")
		}
		names := rep.Ticket.SName.NameString
		if len(names) == 2 && names[0] == "krbtgt" && !rep.Ticket.SName.Equal(spn) {
			tgt, realm = &ticket, names[1]
			continue
		}
		a.service = &serviceTicket{heldTicket: ticket, mint: newTokenMint(cl, rep.Ticket, ticket.part.Key)}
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
	// We replace the TGT on demand, never from a renewal timer.
	types.UnsetFlag(&req.ReqBody.KDCOptions, flags.Renewable)
	types.UnsetFlag(&req.ReqBody.KDCOptions, flags.RenewableOK)
	req.ReqBody.RTime = time.Time{}
	wire, err := p.roundTrip(ctx, a, p.realm, &req, false)
	if a.sent && a.tgt != nil {
		a.tgt.doubt = false
	}
	var challenge messages.KRBError
	if err != nil && (!errors.As(err, &challenge) || challenge.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED) {
		return err
	}

	// The file may have changed since admission. Only this value may be
	// marked by the result, even if the file changes again before the reply.
	p.mu.Lock()
	pass := p.passwordFor(a)
	p.mu.Unlock()
	if a.missing || a.marked || a.spent || ctx.Err() != nil {
		clear(pass)
		return errors.New("password login unavailable")
	}
	cl := client.NewWithPassword(p.user, p.realm, string(pass), p.cfg, p.settings...)
	clear(pass)
	defer cl.Destroy()
	if err != nil {
		if err := addPreauth(cl, &req, &challenge); err != nil {
			return err
		}
		wire, err = p.roundTrip(ctx, a, p.realm, &req, true)
		if err != nil {
			a.rejected = isPasswordRejection(err)
			return err
		}
	}
	var rep messages.ASRep
	if err := rep.Unmarshal(wire); err != nil {
		return err
	}
	if ok, err := rep.Verify(p.cfg, cl.Credentials, req); !ok {
		return err
	}
	a.accepted = a.proof
	a.tgt = &heldTicket{ticket: rep.Ticket, part: rep.DecryptedEncPart}
	return nil
}

// addPreauth answers a KDC challenge using gokrb5's encrypted timestamp.
func addPreauth(cl *client.Client, req *messages.ASReq, challenge *messages.KRBError) error {
	var hints types.PADataSequence
	if err := hints.Unmarshal(challenge.EData); err != nil {
		return err
	}
	var id int32
	for _, hint := range hints {
		switch hint.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := hint.GetETypeInfo2()
			if err != nil {
				return err
			}
			if len(info) > 0 {
				id = info[0].EType
			}
		case patype.PA_ETYPE_INFO:
			info, err := hint.GetETypeInfo()
			if err != nil {
				return err
			}
			if len(info) > 0 && id == 0 {
				id = info[0].EType
			}
		}
	}
	et, err := crypto.GetEtype(id)
	if err != nil {
		return err
	}
	key, kvno, err := cl.Key(et, 0, challenge)
	if err != nil {
		return err
	}
	ts, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return err
	}
	encrypted, err := crypto.GetEncryptedData(ts, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, kvno)
	if err != nil {
		return err
	}
	value, err := encrypted.Marshal()
	if err != nil {
		return err
	}
	req.PAData = append(req.PAData, types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: value})
	return nil
}
