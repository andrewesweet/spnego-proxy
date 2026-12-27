package trace

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

// This file decodes the few fields of Kerberos messages that the breaker rules
// speak of.

// kdcMessage is what the lab reads in one message to or from the KDC.
type kdcMessage struct {
	kind  string // as, proof, tgs, renew, asrep, tgsrep, error, or "?"
	code  int64  // of an error
	proof []byte // the encrypted timestamp
	id    string // digest of the body with its nonce: only a message that is sent again has the same

	ticket string // digest of the ticket that it presents or grants
	part   []byte // the encrypted part with the times: of a login the client's, of a TGS answer the ticket's
}

// ticketName is the digest of the encrypted part of a Ticket.
func ticketName(ticket []byte) (name string, part []byte) {
	part = krb.Field(krb.Inside(krb.Inside(ticket, krb.TagTicket), 0x30), 3)
	if part == nil {
		return "", nil
	}
	return digest(string(part)), part
}

// grant is what the lab reads about a ticket that the KDC has granted.
type grant struct {
	start, end time.Time
	renewable  bool
}

// readGrant decrypts the times of a ticket: with the key of the user for a TGT
// from a login, with that of the service for a service ticket.
func readGrant(key, part []byte) (grant, error) {
	usage, tags := uint32(krb.UsageTicket), []byte{krb.TagTktPart}
	flags, auth, start, end := byte(0), byte(5), byte(6), byte(7)
	plain, err := krb.Open(key, part, usage)
	if err != nil {
		if plain, err = krb.Open(key, part, krb.UsageASRep); err != nil {
			return grant{}, err
		}
		flags, tags = 4, []byte{0x79, 0x7a} // RFC 4120 §5.4.2 lets a KDC use either
	}
	for _, tag := range tags {
		seq := krb.Inside(krb.Inside(plain, tag), 0x30)
		if seq == nil {
			continue
		}
		at := func(n byte) time.Time {
			t, _ := time.Parse("20060102150405Z", string(krb.Inside(krb.Field(seq, n), 0x18)))
			return t
		}
		g := grant{start: at(start), end: at(end)}
		if g.start.IsZero() {
			g.start = at(auth)
		}
		bits := krb.Inside(krb.Field(seq, flags), 0x03)
		g.renewable = len(bits) > 2 && bits[2]&0x80 != 0 // bit 8, behind the octet that counts unused bits
		if g.start.IsZero() || !g.end.After(g.start) {
			return grant{}, errors.New("a ticket without times")
		}
		return g, nil
	}
	return grant{}, errors.New("no times of a ticket")
}

func readKDCMessage(b []byte) kdcMessage {
	tag, c, _, ok := krb.DER(b)
	if !ok {
		return kdcMessage{kind: "?"}
	}
	seq := krb.Inside(c, 0x30)
	id := digest(string(krb.Field(seq, 4)))
	switch tag {
	case krb.TagASReq:
		for list := krb.Inside(krb.Field(seq, 3), 0x30); len(list) > 0; {
			_, pa, rest, ok := krb.DER(list)
			if !ok {
				break
			}
			const encTimestamp = 2
			if krb.Number(krb.Field(pa, 1)) == encTimestamp {
				return kdcMessage{kind: "proof", proof: krb.Inside(krb.Field(pa, 2), 0x04), id: id}
			}
			list = rest
		}
		return kdcMessage{kind: "as", id: id}
	case krb.TagTGSReq:
		ticket := ""
		for list := krb.Inside(krb.Field(seq, 3), 0x30); len(list) > 0; {
			_, pa, rest, ok := krb.DER(list)
			if !ok {
				break
			}
			const tgsReq = 1
			if krb.Number(krb.Field(pa, 1)) == tgsReq {
				ap := krb.Inside(krb.Inside(krb.Inside(krb.Field(pa, 2), 0x04), krb.TagAPReq), 0x30)
				ticket, _ = ticketName(krb.Field(ap, 3))
			}
			list = rest
		}
		options := krb.Inside(krb.Field(krb.Inside(krb.Field(seq, 4), 0x30), 0), 0x03)
		const renew = 0x02 // bit 30 of 32, behind the octet that counts unused bits
		if len(options) >= 5 && options[4]&renew != 0 {
			return kdcMessage{kind: "renew", id: id, ticket: ticket}
		}
		return kdcMessage{kind: "tgs", id: id, ticket: ticket}
	case krb.TagASRep:
		name, _ := ticketName(krb.Field(seq, 5))
		return kdcMessage{kind: "asrep", ticket: name, part: krb.Field(seq, 6)}
	case krb.TagTGSRep:
		name, part := ticketName(krb.Field(seq, 5))
		return kdcMessage{kind: "tgsrep", ticket: name, part: part}
	case krb.TagError:
		return kdcMessage{kind: "error", code: krb.Number(krb.Field(seq, 6))}
	}
	return kdcMessage{kind: "?"}
}

// kdcError makes a KRB-ERROR. Its text is a mark that no client may see.
func kdcError(code int64, realm, text string) []byte {
	name := krb.Put(0x30, krb.Put(0xa0, krb.PutInt(2)), krb.Put(0xa1, krb.Put(0x30, krb.Put(0x1b, []byte("krbtgt")), krb.Put(0x1b, []byte(realm)))))
	now := time.Now().UTC()
	return krb.Put(krb.TagError, krb.Put(0x30,
		krb.Put(0xa0, krb.PutInt(5)), krb.Put(0xa1, krb.PutInt(30)),
		krb.Put(0xa4, krb.Put(0x18, []byte(now.Format("20060102150405Z")))), krb.Put(0xa5, krb.PutInt(int64(now.Nanosecond()/1000))),
		krb.Put(0xa6, krb.PutInt(code)), krb.Put(0xa9, krb.Put(0x1b, []byte(realm))), krb.Put(0xaa, name),
		krb.Put(0xab, krb.Put(0x1b, []byte(text)))))
}

// serviceKey reads the key of the upstream proxy from an MIT keytab.
func serviceKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 2 || b[0] != 5 || b[1] != 2 {
		return nil, errors.New("not a keytab of version 2")
	}
	for b = b[2:]; len(b) >= 4; {
		size := int(int32(binary.BigEndian.Uint32(b)))
		b = b[4:]
		if size < 0 { // a hole
			b = b[min(-size, len(b)):]
			continue
		}
		if size > len(b) {
			break
		}
		e := b[:size]
		b = b[size:]
		skip := func(n int) {
			e = e[min(n, len(e)):]
		}
		if len(e) < 2 {
			continue
		}
		parts := int(binary.BigEndian.Uint16(e)) + 1 // the realm and the components
		skip(2)
		for range parts {
			if len(e) < 2 {
				break
			}
			skip(2 + int(binary.BigEndian.Uint16(e)))
		}
		skip(4 + 4 + 1) // name type, time, version
		if len(e) < 4 {
			continue
		}
		kind, n := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
		if kind == 18 && n == 32 && len(e) >= 4+n {
			return bytes.Clone(e[4 : 4+n]), nil
		}
	}
	return nil, errors.New("the keytab has no aes256 key")
}

func negotiateToken(header string) ([]byte, error) {
	scheme, value, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Negotiate") {
		return nil, fmt.Errorf("the scheme %q", scheme)
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(value))
}

// authenticator returns the pair of ctime and cusec inside a token, and the
// name of its ticket.
func authenticator(key []byte, header string) (pair, ticket string, err error) {
	raw, err := negotiateToken(header)
	if err != nil {
		return "", "", err
	}
	// The mechanism token of RFC 4121 §4.1 has 01 00 in front of the AP-REQ.
	at := bytes.Index(raw, []byte{1, 0, krb.TagAPReq})
	if at < 0 {
		return "", "", errors.New("no AP-REQ")
	}
	req := krb.Inside(krb.Inside(raw[at+2:], krb.TagAPReq), 0x30)
	ticket, sealed := ticketName(krb.Field(req, 3))
	part, err := krb.Open(key, sealed, krb.UsageTicket)
	if err != nil {
		return "", "", fmt.Errorf("the ticket: %w", err)
	}
	session := krb.Inside(krb.Field(krb.Inside(krb.Field(krb.Inside(krb.Inside(part, krb.TagTktPart), 0x30), 1), 0x30), 1), 0x04)
	auth, err := krb.Open(session, krb.Field(req, 4), krb.UsageAuthenticator)
	if err != nil {
		return "", "", fmt.Errorf("the authenticator: %w", err)
	}
	seq := krb.Inside(krb.Inside(auth, krb.TagAuth), 0x30)
	return fmt.Sprintf("%s.%06d", krb.Inside(krb.Field(seq, 5), 0x18), krb.Number(krb.Field(seq, 4))), ticket, nil
}
