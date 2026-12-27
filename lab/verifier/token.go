package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

// Token is what a token shows to the service that it is made for.
type Token struct {
	Client string // the principal that MIT GSSAPI accepted
	// CTime and CUSec are the time inside the authenticator. A server takes two
	// tokens of one client with the same pair for a replay (RFC 4120 §3.2.3).
	CTime string
	CUSec int64
	// Ticket names the service ticket. It is made from the session key, which
	// is new in each ticket, but does not give the key away.
	Ticket string
}

// ErrUnread is the error for a token that MIT GSSAPI accepted, but whose
// contents this package cannot read.
var ErrUnread = errors.New("the contents of an accepted token cannot be read")

// Inspect accepts b64 as Verify does, and reads its ticket and authenticator.
func Inspect(krb5Conf, keytab, b64 string) (Token, error) {
	client, err := Verify(krb5Conf, keytab, b64)
	if err != nil {
		return Token{}, err
	}
	t := Token{Client: client}
	if err := t.read(keytab, b64); err != nil {
		return t, fmt.Errorf("%w: %w", ErrUnread, err)
	}
	return t, nil
}

func (t *Token) read(keytab, b64 string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return err
	}
	keys, err := serviceKeys(keytab)
	if err != nil {
		return err
	}
	// The mechanism token of RFC 4121 §4.1 has 01 00 in front of the AP-REQ.
	at := bytes.Index(raw, []byte{1, 0, krb.TagAPReq})
	if at < 0 {
		return errors.New("no AP-REQ")
	}
	req := krb.Inside(krb.Inside(raw[at+2:], krb.TagAPReq), 0x30)
	ticket := krb.Inside(krb.Inside(krb.Field(req, 3), krb.TagTicket), 0x30)
	var part []byte
	for _, key := range keys {
		if part, err = krb.Open(key, krb.Field(ticket, 3), krb.UsageTicket); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("the ticket: %w", err)
	}
	part = krb.Inside(krb.Inside(part, krb.TagTktPart), 0x30)
	session := krb.Inside(krb.Field(krb.Inside(krb.Field(part, 1), 0x30), 1), 0x04)
	auth, err := krb.Open(session, krb.Field(req, 4), krb.UsageAuthenticator)
	if err != nil {
		return fmt.Errorf("the authenticator: %w", err)
	}
	auth = krb.Inside(krb.Inside(auth, krb.TagAuth), 0x30)
	t.CTime = string(krb.Inside(krb.Field(auth, 5), 0x18))
	t.CUSec = krb.Number(krb.Field(auth, 4))
	if t.CTime == "" {
		return errors.New("the authenticator has no time")
	}
	sum := sha256.Sum256(append([]byte("ticket "), session...))
	t.Ticket = hex.EncodeToString(sum[:8])
	return nil
}

// serviceKeys reads the aes256 keys of an MIT keytab, the newest last.
func serviceKeys(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 2 || b[0] != 5 || b[1] != 2 {
		return nil, errors.New("not a keytab of version 2")
	}
	var keys [][]byte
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
		if key := aes256Key(b[:size]); key != nil {
			keys = append(keys, key)
		}
		b = b[size:]
	}
	if len(keys) == 0 {
		return nil, errors.New("the keytab has no aes256 key")
	}
	return keys, nil
}

func aes256Key(entry []byte) []byte {
	number := func() int { // of two bytes, taken off the front
		if len(entry) < 2 {
			entry = nil
			return 0
		}
		n := int(binary.BigEndian.Uint16(entry))
		entry = entry[2:]
		return n
	}
	skip := func(n int) { entry = entry[min(n, len(entry)):] }
	for range number() + 1 { // the realm and the components
		skip(number())
	}
	skip(4 + 4 + 1) // name type, time, version
	const aes256 = 18
	if kind, n := number(), number(); kind == aes256 && n == 32 && len(entry) >= n {
		return bytes.Clone(entry[:n])
	}
	return nil
}
