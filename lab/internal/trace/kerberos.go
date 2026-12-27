package trace

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// This file decodes the few fields of Kerberos messages that the breaker rules
// speak of. It knows one encryption type, the one that the lab's KDC offers:
// aes256-cts-hmac-sha1-96 (RFC 3962).

// Application tags of RFC 4120 §5.10.
const (
	tagTicket  = 0x61
	tagAuth    = 0x62
	tagTktPart = 0x63
	tagASReq   = 0x6a
	tagASRep   = 0x6b
	tagTGSReq  = 0x6c
	tagTGSRep  = 0x6d
	tagAPReq   = 0x6e
	tagError   = 0x7e
)

// der splits the first element off b.
func der(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag, n, b := b[0], int(b[1]), b[2:]
	if n >= 0x80 {
		size := n & 0x7f
		if size == 0 || size > 4 || len(b) < size {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range b[:size] {
			n = n<<8 | int(c)
		}
		b = b[size:]
	}
	if n < 0 || n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[:n], b[n:], true
}

// inside returns the content of an element with this tag, or nil.
func inside(b []byte, tag byte) []byte {
	if t, c, _, ok := der(b); ok && t == tag {
		return c
	}
	return nil
}

// field returns what the context tag [n] holds in the fields of a SEQUENCE.
func field(fields []byte, n byte) []byte {
	for len(fields) > 0 {
		tag, c, rest, ok := der(fields)
		if !ok {
			return nil
		}
		if tag == 0xa0|n {
			return c
		}
		fields = rest
	}
	return nil
}

func number(b []byte) int64 {
	var n int64
	for i, c := range inside(b, 0x02) {
		if i == 0 && c >= 0x80 {
			n = -1
		}
		n = n<<8 | int64(c)
	}
	return n
}

// kdcMessage is what the lab reads in one message to or from the KDC.
type kdcMessage struct {
	kind  string // as, proof, tgs, renew, asrep, tgsrep, error, or "?"
	code  int64  // of an error
	proof []byte // the encrypted timestamp
	id    string // digest of the body with its nonce: only a message that is sent again has the same
}

func readKDCMessage(b []byte) kdcMessage {
	tag, c, _, ok := der(b)
	if !ok {
		return kdcMessage{kind: "?"}
	}
	seq := inside(c, 0x30)
	id := digest(string(field(seq, 4)))
	switch tag {
	case tagASReq:
		for list := inside(field(seq, 3), 0x30); len(list) > 0; {
			_, pa, rest, ok := der(list)
			if !ok {
				break
			}
			const encTimestamp = 2
			if number(field(pa, 1)) == encTimestamp {
				return kdcMessage{kind: "proof", proof: inside(field(pa, 2), 0x04), id: id}
			}
			list = rest
		}
		return kdcMessage{kind: "as", id: id}
	case tagTGSReq:
		options := inside(field(inside(field(seq, 4), 0x30), 0), 0x03)
		const renew = 0x02 // bit 30 of 32, behind the octet that counts unused bits
		if len(options) >= 5 && options[4]&renew != 0 {
			return kdcMessage{kind: "renew", id: id}
		}
		return kdcMessage{kind: "tgs", id: id}
	case tagASRep:
		return kdcMessage{kind: "asrep"}
	case tagTGSRep:
		return kdcMessage{kind: "tgsrep"}
	case tagError:
		return kdcMessage{kind: "error", code: number(field(seq, 6))}
	}
	return kdcMessage{kind: "?"}
}

func put(tag byte, parts ...[]byte) []byte {
	c := bytes.Join(parts, nil)
	switch n := len(c); {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, c...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, c...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, c...)
	}
}

func putInt(n int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n))
	i := 0
	for i < 7 && b[i] == 0 && b[i+1] < 0x80 {
		i++
	}
	return put(0x02, b[i:])
}

// kdcError makes a KRB-ERROR. Its text is a mark that no client may see.
func kdcError(code int64, realm, text string) []byte {
	name := put(0x30, put(0xa0, putInt(2)), put(0xa1, put(0x30, put(0x1b, []byte("krbtgt")), put(0x1b, []byte(realm)))))
	now := time.Now().UTC()
	return put(tagError, put(0x30,
		put(0xa0, putInt(5)), put(0xa1, putInt(30)),
		put(0xa4, put(0x18, []byte(now.Format("20060102150405Z")))), put(0xa5, putInt(int64(now.Nanosecond()/1000))),
		put(0xa6, putInt(code)), put(0xa9, put(0x1b, []byte(realm))), put(0xaa, name),
		put(0xab, put(0x1b, []byte(text)))))
}

// nfold is the function of RFC 3961 §5.1.
func nfold(in []byte, size int) []byte {
	total := size * len(in)
	for a, b := size, len(in); ; {
		if b == 0 {
			total /= a
			break
		}
		a, b = b, a%b
	}
	long := make([]byte, 0, total)
	bits := len(in) * 8
	for i := 0; len(long) < total; i++ {
		part := make([]byte, len(in))
		for to := range bits { // rotated to the right by 13 bits for each copy
			from := ((to-13*i)%bits + bits) % bits
			if in[from/8]&(0x80>>(from%8)) != 0 {
				part[to/8] |= 0x80 >> (to % 8)
			}
		}
		long = append(long, part...)
	}
	out := make([]byte, size)
	carry := 0
	for at := 0; at < total || carry != 0; at += size {
		for i := size - 1; i >= 0; i-- {
			carry += int(out[i])
			if at < total {
				carry += int(long[at+i])
			}
			out[i], carry = byte(carry), carry>>8
		}
	}
	return out
}

// derive is DK of RFC 3961 §5.1 for AES with 256 bits.
func derive(key, constant []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	in := constant
	if len(in) != aes.BlockSize {
		in = nfold(in, aes.BlockSize)
	}
	out := make([]byte, 32)
	block.Encrypt(out[:16], in)
	block.Encrypt(out[16:], out[:16])
	return out
}

func passwordKey(password, salt string) ([]byte, error) {
	k, err := pbkdf2.Key(sha1.New, password, []byte(salt), 4096, 32)
	if err != nil {
		return nil, err
	}
	return derive(k, []byte("kerberos")), nil
}

// open decrypts an EncryptedData and checks its integrity.
func open(key, data []byte, usage uint32) ([]byte, error) {
	seq := inside(data, 0x30)
	const aes256 = 18
	if e := number(field(seq, 0)); e != aes256 {
		return nil, fmt.Errorf("encryption type %d", e)
	}
	c := inside(field(seq, 2), 0x04)
	const macSize = 12
	if len(c) < aes.BlockSize+macSize || len(key) != 32 {
		return nil, errors.New("short ciphertext")
	}
	c, mac := c[:len(c)-macSize], c[len(c)-macSize:]
	constant := binary.BigEndian.AppendUint32(nil, usage)
	block, err := aes.NewCipher(derive(key, append(constant, 0xaa)))
	if err != nil {
		return nil, err
	}
	plain := unsteal(block, c)
	h := hmac.New(sha1.New, derive(key, append(constant, 0x55)))
	h.Write(plain)
	if !hmac.Equal(h.Sum(nil)[:macSize], mac) {
		return nil, errors.New("wrong key")
	}
	return plain[aes.BlockSize:], nil
}

// unsteal undoes CBC with ciphertext stealing, CS3, with a zero vector.
func unsteal(block cipher.Block, c []byte) []byte {
	const size = aes.BlockSize
	out := make([]byte, len(c))
	if len(c) == size {
		block.Decrypt(out, c)
		return out
	}
	tail := (len(c)-1)%size + 1
	head := len(c) - tail - size // blocks in front of the two that are swapped
	iv := make([]byte, size)
	if head > 0 {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out[:head], c[:head])
		iv = c[head-size : head]
	}
	d := make([]byte, size)
	block.Decrypt(d, c[head:head+size])
	last := c[head+size:]
	for i := range tail {
		out[head+size+i] = d[i] ^ last[i]
	}
	copy(d, last)
	block.Decrypt(out[head:head+size], d)
	for i := range size {
		out[head+i] ^= iv[i]
	}
	return out
}

// Key usages of RFC 4120 §7.5.1.
const (
	usageTimestamp     = 1
	usageTicket        = 2
	usageAuthenticator = 11
)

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

// authenticator returns the pair of ctime and cusec inside a token.
func authenticator(key []byte, header string) (string, error) {
	scheme, value, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Negotiate") {
		return "", fmt.Errorf("the scheme %q", scheme)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	// The mechanism token of RFC 4121 §4.1 has 01 00 in front of the AP-REQ.
	at := bytes.Index(raw, []byte{1, 0, tagAPReq})
	if at < 0 {
		return "", errors.New("no AP-REQ")
	}
	req := inside(inside(raw[at+2:], tagAPReq), 0x30)
	ticket := inside(inside(field(req, 3), tagTicket), 0x30)
	part, err := open(key, field(ticket, 3), usageTicket)
	if err != nil {
		return "", fmt.Errorf("the ticket: %w", err)
	}
	session := inside(field(inside(field(inside(inside(part, tagTktPart), 0x30), 1), 0x30), 1), 0x04)
	auth, err := open(session, field(req, 4), usageAuthenticator)
	if err != nil {
		return "", fmt.Errorf("the authenticator: %w", err)
	}
	seq := inside(inside(auth, tagAuth), 0x30)
	return fmt.Sprintf("%s.%06d", inside(field(seq, 5), 0x18), number(field(seq, 4))), nil
}
