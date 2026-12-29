package proxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/common"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// tokenMint makes SPNEGO tokens for one service ticket. Two tokens for the same
// ticket differ only in the authenticator, which holds the time and a random
// number. gokrb5 derives the keys and encodes the whole structure by reflection
// for each token; tokenMint keeps the keys and every part that stays the same.
// It is not safe for concurrent use.
type tokenMint struct {
	// library makes the tokens instead if the session key has another
	// encryption type than those of RFC 3962. It is nil otherwise.
	library *spnego.KRB5Token
	key     types.EncryptionKey

	block cipher.Block
	mac   hash.Hash

	// Encoded fields, taken from a token that gokrb5 made.
	authenticator []byte // Authenticator fields 0 to 3
	request       []byte // AP-REQ fields 0 to 3, with the ticket
	encrypted     []byte // EncryptedData fields 0 and 1
	krb5OID       []byte
	spnegoOID     []byte

	plain []byte // scratch space
}

// macLength is the length of the truncated HMAC of RFC 3962.
const macLength = 12

var errTokenShape = errors.New("unexpected token structure")

// newTokenMint returns an error if the session key cannot make a token.
func newTokenMint(cl *client.Client, ticket messages.Ticket, key types.EncryptionKey) (*tokenMint, error) {
	sample, err := spnego.NewKRB5TokenAPREQ(cl, ticket, key, []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}, nil)
	if err != nil {
		return nil, err
	}
	if err := sample.APReq.DecryptAuthenticator(key); err != nil {
		return nil, err
	}
	if key.KeyType == etypeID.AES128_CTS_HMAC_SHA1_96 || key.KeyType == etypeID.AES256_CTS_HMAC_SHA1_96 {
		m := &tokenMint{}
		if m.deriveKeys(key) == nil && m.copyStructure(sample) == nil {
			return m, nil
		}
	}
	return &tokenMint{library: &sample, key: key}, nil
}

// libraryToken makes a token with gokrb5 from the sample token.
func (m *tokenMint) libraryToken(now time.Time, microsecond int) (string, error) {
	var random [4]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	auth := m.library.APReq.Authenticator
	auth.CTime, auth.Cusec = now.UTC().Truncate(time.Second), microsecond
	auth.SeqNumber = int64(binary.BigEndian.Uint32(random[:]) & 0x3fffffff)
	mech := *m.library
	var err error
	if mech.APReq, err = messages.NewAPReq(mech.APReq.Ticket, m.key, auth); err != nil {
		return "", err
	}
	mechBytes, err := mech.Marshal()
	if err != nil {
		return "", err
	}
	token := spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{
		MechTypes: []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}, MechTokenBytes: mechBytes,
	}}
	b, err := token.Marshal()
	return base64.StdEncoding.EncodeToString(b), err
}

func (m *tokenMint) deriveKeys(key types.EncryptionKey) error {
	e, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return err
	}
	encryption, err := e.DeriveKey(key.KeyValue, common.GetUsageKe(keyusage.AP_REQ_AUTHENTICATOR))
	if err != nil {
		return err
	}
	integrity, err := e.DeriveKey(key.KeyValue, common.GetUsageKi(keyusage.AP_REQ_AUTHENTICATOR))
	if err != nil {
		return err
	}
	m.block, err = aes.NewCipher(encryption)
	m.mac = hmac.New(e.GetHashFunc(), integrity)
	return err
}

// copyStructure keeps the unchanging fields of a token made by gokrb5.
func (m *tokenMint) copyStructure(token spnego.KRB5Token) error {
	authenticator, err := token.APReq.Authenticator.Marshal()
	if err != nil {
		return err
	}
	if m.authenticator, _, err = fieldsBefore(authenticator, 4); err != nil {
		return err
	}
	request, err := token.APReq.Marshal()
	if err != nil {
		return err
	}
	fields, last, err := fieldsBefore(request, 4)
	if err != nil {
		return err
	}
	m.request = fields
	if m.encrypted, _, err = fieldsBefore(last, 2); err != nil {
		return err
	}
	if m.krb5OID, err = asn1.Marshal(gssapi.OIDKRB5.OID()); err != nil {
		return err
	}
	m.spnegoOID, err = asn1.Marshal(gssapi.OIDSPNEGO.OID())
	return err
}

// fieldsBefore returns the encoded fields of a sequence up to the field with the
// given context tag, and that field. der is the sequence inside one explicit tag.
func fieldsBefore(der []byte, tag int) (fields, field []byte, err error) {
	var outer, sequence, value asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, nil, err
	}
	if _, err := asn1.Unmarshal(outer.Bytes, &sequence); err != nil {
		return nil, nil, err
	}
	for rest := sequence.Bytes; len(rest) > 0; {
		start := len(sequence.Bytes) - len(rest)
		if rest, err = asn1.Unmarshal(rest, &value); err != nil {
			return nil, nil, err
		}
		if value.Class == asn1.ClassContextSpecific && value.Tag == tag {
			return sequence.Bytes[:start], value.FullBytes, nil
		}
	}
	return nil, nil, errTokenShape
}

// Tags of the DER encoding.
const (
	derInteger         = 0x02
	derOctetString     = 0x04
	derGeneralizedTime = 0x18
	derSequence        = 0x30
	derApplication     = 0x60 // constructed; add the number
	derContext         = 0xa0 // constructed; add the number
)

// derWriter writes DER from the end to the start, because a value's length comes
// before it.
type derWriter struct {
	buf   []byte
	start int
}

func (w *derWriter) put(p ...byte) {
	w.start -= len(p)
	copy(w.buf[w.start:], p)
}

// wrap writes the tag and length of a value that ends at end and starts at the
// current position.
func (w *derWriter) wrap(end int, tags ...byte) {
	for _, tag := range tags {
		switch n := end - w.start; {
		case n < 0x80:
			w.put(tag, byte(n))
		case n < 0x100:
			w.put(tag, 0x81, byte(n))
		case n < 0x10000:
			w.put(tag, 0x82, byte(n>>8), byte(n))
		default:
			w.put(tag, 0x83, byte(n>>16), byte(n>>8), byte(n))
		}
	}
}

// putInteger writes a number that is not negative.
func (w *derWriter) putInteger(v uint32, tag byte) {
	end := w.start
	for {
		w.put(byte(v))
		if v < 0x80 {
			break
		}
		v >>= 8
	}
	w.wrap(end, derInteger, tag)
}

// token returns a new token in base64. Its authenticator has the second of now
// and the given microseconds.
func (m *tokenMint) token(now time.Time, microsecond int) (string, error) {
	if m.library != nil {
		return m.libraryToken(now, microsecond)
	}
	var random [aes.BlockSize + 4]byte // the confounder and the sequence number
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	now = now.UTC()
	const variableFields = 64
	const headers = 128
	size := aes.BlockSize + len(m.authenticator) + variableFields + headers
	if cap(m.plain) < size {
		m.plain = make([]byte, size)
	}
	w := derWriter{buf: m.plain[:size], start: size}
	w.putInteger(binary.BigEndian.Uint32(random[aes.BlockSize:])&0x3fffffff, derContext+7)
	end := w.start
	w.start -= len("20060102150405Z")
	now.AppendFormat(w.buf[w.start:w.start], "20060102150405Z")
	w.wrap(end, derGeneralizedTime, derContext+5)
	w.putInteger(uint32(microsecond), derContext+4) //nolint:gosec // less than 1,000,000
	w.put(m.authenticator...)
	w.wrap(size, derSequence, derApplication+2)
	w.put(random[:aes.BlockSize]...)
	plain := w.buf[w.start:]

	size = len(m.request) + len(m.encrypted) + len(plain) + macLength + headers
	w = derWriter{buf: make([]byte, size), start: size}
	m.mac.Reset()
	_, _ = m.mac.Write(plain)
	var sum [64]byte
	w.put(m.mac.Sum(sum[:0])[:macLength]...)
	w.start -= len(plain)
	encryptCTS(m.block, w.buf[w.start:w.start+len(plain)], plain)
	w.wrap(size, derOctetString, derContext+2)
	w.put(m.encrypted...)
	w.wrap(size, derSequence, derContext+4)
	w.put(m.request...)
	w.wrap(size, derSequence, derApplication+14)
	w.put(0x01, 0x00) // token identifier of an AP-REQ (RFC 4121 §4.1)
	w.put(m.krb5OID...)
	w.wrap(size, derApplication, derOctetString, derContext+2)
	end = w.start
	w.put(m.krb5OID...)
	w.wrap(end, derSequence, derContext)
	w.wrap(size, derSequence, derContext)
	w.put(m.spnegoOID...)
	w.wrap(size, derApplication)
	return base64.StdEncoding.EncodeToString(w.buf[w.start:]), nil
}

// encryptCTS encrypts plain, which is longer than one block, into dst with AES
// in CBC mode with ciphertext stealing and a zero initial vector (RFC 3962 §5).
func encryptCTS(block cipher.Block, dst, plain []byte) {
	const size = aes.BlockSize
	var iv, last [size]byte
	tail := (len(plain) - 1) / size * size // where the last block, whole or not, starts
	mode := cipher.NewCBCEncrypter(block, iv[:])
	mode.CryptBlocks(dst[:tail], plain[:tail])
	copy(last[:], plain[tail:])
	mode.CryptBlocks(last[:], last[:])
	copy(dst[tail:], dst[tail-size:tail])
	copy(dst[tail-size:tail], last[:])
}
