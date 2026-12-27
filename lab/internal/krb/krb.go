// Package krb has the few parts of Kerberos that the lab needs on its own: the
// DER of RFC 4120 and one encryption type, aes256-cts-hmac-sha1-96 (RFC 3962),
// which is the one that the lab's KDC offers.
package krb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
)

// Application tags of RFC 4120 §5.10.
const (
	TagTicket  = 0x61
	TagAuth    = 0x62
	TagTktPart = 0x63
	TagASReq   = 0x6a
	TagASRep   = 0x6b
	TagTGSReq  = 0x6c
	TagTGSRep  = 0x6d
	TagAPReq   = 0x6e
	TagError   = 0x7e
)

// DER splits the first element off b.
func DER(b []byte) (tag byte, content, rest []byte, ok bool) {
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

// Inside returns the content of an element with this tag, or nil.
func Inside(b []byte, tag byte) []byte {
	if t, c, _, ok := DER(b); ok && t == tag {
		return c
	}
	return nil
}

// Field returns what the context tag [n] holds in the fields of a SEQUENCE.
func Field(fields []byte, n byte) []byte {
	for len(fields) > 0 {
		tag, c, rest, ok := DER(fields)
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

// Number reads an INTEGER.
func Number(b []byte) int64 {
	var n int64
	for i, c := range Inside(b, 0x02) {
		if i == 0 && c >= 0x80 {
			n = -1
		}
		n = n<<8 | int64(c)
	}
	return n
}

// Put makes an element with this tag.
func Put(tag byte, parts ...[]byte) []byte {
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

// PutInt makes an INTEGER of a number that is not negative.
func PutInt(n int64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n))
	i := 0
	for i < 7 && b[i] == 0 && b[i+1] < 0x80 {
		i++
	}
	return Put(0x02, b[i:])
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

// PasswordKey is string-to-key of RFC 3962 §4.
func PasswordKey(password, salt string) ([]byte, error) {
	k, err := pbkdf2.Key(sha1.New, password, []byte(salt), 4096, 32)
	if err != nil {
		return nil, err
	}
	return derive(k, []byte("kerberos")), nil
}

// Open decrypts an EncryptedData and checks its integrity.
func Open(key, data []byte, usage uint32) ([]byte, error) {
	seq := Inside(data, 0x30)
	const aes256 = 18
	if e := Number(Field(seq, 0)); e != aes256 {
		return nil, fmt.Errorf("encryption type %d", e)
	}
	c := Inside(Field(seq, 2), 0x04)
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
	UsageTimestamp     = 1
	UsageTicket        = 2
	UsageASRep         = 3
	UsageTGSChecksum   = 6
	UsageTGSAuth       = 7
	UsageTGSRep        = 8
	UsageAuthenticator = 11
)

// Seal is the opposite of Open. It returns an EncryptedData.
func Seal(key, plain []byte, usage uint32) []byte {
	const macSize = 12
	text := make([]byte, aes.BlockSize, aes.BlockSize+len(plain))
	_, _ = rand.Read(text)
	text = append(text, plain...)
	constant := binary.BigEndian.AppendUint32(nil, usage)
	block, err := aes.NewCipher(derive(key, append(constant, 0xaa)))
	if err != nil {
		return nil
	}
	h := hmac.New(sha1.New, derive(key, append(constant, 0x55)))
	h.Write(text)
	c := append(steal(block, text), h.Sum(nil)[:macSize]...)
	return Put(0x30, Put(0xa0, PutInt(18)), Put(0xa2, Put(0x04, c)))
}

// steal encrypts more than one block with CBC and swaps the last two (CS3).
func steal(block cipher.Block, plain []byte) []byte {
	const size = aes.BlockSize
	full := make([]byte, (len(plain)+size-1)/size*size)
	copy(full, plain)
	cipher.NewCBCEncrypter(block, make([]byte, size)).CryptBlocks(full, full)
	if len(full) == size {
		return full
	}
	last := len(full) - size
	out := append(bytes.Clone(full[:last-size]), full[last:]...)
	return append(out, full[last-size:last]...)[:len(plain)]
}

// Checksum is the keyed one of RFC 3962, for a message of a TGS request.
func Checksum(key, data []byte, usage uint32) []byte {
	h := hmac.New(sha1.New, derive(key, append(binary.BigEndian.AppendUint32(nil, usage), 0x99)))
	h.Write(data)
	return h.Sum(nil)[:12]
}
