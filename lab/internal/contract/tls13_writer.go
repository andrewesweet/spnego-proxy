package contract

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"sync"
)

// crypto/tls sends no session ticket and no key update when a script wants
// one. tls13Writer writes the records of a server by itself instead. It takes
// over after the handshake, so nothing may be written through the tls.Conn.
// The tls.Conn still reads.
type tls13Writer struct {
	raw    net.Conn
	hash   func() hash.Hash
	keyLen int
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
}

const (
	tlsHandshake       = 22
	tlsApplicationData = 23
)

// tls13Secrets collects the secret that each connection of a server writes with.
type tls13Secrets struct {
	mu     sync.Mutex
	byConn map[net.Conn]*bytes.Buffer
}

// config is conf for TLS 1.3 without tickets of its own, so that the first
// record after the handshake is the writer's.
func (s *tls13Secrets) config(conf *tls.Config) *tls.Config {
	conf = conf.Clone()
	conf.MinVersion, conf.SessionTicketsDisabled = tls.VersionTLS13, true
	outer := conf.Clone()
	outer.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		log := &bytes.Buffer{}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.byConn == nil {
			s.byConn = map[net.Conn]*bytes.Buffer{}
		}
		s.byConn[h.Conn] = log
		own := conf.Clone()
		own.KeyLogWriter = log
		return own, nil
	}
	return outer
}

// writer takes over the sending of c, whose handshake over raw is complete.
func (s *tls13Secrets) writer(c *tls.Conn, raw net.Conn) (*tls13Writer, error) {
	w := &tls13Writer{raw: raw}
	switch suite := c.ConnectionState().CipherSuite; suite {
	case tls.TLS_AES_128_GCM_SHA256:
		w.hash, w.keyLen = sha256.New, 16
	case tls.TLS_AES_256_GCM_SHA384:
		w.hash, w.keyLen = sha512.New384, 32
	default:
		return nil, notMeasured("the script cannot write records of %s", tls.CipherSuiteName(suite))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := s.byConn[raw]
	if log == nil {
		return nil, notMeasured("no secrets of this connection")
	}
	for line := range strings.Lines(log.String()) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "SERVER_TRAFFIC_SECRET_0" {
			secret, err := hex.DecodeString(f[2])
			if err != nil {
				return nil, notMeasured("key log: %w", err)
			}
			return w, w.use(secret)
		}
	}
	return nil, notMeasured("the key log has no secret of the server")
}

// expand is HKDF-Expand-Label with an empty context (RFC 8446 §7.1).
func (w *tls13Writer) expand(label string, n int) ([]byte, error) {
	label = "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(append(append(info, byte(len(label))), label...), 0)
	return hkdf.Expand(w.hash, w.secret, string(info), n)
}

func (w *tls13Writer) use(secret []byte) error {
	w.secret, w.seq = secret, 0
	key, err := w.expand("key", w.keyLen)
	if err != nil {
		return err
	}
	if w.iv, err = w.expand("iv", 12); err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	w.aead, err = cipher.NewGCM(block)
	return err
}

func (w *tls13Writer) record(kind byte, content []byte) error {
	inner := append(bytes.Clone(content), kind)
	head := []byte{tlsApplicationData, 3, 3}
	head = binary.BigEndian.AppendUint16(head, uint16(len(inner)+w.aead.Overhead()))
	nonce := bytes.Clone(w.iv)
	for i, b := range binary.BigEndian.AppendUint64(nil, w.seq) {
		nonce[4+i] ^= b
	}
	w.seq++
	_, err := w.raw.Write(w.aead.Seal(head, nonce, inner, head))
	return err
}

// Write sends one record of data.
func (w *tls13Writer) Write(p []byte) (int, error) {
	if len(p) > 1<<14 {
		return 0, fmt.Errorf("%d octets do not fit one record", len(p))
	}
	if err := w.record(tlsApplicationData, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

var _ io.Writer = (*tls13Writer)(nil)

// ticket sends a NewSessionTicket (RFC 8446 §4.6.1). No server takes it back.
func (w *tls13Writer) ticket() error {
	body := binary.BigEndian.AppendUint32(nil, 3600)  // lifetime
	body = binary.BigEndian.AppendUint32(body, 12345) // age_add
	body = append(body, 8)                            // nonce, another one each time
	body = binary.BigEndian.AppendUint64(body, w.seq)
	body = binary.BigEndian.AppendUint16(body, 32)
	body = append(body, bytes.Repeat([]byte{0xa5}, 32)...)
	body = append(body, 0, 0) // no extensions
	return w.record(tlsHandshake, append([]byte{4, 0, 0, byte(len(body))}, body...))
}

// keyUpdate sends a KeyUpdate and goes on with the next key (RFC 8446 §4.6.3).
// If asked is set, the peer has to change its own key too.
func (w *tls13Writer) keyUpdate(asked bool) error {
	message := []byte{24, 0, 0, 1, 0}
	if asked {
		message[4] = 1
	}
	if err := w.record(tlsHandshake, message); err != nil {
		return err
	}
	next, err := w.expand("traffic upd", len(w.secret))
	if err != nil {
		return err
	}
	return w.use(next)
}
