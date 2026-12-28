package proxy

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"sync/atomic"
	"time"
)

// This file rewrites the head of a plain message without net/http. It accepts
// only messages for which the general path (headReader, validateRequest,
// readForwardableResponse) would change nothing but the hop-by-hop fields, Via
// and Date. For everything else it reports false before a byte is consumed, and
// the general path decides. TestFastHeadsMatchGeneralPath and
// FuzzFastHeadsMatchGeneralPath hold the two together.

const crlf = "\r\n"

// byteSet holds one flag per byte value.
type byteSet [256]bool

func newByteSet(chars string) (s byteSet) {
	for c := 'a'; c <= 'z'; c++ {
		s[c], s[c-'a'+'A'] = true, true
	}
	for c := '0'; c <= '9'; c++ {
		s[c] = true
	}
	for i := 0; i < len(chars); i++ {
		s[chars[i]] = true
	}
	return s
}

func (s *byteSet) containsAll(p []byte) bool {
	for _, c := range p {
		if !s[c] {
			return false
		}
	}
	return true
}

var (
	tokenBytes = newByteSet("!#$%&'*+-.^_`|~") // RFC 9110 §5.6.2
	hostBytes  = newByteSet("-._")             // names and IPv4 addresses
	// A path and query may hold everything but controls and spaces (HTTP-19).
	targetBytes = func() (s byteSet) {
		for c := range s {
			s[c] = c > ' ' && c != 0x7f
		}
		return s
	}()
	valueBytes = func() (s byteSet) {
		for c := ' '; c < 0x7f; c++ {
			s[c] = true
		}
		s['\t'] = true
		return s
	}()
)

// headEnd returns the length of the message head at the start of p, with its
// empty line, or 0 if the head is not complete.
func headEnd(p []byte) int {
	if i := bytes.Index(p, []byte(crlf+crlf)); i >= 0 {
		return i + len(crlf+crlf)
	}
	return 0
}

// nextLine cuts the first line off p. It reports false for a line that does not
// end with CR LF or that has a CR inside.
func nextLine(p []byte) (line, rest []byte, ok bool) {
	i := bytes.IndexByte(p, '\n')
	if i < 1 || p[i-1] != '\r' {
		return nil, nil, false
	}
	return p[:i-1], p[i+1:], true
}

// allValueBytes is valueBytes.containsAll for longer texts. It looks at eight
// bytes at once and asks the table only about those with one out of the range
// from space to tilde.
func allValueBytes(p []byte) bool {
	const ones, tops = 0x0101010101010101, 0x8080808080808080
	for ; len(p) >= 8; p = p[8:] {
		w := binary.LittleEndian.Uint64(p)
		// The top bit of a byte ends up set if it was set before, if the byte is
		// DEL, or if it is below a space. A borrow from a neighbor only adds one.
		if (w|(w+ones)|(w-0x20*ones))&tops != 0 && !valueBytes.containsAll(p[:8]) {
			return false
		}
	}
	return valueBytes.containsAll(p)
}

// fieldSet has a bit for each field name that the rewriting knows.
type fieldSet uint32

const (
	fieldTE fieldSet = 1 << iota
	fieldVia
	fieldDate
	fieldHost
	fieldPragma
	fieldExpect
	fieldTrailer
	fieldUpgrade
	fieldConnection
	fieldKeepAlive
	fieldUserAgent
	fieldContentLength
	fieldProxyConnection
	fieldTransferEncoding
	fieldProxyAuthenticate
	fieldProxyAuthorization
	fieldProxyAuthenticationInfo
)

type knownField struct {
	name string
	bit  fieldSet
}

// knownFields lists the names by their length. Most names of other fields have
// a length without an entry, or differ in the first letter.
var knownFields = func() (byLength [32][]knownField) {
	for _, f := range []knownField{
		{"TE", fieldTE},
		{"Via", fieldVia},
		{"Date", fieldDate},
		{"Host", fieldHost},
		{"Pragma", fieldPragma},
		{"Expect", fieldExpect},
		{"Trailer", fieldTrailer},
		{"Upgrade", fieldUpgrade},
		{"Connection", fieldConnection},
		{"Keep-Alive", fieldKeepAlive},
		{"User-Agent", fieldUserAgent},
		{"Content-Length", fieldContentLength},
		{"Proxy-Connection", fieldProxyConnection},
		{"Transfer-Encoding", fieldTransferEncoding},
		{"Proxy-Authenticate", fieldProxyAuthenticate},
		{"Proxy-Authorization", fieldProxyAuthorization},
		{"Proxy-Authentication-Info", fieldProxyAuthenticationInfo},
	} {
		byLength[len(f.name)] = append(byLength[len(f.name)], f)
	}
	return byLength
}()

// fieldBit returns the bit of a name, or 0 for one that is not known.
func fieldBit(name []byte) fieldSet {
	if len(name) >= len(knownFields) {
		return 0
	}
	for i := range knownFields[len(name)] {
		if f := &knownFields[len(name)][i]; equalFold(name, f.name) {
			return f.bit
		}
	}
	return 0
}

// fieldRules says what happens to the known fields of a message. The others are
// forwarded.
type fieldRules struct {
	drop   fieldSet
	refuse fieldSet // the general path handles a message that has one
	once   fieldSet // and one that has two of these
}

const hopByHop = fieldTE | fieldUpgrade | fieldConnection | fieldKeepAlive | fieldProxyConnection

var (
	// net/http derives Cache-Control from Pragma, and forwards only the first
	// User-Agent.
	requestRules = fieldRules{
		drop:   hopByHop | fieldHost | fieldProxyAuthorization,
		refuse: fieldPragma | fieldExpect | fieldTrailer | fieldTransferEncoding,
		once:   fieldHost | fieldUserAgent | fieldContentLength,
	}
	responseRules = fieldRules{
		drop:   hopByHop | fieldProxyAuthenticate | fieldProxyAuthenticationInfo,
		refuse: fieldPragma | fieldTrailer | fieldTransferEncoding,
		once:   fieldContentLength,
	}
)

// appendFields appends the field lines at the start of p, up to the empty line,
// as the rules want them. It returns the known fields that it met and the value
// of Content-Length. It reports false if the message needs a closer look.
//
// Most lines go out as they came in, so they are copied together.
func (r *fieldRules) appendFields(dst, p []byte, pseudonym string) (out []byte, seen fieldSet, bodyLen int64, ok bool) {
	out = dst
	run := 0 // the start of the lines that are not copied yet
	for at := 0; ; {
		line, _, ok := nextLine(p[at:])
		if !ok {
			return dst, 0, 0, false
		}
		next := at + len(line) + len(crlf)
		if len(line) == 0 {
			return append(out, p[run:at]...), seen, bodyLen, true
		}
		n := 0
		for n < len(line) && tokenBytes[line[n]] {
			n++
		}
		if n == 0 || n == len(line) || line[n] != ':' || !allValueBytes(line[n+1:]) {
			return dst, 0, 0, false
		}
		name, value := line[:n], line[n+1:]
		// Exactly one space before the value, and none behind it.
		tidy := len(value) > 1 && value[0] == ' ' && !isBlank(value[1]) && !isBlank(value[len(value)-1])
		if tidy {
			value = value[1:]
		} else {
			value = bytes.Trim(value, " \t")
		}
		drop := false
		if bit := fieldBit(name); bit != 0 {
			if bit&r.refuse != 0 || bit&r.once&seen != 0 {
				return dst, 0, 0, false
			}
			seen |= bit
			drop = bit&r.drop != 0
			switch bit {
			case fieldContentLength:
				if bodyLen, ok = parseLength(value); !ok {
					return dst, 0, 0, false
				}
			case fieldHost:
				if r.drop&fieldHost != 0 && !isPlainAuthority(value) {
					return dst, 0, 0, false
				}
			case fieldUserAgent:
				if r.once&fieldUserAgent != 0 && len(value) == 0 {
					return dst, 0, 0, false
				}
			case fieldConnection, fieldProxyConnection:
				// Proxy-Connection means nothing in a response.
				if !equalFold(value, "keep-alive") && (bit == fieldConnection || r == &requestRules) {
					return dst, 0, 0, false
				}
			case fieldVia:
				drop = len(value) == 0
				if r == &requestRules && bytes.Contains(value, []byte(pseudonym)) {
					return dst, 0, 0, false
				}
			}
		}
		if drop || !tidy {
			out = append(out, p[run:at]...)
			run = next
			if !drop {
				out = appendField(out, name, value)
			}
		}
		at = next
	}
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func appendField(dst, name, value []byte) []byte {
	dst = append(dst, name...)
	dst = append(dst, ": "...)
	dst = append(dst, value...)
	return append(dst, crlf...)
}

func appendVia(dst []byte, pseudonym string) []byte {
	dst = append(dst, "Via: 1.1 "...)
	dst = append(dst, pseudonym...)
	return append(dst, crlf...)
}

// parseLength reads the value of a Content-Length field.
func parseLength(value []byte) (int64, bool) {
	if len(value) == 0 || len(value) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// appendFastRequest appends the head to forward for the request head to dst.
// host is the authority of the target, a part of head. It reports false if the
// general path has to handle the request; dst is then unchanged.
func appendFastRequest(dst, head []byte, pseudonym string) (out, host []byte, bodyLen int64, ok bool) {
	if len(head) > maxRequestHead {
		return dst, nil, 0, false
	}
	line, rest, ok := nextLine(head)
	if !ok {
		return dst, nil, 0, false
	}
	method, target, _ := bytes.Cut(line, []byte(" "))
	target, isHTTP11 := bytes.CutSuffix(target, []byte(" HTTP/1.1"))
	mayHaveBody, isConnect := false, false
	switch string(method) {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		mayHaveBody = true
	case http.MethodConnect:
		isConnect = true
	default:
		return dst, nil, 0, false
	}
	authority := target
	if !isConnect {
		rest, hasScheme := bytes.CutPrefix(target, []byte("http://"))
		slash := bytes.IndexByte(rest, '/')
		if !hasScheme || slash < 1 || !targetBytes.containsAll(rest[slash:]) {
			return dst, nil, 0, false
		}
		authority = rest[:slash]
	}
	name, port, hasPort := bytes.Cut(authority, []byte(":"))
	if !isHTTP11 || len(name) == 0 || !hostBytes.containsAll(name) || isConnect && !hasPort {
		return dst, nil, 0, false
	}
	if hasPort {
		if n, valid := parseLength(port); !valid || n > 65535 || isConnect && n == 0 {
			return dst, nil, 0, false
		}
	}

	out = append(dst, line...)
	out = append(out, crlf+"Host: "...)
	out = append(out, authority...)
	out = append(out, crlf...)
	out, seen, bodyLen, ok := requestRules.appendFields(out, rest, pseudonym)
	if !ok || seen&fieldHost == 0 || mayHaveBody != (seen&fieldContentLength != 0) {
		return dst, nil, 0, false
	}
	return append(appendVia(out, pseudonym), crlf...), authority, bodyLen, true
}

// isPlainAuthority reports whether p is a host name or IPv4 address with an
// optional port.
func isPlainAuthority(p []byte) bool {
	name, port, _ := bytes.Cut(p, []byte(":"))
	if !hostBytes.containsAll(name) {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// appendFastResponse appends the head to forward for the response head to dst,
// without its empty line, and returns the length of the body. It reports false
// if the general path has to handle the response; dst is then unchanged.
func appendFastResponse(dst, head []byte, pseudonym string) (out []byte, bodyLen int64, ok bool) {
	line, rest, ok := nextLine(head)
	const version = "HTTP/1.1 "
	if !ok || len(line) < len(version)+4 || string(line[:len(version)]) != version || line[len(version)+3] != ' ' ||
		!valueBytes.containsAll(line) {
		return dst, 0, false
	}
	status, ok := parseLength(line[len(version) : len(version)+3])
	switch {
	case !ok, status < 200, status > 599, status == http.StatusNoContent, status == http.StatusNotModified,
		status == http.StatusProxyAuthRequired:
		return dst, 0, false
	}
	out = append(dst, line...)
	out = append(out, crlf...)
	out, seen, bodyLen, ok := responseRules.appendFields(out, rest, pseudonym)
	if !ok || seen&fieldContentLength == 0 {
		return dst, 0, false
	}
	out = appendVia(out, pseudonym)
	if seen&fieldDate == 0 {
		out = appendDate(out)
	}
	return out, bodyLen, true
}

// dateLine is a Date field for one second.
type dateLine struct {
	second int64
	line   []byte
}

var lastDate atomic.Pointer[dateLine]

// appendDate appends a Date field. Its text is made once for each second.
func appendDate(dst []byte) []byte {
	now := time.Now()
	d := lastDate.Load()
	if d == nil || d.second != now.Unix() {
		line := append(now.UTC().AppendFormat([]byte("Date: "), http.TimeFormat), crlf...)
		d = &dateLine{now.Unix(), line}
		lastDate.Store(d)
	}
	return append(dst, d.line...)
}

// appendFastConnectReply appends the answer to the client for the upstream
// proxy's answer to a CONNECT to dst. It reports false if the general path has
// to handle the answer; dst is then unchanged.
func appendFastConnectReply(dst, head []byte, pseudonym string) (out []byte, ok bool) {
	line, rest, ok := nextLine(head)
	if !ok || !bytes.HasPrefix(line, []byte("HTTP/1.1 200 ")) || !valueBytes.containsAll(line) {
		return dst, false
	}
	// A response with fields needs the general hop-by-hop filter.
	if !bytes.Equal(rest, []byte(crlf)) {
		return dst, false
	}
	out = appendDate(append(dst, "HTTP/1.1 200 OK"+crlf...))
	return append(appendVia(out, pseudonym), crlf...), true
}

// equalFold reports whether p is s in any case. s and p hold ASCII only.
func equalFold(p []byte, s string) bool {
	if len(p) != len(s) {
		return false
	}
	for i, c := range p {
		if c != s[i] && (c|0x20 != s[i]|0x20 || c|0x20 < 'a' || c|0x20 > 'z') {
			return false
		}
	}
	return true
}
