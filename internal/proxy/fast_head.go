package proxy

import (
	"bytes"
	"net/http"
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
	// Bytes of a path and query that net/url leaves as they are. A percent sign
	// is not among them, because its escape would have to be checked.
	targetBytes = newByteSet("-._~!$&'()*+,;=:@/?")
	valueBytes  = func() (s byteSet) {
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

// cutField splits a field line into its name and its value without the
// surrounding whitespace. It reports false for a name or value that needs a
// closer look.
func cutField(line []byte) (name, value []byte, ok bool) {
	i := bytes.IndexByte(line, ':')
	if i < 1 || !tokenBytes.containsAll(line[:i]) || !valueBytes.containsAll(line[i+1:]) {
		return nil, nil, false
	}
	return line[:i], bytes.Trim(line[i+1:], " \t"), true
}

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
	hosts, agents, lengths := 0, 0, 0
	for {
		if line, rest, ok = nextLine(rest); !ok {
			return dst, nil, 0, false
		}
		if len(line) == 0 {
			break
		}
		name, value, ok := cutField(line)
		if !ok {
			return dst, nil, 0, false
		}
		switch len(name) {
		case len("TE"), len("Via"), len("Host"), len("Pragma"), len("Trailer"), len("Connection"), len("Content-Length"),
			len("Proxy-Connection"), len("Transfer-Encoding"), len("Proxy-Authorization"):
			switch {
			case equalFold(name, "Host"):
				if hosts++; !isPlainAuthority(value) {
					return dst, nil, 0, false
				}
				continue
			case equalFold(name, "User-Agent"): // net/http forwards the first line only
				if agents++; agents > 1 || len(value) == 0 {
					return dst, nil, 0, false
				}
			case equalFold(name, "Content-Length"):
				if bodyLen, ok = parseLength(value); !ok || !mayHaveBody {
					return dst, nil, 0, false
				}
				if lengths++; lengths > 1 {
					return dst, nil, 0, false
				}
			case equalFold(name, "Connection"), equalFold(name, "Proxy-Connection"):
				if !equalFold(value, "keep-alive") {
					return dst, nil, 0, false
				}
				continue
			case equalFold(name, "Keep-Alive"), equalFold(name, "TE"), equalFold(name, "Upgrade"), equalFold(name, "Proxy-Authorization"):
				continue
			case equalFold(name, "Via") && len(value) == 0:
				continue
			case equalFold(name, "Via") && bytes.Contains(value, []byte(pseudonym)),
				equalFold(name, "Trailer"), equalFold(name, "Transfer-Encoding"), equalFold(name, "Expect"),
				equalFold(name, "Pragma"): // net/http derives Cache-Control from it
				return dst, nil, 0, false
			}
		}
		out = appendField(out, name, value)
	}
	if hosts != 1 || mayHaveBody && lengths != 1 {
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
	lengths, hasDate := 0, false
	for {
		if line, rest, ok = nextLine(rest); !ok {
			return dst, 0, false
		}
		if len(line) == 0 {
			break
		}
		name, value, ok := cutField(line)
		if !ok {
			return dst, 0, false
		}
		switch len(name) {
		case len("TE"), len("Via"), len("Date"), len("Pragma"), len("Trailer"), len("Connection"), len("Content-Length"),
			len("Proxy-Connection"), len("Transfer-Encoding"), len("Proxy-Authenticate"), len("Proxy-Authentication-Info"):
			switch {
			case equalFold(name, "Via") && len(value) == 0:
				continue
			case equalFold(name, "Date"):
				hasDate = true
			case equalFold(name, "Content-Length"):
				if bodyLen, ok = parseLength(value); !ok {
					return dst, 0, false
				}
				lengths++
			case equalFold(name, "Connection"):
				if !equalFold(value, "keep-alive") {
					return dst, 0, false
				}
				continue
			case equalFold(name, "Keep-Alive"), equalFold(name, "TE"), equalFold(name, "Upgrade"),
				equalFold(name, "Proxy-Connection"), equalFold(name, "Proxy-Authenticate"), equalFold(name, "Proxy-Authentication-Info"):
				continue
			case equalFold(name, "Trailer"), equalFold(name, "Transfer-Encoding"),
				equalFold(name, "Pragma"): // net/http derives Cache-Control from it
				return dst, 0, false
			}
		}
		out = appendField(out, name, value)
	}
	if lengths != 1 {
		return dst, 0, false
	}
	out = appendVia(out, pseudonym)
	if !hasDate {
		out = append(out, "Date: "...)
		out = time.Now().UTC().AppendFormat(out, http.TimeFormat)
		out = append(out, crlf...)
	}
	return out, bodyLen, true
}

// appendFastConnectReply appends the answer to the client for the upstream
// proxy's answer to a CONNECT to dst. It reports false if the general path has
// to handle the answer; dst is then unchanged.
func appendFastConnectReply(dst, head []byte, pseudonym string) (out []byte, ok bool) {
	line, rest, ok := nextLine(head)
	if !ok || !bytes.HasPrefix(line, []byte("HTTP/1.1 200 ")) || !valueBytes.containsAll(line) {
		return dst, false
	}
	for {
		if line, rest, ok = nextLine(rest); !ok {
			return dst, false
		}
		if len(line) == 0 {
			out = append(dst, "HTTP/1.1 200 OK"+crlf...)
			return append(appendVia(out, pseudonym), crlf...), true
		}
		name, _, ok := cutField(line)
		if !ok || equalFold(name, "Via") || equalFold(name, "Trailer") || equalFold(name, "Content-Length") ||
			equalFold(name, "Transfer-Encoding") {
			return dst, false
		}
	}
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
