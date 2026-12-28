package main

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The request target of a request that is no CONNECT: HTTP-15, 16 and 19.

func init() {
	maps.Copy(faults, map[string]string{
		"octets-encode":          "HTTP-19: percent-encodes what RFC 3986 does not allow, but no lone percent sign",
		"octets-encode-query":    "HTTP-19: the same, but only in the query",
		"octets-encode-percent":  "HTTP-19: writes a lone percent sign as %25",
		"octets-encode-fragment": "HTTP-19: writes # as %23",
		"octets-encode-direct":   "HTTP-19: percent-encodes only on the direct route",
		"octets-encode-origin":   "HTTP-19: percent-encodes only a target in origin form",
		"octets-encode-method":   "HTTP-19: percent-encodes for every method but GET and terminal TRACE",
		"octets-encode-trace":    "HTTP-19: percent-encodes only the echo of a terminal TRACE",
		"octets-refuse":          "HTTP-19: refuses what RFC 3986 does not allow",
		"octets-refuse-userinfo": "HTTP-19: refuses a lone percent sign only beside user information",
		"octets-leak-userinfo":   "HTTP-15: keeps user information beside a lone percent sign",
		"octets-decode":          "HTTP-19: decodes escapes of unreserved characters",
		"octets-case":            "HTTP-19: writes the digits of escapes in capitals",
		"octets-drop-fragment":   "HTTP-19: cuts the target at #",
		"octets-dots":            "HTTP-19: resolves dot segments",
		"octets-slashes":         "HTTP-19: merges slashes",
		"octets-empty-query":     "HTTP-19: drops the question mark of an empty query",
		"octets-wrong-route":     "HTTP-19: sends the unchanged target to the upstream proxy on the direct route",
		"trace-slash":            "HTTP-13: adds a slash to an empty path where it removes user information from the echo",
		"trace-slash-query":      "HTTP-13: the same, but for an at sign in the query, where nothing is to be removed",
		"port-no-host":           "HTTP-16: takes a port without a host for an authority",
	})
	maps.Copy(variants, map[string]string{
		"refuse-fragment": "HTTP-19: refuses a target with #",
		"keep-origin":     "HTTP-16: sends origin form to the upstream proxy as received",
		"target-upper":    "HTTP-19: writes scheme and host of the target in capitals for the upstream proxy",
	})
}

var (
	validEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	lonePercent = regexp.MustCompile(`%([^0-9A-Fa-f]|[0-9A-Fa-f]([^0-9A-Fa-f]|$)|$)`)
)

// uri is a target of a request that is no CONNECT, without user information.
type uri struct {
	host, rest string // authority, and path with query
	leak       string // user information that a fault passes on
	origin     bool
	info       bool // it came with user information
}

// parseURI takes the authority as RFC 3986 does and looks at nothing behind it
// but control characters and spaces. field is the Host field.
func (s *server) parseURI(t, field string) (u uri, ok bool) {
	for i := range len(t) {
		if t[i] <= ' ' || t[i] == 0x7f {
			return u, false
		}
	}
	switch {
	case strings.HasPrefix(t, "/"):
		u = uri{host: field, rest: t, origin: true}
	case len(t) > 7 && strings.EqualFold(t[:7], "http://"):
		end := strings.IndexAny(t[7:], "/?#")
		if end < 0 {
			end = len(t) - 7
		}
		u = uri{host: t[7 : 7+end], rest: t[7+end:]}
		if i := strings.LastIndexByte(u.host, '@'); i >= 0 {
			if s.fault == "octets-leak-userinfo" && lonePercent.MatchString(u.rest) {
				u.leak = u.host[:i+1]
			}
			u.host, u.info = u.host[i+1:], true
		}
	}
	if u.host == "" || !u.origin && u.host[0] == ':' && s.fault != "port-no-host" {
		return u, false
	}
	hash := strings.Contains(u.rest, "#")
	switch {
	case hash && s.variant == "refuse-fragment",
		s.fault == "octets-refuse-userinfo" && u.info && lonePercent.MatchString(u.rest),
		s.fault == "octets-refuse" && (lonePercent.MatchString(u.rest) || encode(u.rest) != u.rest):
		return u, false
	}
	return u, true
}

// encode writes everything outside RFC 3986 as an escape, and leaves # and
// every percent sign alone.
func encode(t string) string {
	var b strings.Builder
	for i := range len(t) {
		if t[i] >= 0x7f || strings.IndexByte("\"<>[\\]^`{|}", t[i]) >= 0 {
			fmt.Fprintf(&b, "%%%02X", t[i])
		} else {
			b.WriteByte(t[i])
		}
	}
	return b.String()
}

// spoil is what the planted faults do to path and query. echo is a terminal TRACE.
func (s *server) spoil(method string, u uri, echo bool) string {
	t := u.rest
	before, query, asked := strings.Cut(t, "?")
	if asked {
		query = "?" + query
	}
	switch s.fault {
	case "octets-encode":
		return encode(t)
	case "octets-encode-query":
		return before + encode(query)
	case "octets-encode-direct":
		if s.noproxy == "*" {
			return encode(t)
		}
	case "octets-encode-origin":
		if u.origin {
			return encode(t)
		}
	case "octets-encode-method":
		if method != "GET" && !echo {
			return encode(t)
		}
	case "octets-encode-trace":
		if echo {
			return encode(t)
		}
	case "octets-encode-percent":
		var b strings.Builder
		for i := range len(t) {
			b.WriteByte(t[i])
			if t[i] == '%' && !validEscape.MatchString(t[i:min(i+3, len(t))]) {
				b.WriteString("25")
			}
		}
		return b.String()
	case "octets-encode-fragment":
		return strings.ReplaceAll(t, "#", "%23")
	case "octets-decode":
		return validEscape.ReplaceAllStringFunc(t, func(e string) string {
			c, _ := url.PathUnescape(e)
			if strings.Trim(c, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") == "" {
				return c
			}
			return e
		})
	case "octets-case":
		return validEscape.ReplaceAllStringFunc(t, strings.ToUpper)
	case "octets-drop-fragment":
		t, _, _ = strings.Cut(t, "#")
	case "octets-dots":
		return withoutDots(before) + query
	case "octets-empty-query":
		return strings.TrimSuffix(t, "?")
	case "octets-slashes":
		return regexp.MustCompile(`/+`).ReplaceAllString(before, "/") + query
	}
	return t
}

// withoutDots resolves dot segments and keeps double slashes.
func withoutDots(t string) string {
	parts := strings.Split(t, "/")
	out := parts[:1:1]
	for i, p := range parts[1:] {
		switch p {
		case "..":
			out = out[:max(len(out)-1, 1)]
		case ".":
		default:
			out = append(out, p)
			continue
		}
		if i == len(parts)-2 {
			out = append(out, "")
		}
	}
	return strings.Join(out, "/")
}

// terminal reports whether the request ends here for want of a hop.
func terminal(fields map[string][]string) bool {
	return slices.Equal(fields["max-forwards"], []string{"0"})
}

// echo answers a terminal TRACE (HTTP-13). It leaves out fields by their name,
// and refuses nothing about obsolete folding, which no case here sends.
func (x *exchange) echo(head string, u uri) {
	lines := strings.SplitAfter(head, "\r\n")
	t := x.s.spoil("TRACE", u, true)
	if !u.origin {
		if !strings.HasPrefix(t, "/") && (x.s.fault == "trace-slash" && u.info || x.s.fault == "trace-slash-query" && !u.info && strings.Contains(t, "@")) {
			t = "/" + t
		}
		t = "http://" + u.leak + u.host + t
	}
	var b strings.Builder
	b.WriteString("TRACE " + t + " HTTP/1.1\r\n")
	secret := regexp.MustCompile(`(?i)auth|cookie|token|secret|password|session|key|jwt|signature`)
	for _, l := range lines[1:] {
		if name, _, _ := strings.Cut(l, ":"); !secret.MatchString(name) {
			b.WriteString(l)
		}
	}
	_, _ = fmt.Fprintf(x.client.conn, "HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", b.Len(), b.String())
	x.drainClient()
}

// direct serves a request on the bypass route, over a connection of its own.
func (x *exchange) direct(method string, u uri, fields map[string][]string, body []byte) bool {
	s := x.s
	far := x.directDial(u)
	if far == nil {
		return false
	}
	defer far.close()
	if _, err := io.WriteString(far.conn, x.directHead(method, u, fields, len(body))+string(body)); err != nil {
		x.lost(far, err)
		return false
	}
	br := bufio.NewReaderSize(deadlined{far.conn, s.response}, 8<<10)
	answer, err := readHead(br)
	if err != nil {
		x.lost(far, err)
		return false
	}
	status, got := split(answer)
	return x.pass(far, br, status, got, false)
}

// directDial connects to the target itself, or refuses.
func (x *exchange) directDial(u uri) *peer {
	address := u.host
	if h, err := url.Parse("http://" + u.host); err != nil {
		x.refuse(400, "http_request_error", "")
		return nil
	} else if h.Port() == "" {
		address = net.JoinHostPort(h.Hostname(), "80")
	}
	if x.s.fault == "octets-wrong-route" {
		address = x.s.proxy
	}
	far, cause := x.dial(address, nil)
	if far == nil {
		x.refuseFor(cause)
	}
	return far
}

// directHead is the header section of a request to the target itself.
func (x *exchange) directHead(method string, u uri, fields map[string][]string, length int) string {
	t := x.s.spoil(method, u, false)
	if !strings.HasPrefix(t, "/") {
		if t == "" && method == "OPTIONS" {
			t = "*"
		} else {
			t = "/" + t
		}
	}
	head := method + " " + t + " HTTP/1.1\r\nHost: " + u.leak + u.host + "\r\nConnection: close\r\n"
	if len(fields["content-length"]) > 0 {
		head += fmt.Sprintf("Content-Length: %d\r\n", length)
	}
	return head + "\r\n"
}
