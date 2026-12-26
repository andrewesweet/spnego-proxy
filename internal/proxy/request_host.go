package proxy

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

// errHostField reports a request that has no host or that RFC 9112 §3.2 requires
// a server to answer with 400.
var errHostField = errors.New("missing, repeated or invalid Host field")

// checkHost checks the Host field lines of req. net/http hides them: it takes
// the host of an absolute-form target and deletes the field. HTTP/1.0 does not
// need the field if the target names the host.
func checkHost(req *http.Request, lines []string) error {
	missing := len(lines) == 0 && req.ProtoAtLeast(1, 1)
	if req.Host == "" || missing || len(lines) > 1 || len(lines) == 1 && !isValidHost(lines[0]) {
		return errHostField
	}
	return nil
}

// isValidHost reports whether host has the form uri-host [ ":" port ]
// (RFC 9110 §7.2). An empty host is valid. A comma is allowed in a uri-host,
// but the space that usually follows it is not.
func isValidHost(host string) bool {
	var name, port string
	if address, ok := strings.CutPrefix(host, "["); ok {
		literal, rest, closed := strings.Cut(address, "]")
		if !closed || rest != "" && rest[0] != ':' {
			return false
		}
		literal, zone, zoned := strings.Cut(literal, "%25") // RFC 6874
		addr, err := netip.ParseAddr(literal)
		if err != nil || !addr.Is6() || addr.Zone() != "" || zoned && zone == "" {
			return false
		}
		name, port = zone, strings.TrimPrefix(rest, ":")
	} else {
		name, port, _ = strings.Cut(host, ":")
	}
	return isRegName(name) && strings.Trim(port, "0123456789") == ""
}

// isRegName reports whether s holds only the characters of a reg-name
// (RFC 3986 §3.2.2).
func isRegName(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-._~!$&'()*+,;=", c) >= 0:
		case c == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
