package proxy

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func sameHostRef(h, defaultPort string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		host = h
		port = defaultPort
		host = strings.TrimPrefix(host, "[")
		host = strings.TrimSuffix(host, "]")
	}
	if a, e := netip.ParseAddr(host); e == nil {
		host = a.String()
	}
	return host + "|" + port
}

func wellFormedHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	host, _, err := net.SplitHostPort(h)
	if err != nil {
		host = h
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	if _, e := netip.ParseAddr(host); e == nil {
		return true
	}
	if host == "" {
		return false
	}
	for i := range len(host) {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

func FuzzSameHost(f *testing.F) {
	f.Add("Example.com:80", "example.com", "80")
	f.Add("[::1]", "[0:0:0:0:0:0:0:1]:80", "80")
	f.Add("[::1]:80", "[::1]:80", "80")
	f.Add("host", "host:80", "80")
	f.Add(" host ", "host", "80")
	f.Add("[::ffff:1.2.3.4]", "1.2.3.4", "443")
	f.Add("h:80", "h:0080", "80")
	f.Add("[bad", "[bad", "80")
	f.Add("a:b:c", "a:b:c", "443")

	f.Fuzz(func(t *testing.T, a, b, defaultPort string) {
		if !sameHost(a, a, defaultPort) {
			t.Fatalf("reflexivity violated: sameHost(%q,%q,%q)=false", a, a, defaultPort)
		}
		ab := sameHost(a, b, defaultPort)
		if ab != sameHost(b, a, defaultPort) {
			t.Fatalf("symmetry violated: a=%q b=%q d=%q", a, b, defaultPort)
		}
		if ab && wellFormedHost(a) && wellFormedHost(b) &&
			sameHostRef(a, defaultPort) != sameHostRef(b, defaultPort) {
			t.Fatalf("sameHost equated different hosts (smuggling vector): a=%q b=%q d=%q ref(a)=%q ref(b)=%q",
				a, b, defaultPort, sameHostRef(a, defaultPort), sameHostRef(b, defaultPort))
		}
	})
}
