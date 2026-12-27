package trace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/textproto"
	"strconv"
	"strings"
)

// head is one parsed header section.
type head struct {
	start  string // first line
	fields textproto.MIMEHeader
	status int
}

func parseHead(raw string) head {
	lines := strings.Split(strings.TrimRight(raw, "\r\n"), "\r\n")
	h := head{start: lines[0], fields: textproto.MIMEHeader{}}
	for _, l := range lines[1:] {
		if name, value, ok := strings.Cut(l, ":"); ok {
			h.fields.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	}
	if f := strings.Fields(h.start); len(f) > 1 && strings.HasPrefix(f[0], "HTTP/") {
		h.status, _ = strconv.Atoi(f[1])
	}
	return h
}

// replies are the header sections that the upstream proxy can send. The names
// are those of Headers in Tunnel.tla. rest is the content of a 407.
var replies = map[string]string{
	"200":      "HTTP/1.1 200 Connection established\r\n\r\n",
	"200cl":    "HTTP/1.1 200 OK\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 5\r\n\r\n",
	"200te":    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
	"200bad":   "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
	"204":      "HTTP/1.1 204 No Content\r\n\r\n",
	"103":      "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n",
	"103te":    "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n",
	"103bad":   "HTTP/1.1 103 Early Hints\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
	"101":      "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: tls/1.3\r\n\r\n",
	"invalid":  "SSH-2.0-OpenSSH_9.6\r\n\r\n",
	"10te":     "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
	"10-103te": "HTTP/1.0 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n",
	"407":      "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: %d\r\n\r\n",
	"407close": "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nConnection: close\r\nContent-Length: %d\r\n\r\n",
	"407bad":   "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
	"403":      "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n",
	"403bad":   "HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
	// The end of the connection is the end of this one. No client may see its
	// Proxy-Authenticate, nor the one of 200cl.
	"403close": "HTTP/1.1 403 Forbidden\r\nProxy-Authenticate: Negotiate\r\nContent-Type: text/plain\r\n\r\n",
	// The model has no name of its own for a chunked refusal. It is a 403.
	"403te": "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
}

// innerStatus is what an upstream proxy says about itself in Proxy-Status.
var innerStatus = []string{`edge; details="a, b"`, `"corp proxy"; error=http_request_denied`}

func init() {
	ps := "Proxy-Status: " + innerStatus[0] + "\r\nProxy-Status: " + innerStatus[1] + "\r\n"
	form := "HTTP/1.1 403 Forbidden\r\n" + ps + "Content-Type: text/plain\r\nContent-Length: %d\r\n"
	// One Content-Length that is no number. A lenient parser takes +5 for one.
	for _, status := range []string{"103 Early Hints", "200 OK", "403 Forbidden", "407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate"} {
		for name, value := range map[string]string{"nope": "nope", "nope+": "+5"} {
			replies[status[:3]+name] = "HTTP/1.1 " + status + "\r\nContent-Length: " + value + "\r\n\r\n"
		}
	}
	replies["403ps"] = form + "\r\n"
	replies["403hop"] = form + "Connection: Proxy-Status\r\n\r\n"
}

// passedMembers are the members of the upstream's Proxy-Status that the client
// has to see too.
func passedMembers(reply string) []string {
	if reply == "403ps" {
		return innerStatus
	}
	return nil
}

// sized reports whether a refusal announces its length.
func sized(reply string) bool { return reply == "403" || reply == "403ps" || reply == "403hop" }

// classOf says what a reply is by the table of TUNNEL-5.
func classOf(reply string) string {
	switch reply {
	case "103", "103te":
		return "interim"
	case "200", "200cl", "200te", "200bad", "200nope", "200nope+", "204":
		return "agreement"
	case "407", "407close":
		return "challenge"
	case "403", "403close", "403te", "403ps", "403hop":
		return "refusal"
	}
	return "unusable"
}

// badTargets are the ways in which a request target can break TUNNEL-1.
var badTargets = []string{"%s", "%s:", "%s:0", "%s:65536", "%s:443x", ":443", "user@%s:443", "http://%s:443/", "%s:+443"}

// request writes the CONNECT of a class.
func request(class, target string, variant int) string {
	host, _, _ := strings.Cut(target, ":")
	extra := ""
	switch class {
	case "host":
		form := badTargets[variant%len(badTargets)]
		if strings.Contains(form, "%s") {
			target = fmt.Sprintf(form, host)
		} else {
			target = form
		}
	case "port":
		target = host + ":25"
	case "length":
		extra = "Content-Length: 5\r\n"
	case "te":
		extra = "Transfer-Encoding: chunked\r\n"
	case "both":
		extra = "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n"
	case "zero":
		extra = "Content-Length: 0\r\n"
	}
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + extra + "\r\n"
}

// proxyStatus reads the last member only. Text in quoted details or in
// another member is not a parameter of the proxy that sent the answer.
type proxyStatus struct {
	before                      []string
	last, name, cause, received string
}

func (h head) proxyStatus() proxyStatus {
	list := members(strings.Join(h.fields.Values("Proxy-Status"), ", "))
	if len(list) == 0 {
		return proxyStatus{}
	}
	p := proxyStatus{last: list[len(list)-1], before: list[:len(list)-1]}
	parts := splitField(p.last, ';')
	if len(parts) == 0 {
		return p
	}
	p.name = parts[0]
	if p.name == `"spnego-proxy"` {
		p.name = ownName
	}
	for _, param := range parts[1:] {
		key, value, ok := strings.Cut(param, "=")
		if !ok || value == "" {
			value = "?1"
		}
		switch key {
		case "error":
			p.cause = value
		case "received-status":
			p.received = value
		}
	}
	return p
}

func digest(b string) string {
	sum := sha256.Sum256([]byte(b))
	return hex.EncodeToString(sum[:6])
}

// body reads the content of a refusal at the client.
type body struct {
	framing string // length, chunks, close
	left    int64  // of the length or of the chunk
	line    []byte // an unfinished chunk line
	state   int    // chunks: 0 size, 1 data, 2 end of data, 3 trailers
	content int64
	whole   bool
	bad     string
}

func newBody(h head) *body {
	b := &body{framing: "close"}
	if strings.EqualFold(h.fields.Get("Transfer-Encoding"), "chunked") {
		b.framing = "chunks"
	} else if v := h.fields.Get("Content-Length"); v != "" {
		b.framing = "length"
		n, err := strconv.ParseUint(v, 10, 63)
		if err != nil {
			b.bad = fmt.Sprintf("bad Content-Length %q", v)
			return b
		}
		b.left = int64(n)
		b.whole = b.left == 0
	}
	return b
}

// take returns the content bytes in buf.
func (b *body) take(buf []byte) []byte {
	if b.bad != "" {
		return nil
	}
	switch b.framing {
	case "close":
		b.content += int64(len(buf))
		return buf
	case "length":
		n := min(int64(len(buf)), b.left)
		b.left -= n
		b.content += n
		b.whole = b.left == 0
		if n < int64(len(buf)) {
			b.bad = "bytes after the end of the refusal"
		}
		return buf[:n]
	}
	var out []byte
	for len(buf) > 0 && b.bad == "" {
		if b.whole {
			b.bad = "bytes after the end of the refusal"
			break
		}
		if b.state == 1 {
			n := min(int64(len(buf)), b.left)
			out = append(out, buf[:n]...)
			buf = buf[n:]
			if b.left -= n; b.left == 0 {
				b.state = 2
			}
			continue
		}
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			b.line = append(b.line, buf...)
			break
		}
		line := strings.TrimRight(string(append(b.line, buf[:i]...)), "\r")
		b.line, buf = nil, buf[i+1:]
		switch b.state {
		case 0:
			size, _, _ := strings.Cut(line, ";")
			n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 63)
			if err != nil {
				b.bad = fmt.Sprintf("bad chunk size %q", line)
			}
			b.left, b.state = int64(n), 1
			if n == 0 {
				b.state = 3
			}
		case 2:
			b.state = 0
		case 3:
			b.whole = line == ""
		}
	}
	b.content += int64(len(out))
	return out
}
