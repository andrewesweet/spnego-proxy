package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
)

// HTTP-19. Path and query reach the next server octet for octet, whatever
// RFC 3986 says about them. Each class is a case of its own.

const notInPath = "\"<>[\\]^`{|}" // printable, but not in a path or query of RFC 3986

// malformedBody is the content that FEAT-ERRORS-8 fixes for a malformed request.
const malformedBody = "spnego-proxy error: http_request_error\n\nThe proxy could not read or parse the HTTP request.\n\n" +
	"Suggested action: Verify the client is sending a well-formed HTTP request to the proxy.\n"

func highOctets() string {
	b := make([]byte, 0, 128)
	for c := 0x80; c <= 0xff; c++ {
		b = append(b, byte(c))
	}
	return string(b)
}

var octetClasses = []struct {
	name, catches string
	paths         []string
}{
	{"percent", "refuses or encodes a percent sign without two hexadecimal digits",
		[]string{"/%ZZ", "/a%", "/a%2", "/?q=100%", "/a?q=%zz&r=%2"}},
	{"printable", "refuses or encodes a printable character outside RFC 3986",
		[]string{"/a" + notInPath + "b", "/a?q=" + notInPath + "b"}},
	{"high", "refuses, encodes or splits at an octet above 0x7F",
		[]string{"/a" + highOctets() + "b", "/a?q=" + highOctets() + "b", "/\u00e9/a\u0085b\u00a0c\u2028d\u3000e"}},
	{"escapes", "decodes a valid escape, changes the case of its digits or drops an empty query",
		[]string{"/AbC%41%7e%2F%2f%3a%3A%25", "/a?Q=%41+%20%2b%2B%26&r=%7E", "/a?"}},
	{"dots", "resolves dot segments",
		[]string{"/a/./b/../c", "/../a", "/a/..", "/%2e%2E/%2e/a", "/a?q=/b/../c"}},
	{"slashes", "merges slashes", []string{"//a//b///", "/a?q=//b//c"}},
	{"fragment", "encodes the # or cuts the target there", []string{"/a#frag", "/a?q=1#frag", "/a#"}},
}

// Everything that a fast path for GET could hide.
const mixedPath = "/a%/../b|\xe9//%41?q=100%|\xe9"

var octetMethods = []string{"HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND"}

func init() {
	register := func(id, catches string, forms []string, route string, methods, paths []string, info string) {
		registerCoded(CodedCase{ID: "octets-" + id, Catalogue: "FEAT-RULE-71", Parallel: true, Catches: catches,
			Run: func(ctx context.Context, cc *CaseContext) error {
				return octetTrial(ctx, cc, route, forms, methods, paths, info)
			}})
	}
	both := []string{"absolute", "origin"}
	get := []string{"GET"}
	for _, class := range octetClasses {
		for _, route := range []string{"direct", "upstream"} {
			for _, form := range both {
				register(route+"-"+form+"-"+class.name, class.catches, []string{form}, route, get, class.paths, "")
			}
		}
		register("trace-"+class.name, "terminal TRACE "+class.catches, both, "trace", []string{"TRACE"}, class.paths, "")
	}
	for _, route := range []string{"direct", "upstream"} {
		register(route+"-methods", "changes or refuses the target of a method other than GET", both, route, octetMethods, []string{mixedPath}, "")
	}
	for _, route := range []string{"direct", "upstream", "trace"} {
		methods := get
		if route == "trace" {
			methods = []string{"TRACE"}
		}
		register(route+"-userinfo", "refuses, leaks or changes the rest of a target with user information and a lone percent sign",
			both[:1], route, methods, []string{"/a%", "/a%zz|b?q=100%"}, uriInfo+"@")
	}
}

// octetTry is one request with everything that is known about it afterwards.
type octetTry struct {
	route, form, method string
	host, path          string
	sent                string // the head without user information
	raw                 []byte
	reqs                []*Message
}

func octetTrial(ctx context.Context, cc *CaseContext, route string, forms, methods, paths []string, info string) (verdict error) {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	up.OnRequest = func(r *Message) []byte {
		if r.Method == "HEAD" {
			return []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
		}
		return nil
	}
	flags := []string{"-debug"}
	host, upstream := "example.com", up.Addr
	if route == "direct" {
		// The upstream proxy is another server and must see nothing.
		wrongWay, err := StartRecordingUpstream()
		if err != nil {
			return err
		}
		defer wrongWay.Close()
		defer func() {
			if n := wrongWay.Connections(); n != 0 {
				verdict = errors.Join(verdict, fmt.Errorf("%d connections to the upstream proxy on the direct route", n))
			}
		}()
		host, upstream = up.Addr, wrongWay.Addr
		flags = append(flags, "-noproxy", "*")
	}
	p, err := cc.startProxy(ctx, cc.KDC, upstream, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()

	var wrong []error
	var answers []byte
	for _, form := range forms {
		for _, method := range methods {
			for _, path := range paths {
				try := octetTry{route: route, form: form, method: method, host: host, path: path}
				before := len(up.Requests())
				request := try.head("")
				if form == "absolute" {
					request = try.head(info)
				}
				try.sent = try.head("")
				if try.raw, err = octetExchange(ctx, p.Addr, request+try.content()); err != nil {
					return fmt.Errorf("%s %q in %s form: %w", method, path, form, err)
				}
				answers = append(answers, try.raw...)
				try.reqs = up.Requests()[before:]
				if err := try.check(); err != nil {
					wrong = append(wrong, fmt.Errorf("%s %q in %s form: %w", method, path, form, err))
				}
			}
		}
	}
	if info != "" {
		if err := p.Signal(syscall.SIGTERM); err != nil {
			return err
		}
		if _, err := p.Wait(8 * time.Second); err != nil {
			return err
		}
		wrong = append(wrong, uriLeaks(answers, up.Requests(), p.Stderr()))
	}
	return errors.Join(wrong...)
}

func octetExchange(ctx context.Context, addr, request string) ([]byte, error) {
	c, err := dialRuleProxy(ctx, addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write([]byte(request)); err != nil {
		return nil, err
	}
	raw, _, timeout := readAllClient(c, 8*time.Second)
	if timeout {
		return nil, errors.New("no end after Connection: close")
	}
	return raw, nil
}

func (o *octetTry) target(info string) string {
	if o.form == "absolute" {
		return "http://" + info + o.host + o.path
	}
	return o.path
}

func (o *octetTry) content() string {
	if o.method == "POST" || o.method == "PUT" || o.method == "PATCH" {
		return "body"
	}
	return ""
}

func (o *octetTry) head(info string) string {
	fields := ""
	switch {
	case o.route == "trace":
		fields = "Max-Forwards: 0\r\n"
	case o.method == "TRACE", o.method == "OPTIONS":
		fields = "Max-Forwards: 5\r\n"
	case o.content() != "":
		fields = fmt.Sprintf("Content-Length: %d\r\n", len(o.content()))
	}
	return o.method + " " + o.target(info) + " HTTP/1.1\r\nHost: " + o.host + "\r\n" + fields + "Connection: close\r\n\r\n"
}

func (o *octetTry) check() error {
	m, err := ReadResponseFor(bufio.NewReader(bytes.NewReader(o.raw)), false, o.method)
	if err != nil {
		return err
	}
	if m.StatusCode == 400 && strings.Contains(o.path, "#") {
		if len(o.reqs) != 0 {
			return errors.New("forwarded a target that it refused")
		}
		if string(m.Body) != malformedBody || len(o.raw) != len(m.RawHead)+len(m.Body) {
			return fmt.Errorf("a refusal with the content %q", m.Body)
		}
		return errors.Join(errorConnection(m, true), checkOwnError(m.Fields, "http_request_error"))
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("want 200, got %d", m.StatusCode)
	}
	if o.route == "trace" {
		if len(o.reqs) != 0 {
			return errors.New("forwarded a terminal TRACE")
		}
		if string(m.Body) != o.sent {
			return fmt.Errorf("the echo changed the request: %q", m.Body)
		}
		if len(o.raw) != len(m.RawHead)+len(m.Body) || !strings.EqualFold(m.Joined("Content-Type"), "message/http") {
			return errors.New("the echo has the wrong Content-Type or bytes behind it")
		}
		return errorConnection(m, true)
	}
	if len(o.reqs) != 1 {
		return fmt.Errorf("want one request at the server, got %d", len(o.reqs))
	}
	r := o.reqs[0]
	if r.Method != o.method || !strings.EqualFold(r.Joined("Host"), o.host) || string(r.Body) != o.content() {
		return fmt.Errorf("the server got the method %q, the host %q and the content %q", r.Method, r.Joined("Host"), r.Body)
	}
	// HTTP-16 allows both forms towards the upstream proxy for a request in
	// origin form. Scheme and host ignore case. Path and query do not.
	prefix := "http://" + o.host
	absolute := len(r.Target) >= len(prefix) && strings.EqualFold(r.Target[:len(prefix)], prefix) && r.Target[len(prefix):] == o.path
	origin := r.Target == o.path
	if o.route == "direct" && !origin || o.route == "upstream" && !absolute && !(origin && o.form == "origin") {
		return fmt.Errorf("the server got %q", r.Target)
	}
	if o.method != "HEAD" && string(m.Body) != "OK" {
		return fmt.Errorf("the client got the content %q", m.Body)
	}
	return nil
}
