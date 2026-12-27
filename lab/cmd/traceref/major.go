package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"strings"
	"syscall"
	"time"
)

func init() {
	maps.Copy(faults, map[string]string{
		"dns-slow-tcp":    "TUNNEL-6: calls a resolver timeout a TCP timeout",
		"full-allow":      "TUNNEL-19: checks the allowlist only after a place is free",
		"full-stop-early": "TUNNEL-19: exits on the signal during a refusal drain",
		"old-credential":  "BREAKER-13: answers 502 for every missing credential",
		"hide-stop":       "BREAKER-13: a missing or marked password gets 503",
		"hide-login-name": "BREAKER-13: applies the named errors only to service tickets",
		"hide-name":       "BREAKER-13: errors 6, 7 and 23 get 503",
		"no-retry":        "BREAKER-13: omits Retry-After on a 503",
		"short-retry":     "BREAKER-13: ignores the longer wait for proofs",
		"wait-config":     "BREAKER-13: adds Retry-After to a 500",
		"wrong-wait":      "BREAKER-13: always asks for one second",
		"tls-as-tcp":      "TUNNEL-6: calls a failed handshake a refused TCP connection",
		"tls-no-alert":    "TUNNEL-6: calls an alert a protocol error",
		"tls-no-cert":     "TUNNEL-6: calls a rejected certificate a protocol error",
		"dns-as-tcp":      "TUNNEL-6: calls an unknown name a refused TCP connection",
		"route-as-tcp":    "TUNNEL-6: calls an unreachable network a refused TCP connection",
		"full-next":       "TUNNEL-19: refuses a client fresh from the listen queue without W",
		"full-early":      "TUNNEL-19: refuses a waiting client before W",
		"full-late":       "TUNNEL-19: waits beyond W",
		"full-extra":      "TUNNEL-19: takes Q+1 clients above K",
		"full-type":       "TUNNEL-19: names a limit on connections to the next hop",
		"full-retry":      "TUNNEL-19: guesses a wait for a place",
		"full-head":       "TUNNEL-19: sends content even to HEAD",
		"full-silent":     "TUNNEL-19: waits for a request before the 503",
		"full-drain":      "TUNNEL-19: frees a place of Q without draining",
		"full-close":      "TUNNEL-19: omits Connection close",
	})
	maps.Copy(variants, map[string]string{
		"tls-choices":   "TUNNEL-6: names an early close_notify as an alert and an undecodable certificate as a certificate error",
		"full-empty":    "TUNNEL-19: sends an empty 503",
		"full-stop":     "TUNNEL-19: sends the 503 on shutdown",
		"tls-details":   "TUNNEL-6: names the alert in Proxy-Status",
		"retry-details": "BREAKER-13: adds a public parameter to Proxy-Status",
	})
}

// Capture the applicable row when the outcome becomes ready. Each waiter
// rounds the remaining time when it writes its own header.
type refusal struct {
	config bool
	until  time.Time
}

func (a *auth) refusal(value string, named bool) refusal {
	empty := !a.tgt.usable()
	if empty && a.barred(value) && a.fault != "hide-stop" || named && a.fault != "hide-name" {
		return refusal{config: true}
	}
	until := a.open
	if empty && a.spent() && a.free.After(until) && a.fault != "short-retry" {
		until = a.free
	}
	return refusal{until: until}
}
func (x *exchange) missing(c credential) {
	s := x.s
	extra := ""
	if s.variant == "retry-details" {
		extra = `; details="Kerberos"`
	}
	switch {
	case s.fault == "old-credential":
		x.refuseWith(502, "proxy_internal_error", "", "", c.why)
	case c.refusal.config:
		field := ""
		if s.fault == "wait-config" {
			field = "Retry-After: 1\r\n"
		}
		x.refuseWith(500, "proxy_configuration_error", extra, field, c.why)
	default:
		delay := 1 + (max(time.Until(c.refusal.until), 1)-1)/time.Second
		switch s.fault {
		case "retry-after":
			delay = 0
		case "wrong-wait":
			delay = 1
		}
		field := fmt.Sprintf("Retry-After: %d\r\n", delay)
		if s.fault == "no-retry" {
			field = ""
		}
		x.refuseWith(503, "proxy_internal_error", extra, field, c.why)
	}
}

func (x *exchange) tlsError(err error, handshake bool) string {
	var cert *tls.CertificateVerificationError
	var remote *net.OpError
	switch {
	case x.s.fault == "tls-as-tcp":
		return "connection_refused"
	case errors.As(err, &cert) && x.s.fault != "tls-no-cert":
		return "tls_certificate_error"
	case errors.As(err, &remote) && remote.Op == "remote error" && x.s.fault != "tls-no-alert":
		return "tls_alert_received"
	case !handshake && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)):
		return "connection_terminated"
	default:
		return "tls_protocol_error"
	}
}
func (x *exchange) lost(far *peer, err error) {
	if far.below != nil {
		x.refuseFor(x.tlsError(err, false))
		return
	}
	x.refuseFor("connection_terminated")
}

// Reserve one descriptor before Accept. Each served client and each
// client waiting or draining holds one until Close.
func (s *server) take() bool {
	if s.slots == nil {
		return true
	}
	select {
	case s.slots <- struct{}{}:
		return true
	case <-s.stop:
		return false
	}
}

func (x *exchange) place() bool {
	s := x.s
	if s.places == nil {
		return true
	}
	wait := 3 * time.Second
	switch s.fault {
	case "full-next":
		if s.turned.Load() {
			wait = 0
		}
	case "full-early":
		wait = 2500 * time.Millisecond
	case "full-late":
		wait = 6 * time.Second
	}
	select {
	case s.places <- struct{}{}:
		return !s.stopped()
	case <-s.stop:
		if s.variant != "full-stop" {
			return false
		}
	case <-time.After(wait):
		if s.fault == "full-next" {
			s.turned.Store(true)
		}
	}
	c := x.client.raw
	if s.fault == "full-silent" {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Read(make([]byte, 1))
	}
	// No parsing before a place. Peek only at the five bytes needed to
	// suppress content for HEAD, including on a half-closed connection.
	var prefix [5]byte
	if sc, err := c.SyscallConn(); err == nil {
		_ = sc.Control(func(fd uintptr) {
			_, _, _ = syscall.Recvfrom(int(fd), prefix[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		})
	}
	body := "The proxy is full. Try again later.\n"
	if s.variant == "full-empty" || string(prefix[:]) == "HEAD " && s.fault != "full-head" {
		body = ""
	}
	kind, field := "proxy_internal_response", "Connection: close\r\n"
	switch s.fault {
	case "full-type":
		kind = "connection_limit_reached"
	case "full-retry":
		field += "Retry-After: 1\r\n"
	case "full-close":
		field = ""
	}
	_ = c.SetWriteDeadline(time.Now().Add(limitF))
	_, _ = fmt.Fprintf(c, "HTTP/1.1 503 Service Unavailable\r\nProxy-Status: spnego-proxy; error=%s\r\n%sContent-Length: %d\r\n\r\n%s", kind, field, len(body), body)
	if s.fault != "full-drain" {
		_ = c.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(limitF))
		_, _ = io.Copy(io.Discard, c)
	}
	return false
}

func (s *server) blocked(c *net.TCPConn) bool {
	if s.allow == "" {
		return false
	}
	ip := c.RemoteAddr().(*net.TCPAddr).IP
	for _, item := range strings.Split(s.allow, ",") {
		_, block, err := net.ParseCIDR(item)
		if err == nil && block.Contains(ip) || ip.Equal(net.ParseIP(item)) {
			return false
		}
	}
	return true
}
