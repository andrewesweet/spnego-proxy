package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

// This file has what `lab referee` needs on top of `lab trace`: the faults and
// variants that only the contract cases judge, requests with content, more than
// one request on a connection, and the words of the real proxies.

func init() {
	maps.Copy(faults, map[string]string{
		"tls12-pass-end":   "TUNNEL-14: passes the client's end to a TLS 1.2 upstream",
		"tls12-no-reply":   "TUNNEL-14: closes without replying to a TLS 1.2 end",
		"tls13-hold-end":   "TUNNEL-14: withholds the client's end over TLS 1.3",
		"leave-relogin":    "BREAKER-3: cancels and restarts the login when the client leaves",
		"late-login":       "BREAKER-3: starts a second login after the client has received its refusal",
		"count-twice":      "BREAKER-8: counts an unreachable KDC twice",
		"challenge-client": "BREAKER-12: adds a challenge to a refusal for a missing credential",
		"reject-grant":     "BREAKER-2: refuses a request with 403 after a successful login",
		"echo-down":        "TUNNEL-11: echoes an upload back to its sender",
		"echo-up":          "TUNNEL-11: echoes a reply back to its sender",
		"fake-hit":         "BREAKER-10: returns a local 200 on a cache hit without using the ticket",
		"bare-hit":         "BREAKER-10: forwards a GET without its token on a cache hit",
		"extra-up":         "TUNNEL-11: sends a byte of its own to the far side at the commit",
		"raw-token":        "FEAT-AUTH-1: sends a Kerberos token without the wrapping of SPNEGO",
		"spn-given":        "FEAT-AUTH-3: does not know that service@host is service/host",
		"line-end":         "FEAT-AUTH-4: takes the end of the line for a part of the password",
		"flag-limits":      "BREAKER-9, 15: other defaults and other ranges for the flags of the limits",
		"early-write-cut":  "TUNNEL-16: cuts a blocked write at T/4 and then waits for F",
		"rash-write-cut":   "TUNNEL-16: cuts a blocked write at T/4 and resets at once",
		"abort-fin-direct": "TUNNEL-15: ends the other side with FIN after an abort, but only in " +
			"direct mode",
		"other-target":    "TUNNEL-7: names another target in the second CONNECT",
		"no-ticket-again": "TUNNEL-7: the second token holds no ticket",
		"long-length":     "TUNNEL-8: the Content-Length of a refusal is larger than its body",
		"last-member":     "TUNNEL-6: a second member at the end of Proxy-Status names another error",
		"empty-body":      "TUNNEL-9: passes the upstream's refusal on without its body",
		"log-token":       "TUNNEL-20: the line about a tunnel holds the token",
		"log-token-escaped": "TUNNEL-20: the line about a tunnel holds the token, written with JSON " +
			"escapes",
		"log-payload": "TUNNEL-20: the line about a tunnel holds payload",

		"repeat-time":         "BREAKER-11: every authenticator has the time of the first one",
		"ask-missing":         "BREAKER-4, 8: asks for a TGT without a proof while there is no password",
		"one-more-proof":      "BREAKER-15: sends one proof more than M",
		"pause-two-thirds":    "BREAKER-15: the pause lasts two thirds of Z",
		"pause-half":          "BREAKER-15: the pause lasts half of Z",
		"half-open":           "BREAKER-9: the breaker is open for half of C",
		"half-refresh":        "BREAKER-16: a 407 may cause a refresh after half of C",
		"refresh-after-login": "BREAKER-16: refreshes for a CONNECT that has just waited for its ticket",
		"refresh-as-only":     "BREAKER-6: a refresh ends after its first AS request",
		"connect-no-refresh":  "BREAKER-16: a 407 to a CONNECT causes no refresh",
		"post-no-refresh":     "BREAKER-16: a 407 to another request causes no refresh",
	})
	maps.Copy(variants, map[string]string{
		"dial-first":    "BREAKER-12 and LIBRARY-8: dials before a GET token and tries addresses sequentially",
		"proof-first":   "BREAKER-3, 4: sends its proof with the first AS request, and gives a silent KDC up after 350 ms",
		"proof-copy":    "BREAKER-4, 15: sends its proof first, and a copy of it over TCP that it counts",
		"quick-refresh": "BREAKER-3, 6: a refresh gives a silent KDC up after 75 ms",
		"slow-relay":    "TUNNEL-12: stops for 430 ms now and then while it passes bytes on",
		"later-log":     "TUNNEL-20: writes the line 16 s after the end, but before its own",
	})
}

// printNames writes what -fault and -variant take, as lab referee reads it.
func printNames() {
	for kind, names := range map[string]map[string]string{"fault": faults, "variant": variants} {
		for name, what := range names {
			fmt.Printf("%s\t%s\t%s\n", kind, name, what)
		}
	}
}

func (a *auth) proofFirst() bool { return a.variant == "proof-first" || a.variant == "proof-copy" }

// patience is how long one message waits for the KDC.
func (a *auth) patience(at *attempt) time.Duration {
	switch {
	case a.variant == "short-kdc", a.variant == "proof-first":
		return 350 * time.Millisecond
	case a.variant == "quick-refresh" && at.refresh:
		return 75 * time.Millisecond
	}
	return 5 * time.Second
}

// copyProof sends a counted copy of a proof over a connection of its own.
func (a *auth) copyProof(at *attempt, msg []byte, addr string) {
	if !a.countCopy(at) {
		return
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, _ = c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...))
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.Copy(io.Discard, c) // the answer is that to the other copy
}

// askBare is the AS request without a proof that two faults make at the wrong time.
func (a *auth) askBare(at *attempt) {
	body, nonce := a.body(0, []string{"krbtgt", a.realm})
	_, _ = a.ask(at, message(krb.TagASReq, nil, body), krb.TagASRep, nil, 0, nonce)
}

// span is the part of C or Z that a proxy with this fault waits for.
func (a *auth) span(d time.Duration, fault string, num, den time.Duration) time.Duration {
	if a.fault == fault {
		return d * num / den
	}
	return d
}

// badLimits checks the ranges of the flags (BREAKER-9 and 15).
func (a *auth) badLimits() bool {
	if a.fault == "flag-limits" {
		return a.n > math.MaxInt32
	}
	return a.m < 0 || a.m > math.MaxUint32 || a.z <= 0
}

// setUp reads the flags of the login as the real proxies do.
func (a *auth) setUp(proxy string) error {
	if a.spn == "" {
		host, _, _ := net.SplitHostPort(proxy)
		a.spn = "HTTP/" + host
		a.log.Info("inferred service principal name", "spn", a.spn)
	}
	if a.fault != "spn-given" {
		a.spn = strings.Replace(a.spn, "@", "/", 1)
	}
	if a.user == "" {
		return nil
	}
	if a.file == "" {
		return errors.New("no -password-file, and stdin is not a terminal")
	}
	f, err := os.Open(a.file)
	if err != nil {
		return fmt.Errorf("failed to open password file: %w", errors.Unwrap(err))
	}
	defer f.Close()
	st, err := f.Stat()
	const longest = 4096
	switch {
	case err != nil:
		return err
	case st.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("password file has insecure permissions %04o", st.Mode().Perm())
	case st.Size() > longest:
		return fmt.Errorf("password file is larger than %d bytes", longest)
	}
	return nil
}

// words are the bodies of the real proxies' answers.
var words = map[string][2]string{
	"dns_error":                 {"The proxy could not resolve the target host name.", "Verify the target host name and the DNS configuration of this host."},
	"dns_timeout":               {"The proxy timed out resolving the target host name.", "Verify the DNS configuration of this host and network connectivity to the DNS resolver."},
	"destination_ip_unroutable": {"The proxy could not reach the target address because there is no route.", "Verify the target address and the network routes of this host."},

	"tls_alert_received":    {"The upstream proxy sent a TLS alert.", "Check the upstream proxy's TLS configuration and certificate. Verify that it accepts TLS 1.2 or later from this proxy."},
	"tls_certificate_error": {"The proxy rejected the upstream proxy's TLS certificate.", "Verify that the upstream proxy certificate is valid and issued for the configured host. Check -upstream-ca or the system trust store."},
	"tls_protocol_error":    {"TLS negotiation with the upstream proxy failed.", "Verify that the upstream proxy speaks TLS 1.2 or later on this port and that -upstream-tls is configured for it."},

	"http_request_error": {"The proxy could not read or parse the HTTP request.", "Verify the client is sending a well-formed HTTP request to the proxy."},

	"challenge": {"The upstream proxy rejected this proxy's Kerberos authentication.",
		"Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407."},
	"credential": {"Kerberos credentials are expired or unavailable.",
		"Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status."},
	"negotiation": {"SPNEGO negotiation with the KDC failed.",
		"Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable."},
	"breaker": {"Token acquisition is temporarily disabled after repeated failures (circuit breaker open).",
		"The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status."},
}

// say is the content of a refusal. The other causes have words of this file's own.
func say(cause, why string) string {
	if why == "" {
		why = cause
	}
	w, ok := words[why]
	if !ok {
		w = [2]string{"The request was refused.", "See Proxy-Status."}
	}
	return fmt.Sprintf("spnego-proxy error: %s\n\n%s\n\nSuggested action: %s\n", cause, w[0], w[1])
}

// Requests after the first on a client's connection. The first one has started
// the reader, so everything is in the client's buffer.

// take waits until want of what the client sent is there, and removes it. want
// gives the length, or -1 to wait for more. ok is false if that will never be.
func (x *exchange) take(want func(held []byte) int) (out []byte, ok bool) {
	c := x.client
	for {
		x.mu.Lock()
		if n := want(c.held); n >= 0 {
			out = append(out, c.held[:n]...)
			c.held = c.held[n:]
			x.cond.Broadcast()
			x.mu.Unlock()
			return out, true
		}
		over := c.ended || c.gone || c.closed
		x.mu.Unlock()
		if over || x.s.stopped() {
			return nil, false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (x *exchange) nextHead() (string, bool) {
	head, ok := x.take(func(held []byte) int {
		if i := strings.Index(string(held), "\r\n\r\n"); i >= 0 {
			return i + 4
		}
		return -1
	})
	return string(head), ok
}

// content reads what the request declares. Only a Content-Length up to B is known.
func (x *exchange) content(fields map[string][]string) (body []byte, ok bool) {
	cl := fields["content-length"]
	if len(fields["transfer-encoding"]) > 0 || len(cl) > 1 {
		return nil, false
	}
	if len(cl) == 0 {
		return nil, true
	}
	n, err := strconv.Atoi(cl[0])
	if err != nil || n < 0 || n > limitB {
		return nil, false
	}
	return x.take(func(held []byte) int {
		if len(held) < n {
			return -1
		}
		return n
	})
}

// plainHead is the header section of a request that is no CONNECT.
func (x *exchange) plainHead(method, line string, u uri, fields map[string][]string, body []byte, reused bool) string {
	var b strings.Builder
	t := x.s.spoil(method, u, false)
	if !u.origin || x.s.variant != "keep-origin" {
		t = "http://" + u.leak + u.host + t
	}
	if !u.origin && x.s.variant == "target-upper" {
		t = "HTTP://" + strings.ToUpper(u.host) + t[len("http://"+u.leak+u.host):]
	}
	b.WriteString(method + " " + t + line[strings.LastIndexByte(line, ' '):] + "\r\nHost: " + u.host + "\r\n")
	if !x.canReuse {
		b.WriteString("Connection: close\r\n")
	}
	if len(body) > 0 || len(fields["content-length"]) > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	if reused || x.s.fault == "bare-hit" && !x.had.was {
		return b.String() + "\r\n"
	}
	b.WriteString("Proxy-Authorization: Negotiate " + base64.StdEncoding.EncodeToString(x.had.token) + "\r\n\r\n")
	return b.String()
}

// plain reports whether a request line is one that get or echo serves, and what
// its target is. A target can hold any octet but SP and controls, so the line
// is not split at other white space.
func (s *server) plain(line string, fields map[string][]string) (method string, u uri, ok bool) {
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] == "CONNECT" || parts[0] == "OPTIONS" && terminal(fields) {
		return "", u, false
	}
	u, ok = s.parseURI(parts[1], strings.Join(fields["host"], ""))
	return parts[0], u, ok
}

// persists reports whether the connection may carry a further request.
func persists(line string, fields map[string][]string) bool {
	if !strings.HasSuffix(line, " HTTP/1.1") && !strings.HasPrefix(line, "HTTP/1.1 ") {
		return false
	}
	for _, v := range fields["connection"] {
		for option := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(textproto.TrimString(option), "close") {
				return false
			}
		}
	}
	return true
}

// The second CONNECT of two faults.

func (x *exchange) wrongAgain(asked, token string) (string, string) {
	switch x.s.fault {
	case "other-target":
		return "elsewhere." + asked, token
	case "no-ticket-again":
		raw, _ := base64.StdEncoding.DecodeString(token)
		for i := len(raw) / 2; i < len(raw); i++ {
			raw[i] ^= 0x5a
		}
		return asked, base64.StdEncoding.EncodeToString(raw)
	}
	return asked, token
}

// leak returns the further field of the log line that three faults write.
func (x *exchange) leak() (name, raw string) {
	token := base64.StdEncoding.EncodeToString(x.had.token)
	switch x.s.fault {
	case "log-token":
		return "note", strconv.Quote("Negotiate " + token)
	case "log-token-escaped":
		var b strings.Builder
		for i, c := range token {
			if i%7 == 0 {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else {
				b.WriteRune(c)
			}
		}
		return "note", `"` + b.String() + `"`
	case "log-payload":
		text, _ := json.Marshal(string(x.sample))
		return "note", string(text)
	}
	return "", ""
}

// stall is the variant slow-relay: a pause whenever the bytes passed on in one
// direction have doubled, so there are few however long a tunnel lives.
func (x *exchange) stall(dir int) {
	const first, pause = 96 << 10, 430 * time.Millisecond
	if x.s.variant != "slow-relay" {
		return
	}
	x.mu.Lock()
	next := max(x.stalled[dir], first)
	due := x.passed[dir] >= next && x.reason == ""
	if due {
		x.stalled[dir] = 2 * next
	}
	x.mu.Unlock()
	if due {
		time.Sleep(pause)
	}
}
