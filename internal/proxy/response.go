package proxy

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

func logTECLConflict(direction string, te []string, cl string) {
	slog.Warn("TE/CL conflict resolved",
		"direction", direction,
		"action", "removed Content-Length per RFC 9110 §6.2",
		"transfer_encoding", te,
		"content_length", cl)
}

// validateResponseHeaderBytes rejects response header names and values with
// octets forbidden by RFC 9110 §5.5 / RFC 9112 §11.1. The checks duplicate
// httpguts.ValidHeaderField* to avoid its idna/text dependency.
func validateResponseHeaderBytes(resp *http.Response) *proxyError {
	for name, values := range resp.Header {
		if !isValidFieldName(name) {
			return errMalformedResponseHeader
		}
		if slices.ContainsFunc(values, hasForbiddenFieldValueByte) {
			return errMalformedResponseHeader
		}
	}
	return nil
}

func isValidFieldName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9':
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.',
			'^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func hasForbiddenFieldValueByte(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7F {
			return true
		}
	}
	return false
}

func validateResponseContentLength(resp *http.Response) *proxyError {
	// Values may be comma-separated (RFC 9110 §5.6.1) and compare numerically.
	var first uint64
	var seen bool
	for _, v := range resp.Header[headerContentLength] {
		for part := range strings.SplitSeq(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return errInvalidContentLength
			}
			if !seen {
				first = n
				seen = true
			} else if n != first {
				return errInvalidContentLength
			}
		}
	}
	return nil
}

var errContentLengthInvalid = errors.New("invalid Content-Length in upstream response")

var errMalformedResponse = errors.New("malformed upstream response header")

// errSwitchedProtocols reports a 101, which is forbidden because the proxy
// forwards no Upgrade field and the connection no longer carries HTTP (RFC 9110 §7.8).
var errSwitchedProtocols = errors.New("server answered 101 Switching Protocols")

var errUpstreamRejectedAuth = errors.New("upstream proxy answered 407 Proxy Authentication Required")

// readUpstreamResponse reads one response from the upstream proxy; a 407 becomes
// errUpstreamRejectedAuth because it concerns this proxy's own credentials (RFC 9110 §11.7.2).
func readUpstreamResponse(upstreamReader *headReader, req *http.Request, pseudonym string) (*http.Response, error) {
	resp, err := readForwardableResponse(upstreamReader, req, pseudonym)
	if err == nil && resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, errUpstreamRejectedAuth
	}
	return resp, err
}

// readForwardableResponse reads one response and makes it fit to forward:
// validates Content-Length and header bytes, resolves a Transfer-Encoding /
// Content-Length conflict, removes hop-by-hop fields and adds Via and Date.
// It may return a 1xx interim response. Body.Close would read a rejected body to
// its end and can block, so the caller closes the connection instead.
func readForwardableResponse(upstreamReader *headReader, req *http.Request, pseudonym string) (*http.Response, error) {
	resp, err := upstreamReader.readResponse(req)
	if err != nil {
		// E2 (RFC 9112 §6.1): Go's ReadResponse has no typed error for an invalid
		// Content-Length, so match its error string and answer 502.
		if strings.Contains(err.Error(), "Content-Length") {
			return nil, errContentLengthInvalid
		}
		return nil, err
	}

	if resp.ProtoMajor != 1 || resp.StatusCode < 100 || resp.StatusCode > 599 {
		return nil, errMalformedResponse
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return nil, errSwitchedProtocols
	}

	// RFC 9112 §6.1: Transfer-Encoding frames the body, so remove Content-Length
	// before validating it.
	if cl := resp.Header.Get(headerContentLength); len(resp.TransferEncoding) > 0 && cl != "" {
		logTECLConflict("response", resp.TransferEncoding, cl)
		resp.Header.Del(headerContentLength)
		resp.ContentLength = -1
	}

	// E2 (RFC 9112 §6.1): reject invalid Content-Length as defense-in-depth.
	if pe := validateResponseContentLength(resp); pe != nil {
		return nil, errContentLengthInvalid
	}

	// Reject forbidden control octets in header names or values (RFC 9110 §5.5,
	// RFC 9112 §11.1).
	if pe := validateResponseHeaderBytes(resp); pe != nil {
		return nil, errMalformedResponse
	}

	// B1 (RFC 9110 §7.6.1): ReadResponse already turned Connection: close into resp.Close.
	removeResponseHops(resp)

	// B3 (RFC 9110 §11.7.2): Proxy-Authenticate is hop-by-hop; strip it.
	resp.Header.Del(headerProxyAuthenticate)
	resp.Header.Del("Proxy-Authentication-Info")

	// RFC 9110 §7.6.3: a forward proxy MUST add Via to responses.
	if opensTunnel(req, resp) {
		resp.Header.Add(headerVia, strings.TrimPrefix(resp.Proto, "HTTP/")+" "+pseudonym)
	} else {
		injectVia(resp.Header, resp.Proto, pseudonym)
	}

	// RFC 9112 §2.3: a proxy sends its own version.
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1

	// RFC 9110 §6.6.1: a proxy adds the time of receipt to a response without Date.
	if _, ok := resp.Header[headerDate]; !ok {
		resp.Header.Set(headerDate, time.Now().UTC().Format(http.TimeFormat))
	}

	return resp, nil
}

func opensTunnel(req *http.Request, resp *http.Response) bool {
	return req.Method == http.MethodConnect && resp.StatusCode/100 == 2
}

func isInterimResponse(resp *http.Response) bool {
	return resp.StatusCode >= 100 && resp.StatusCode < 200
}

// clientCannotParseInterim reports whether req is from an HTTP/1.0 client,
// which RFC 9110 §15.2 forbids sending a 1xx response.
func clientCannotParseInterim(req *http.Request) bool {
	return !req.ProtoAtLeast(1, 1)
}

func relayInterimResponse(client net.Conn, req *http.Request, resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	if clientCannotParseInterim(req) {
		return nil
	}
	resp.Close = false
	return writeResponseHead(client, resp, false)
}

func readThroughInterim(client net.Conn, req *http.Request, readOne func() (*http.Response, error), continued func()) (resp *http.Response, clientWriteErr, err error) {
	for {
		resp, readErr := readOne()
		if readErr != nil {
			return nil, nil, readErr
		}
		if !isInterimResponse(resp) {
			return resp, nil, nil
		}
		if resp.StatusCode == http.StatusContinue && continued != nil {
			continued()
		}
		if werr := relayInterimResponse(client, req, resp); werr != nil {
			return nil, werr, nil
		}
	}
}
