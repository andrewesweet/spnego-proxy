package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// logTECLConflict logs the Transfer-Encoding / Content-Length conflict
// resolution warning per RFC 9110 §6.2. direction is "request" or "response".
func logTECLConflict(direction string, te []string, cl string) {
	slog.Warn("TE/CL conflict resolved",
		"direction", direction,
		"action", "removed Content-Length per RFC 9110 §6.2",
		"transfer_encoding", te,
		"content_length", cl)
}

// validateResponseHeaderBytes scans every upstream-emitted header field name
// and value for octets that RFC 9110 §5.5 / RFC 9112 §11.1 forbid: bare CR,
// bare LF, NUL, and other ASCII control characters (octets 0x00-0x08,
// 0x0A-0x1F, excluding HTAB 0x09). The presence of any such octet inside a
// post-parse value indicates either a malformed upstream emitter or a
// response-splitting attempt; either way the proxy MUST NOT relay it.
// Returns a non-nil *proxyError to reject the response with 502.
//
// Field names are validated against the RFC 9110 §5.1 tchar production so
// that header lines with control characters in the name are also rejected.
//
// These checks duplicate golang.org/x/net/http/httpguts.ValidHeaderField*,
// but that package transitively imports golang.org/x/net/idna →
// golang.org/x/text, which is otherwise not a dependency. The ASCII byte
// scans below are trivial, allocation-free, and keep the dependency
// surface of this security-sensitive proxy minimal.
//
// Note: when an upstream emits a value containing a clean "\r\n" sequence
// followed by another well-formed "Name: value" pair, Go's textproto parser
// splits them into two distinct headers — this is indistinguishable from
// an intentional dual-header response and cannot be detected here.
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

// isValidFieldName reports whether name contains only RFC 9110 §5.1 tchar
// characters. Used to reject upstream response header names containing
// control characters introduced via a response-splitting attempt.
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

// hasForbiddenFieldValueByte reports whether v contains any octet forbidden
// in an HTTP field-value per RFC 9110 §5.5: NUL, CR, LF, and other ASCII
// control characters (0x00-0x08, 0x0A-0x1F). HTAB (0x09) is permitted.
// obs-text (0x80-0xFF) is also permitted because senders MAY emit it and
// recipients SHOULD pass it through.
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

// validateResponseContentLength checks the upstream response for invalid
// Content-Length values per RFC 9112 §6.1. It returns a non-nil *proxyError
// when the response must be rejected with 502.
func validateResponseContentLength(resp *http.Response) *proxyError {
	// Collect all individual values; headers may be comma-separated per
	// RFC 9110 §5.6.1. Compare numerically so that semantically equal
	// values like "042" and "42" are not rejected.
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

// errContentLengthInvalid is a sentinel error returned by readForwardableResponse
// when the response has an invalid Content-Length header, either
// detected by Go's ReadResponse or by validateResponseContentLength.
var errContentLengthInvalid = errors.New("invalid Content-Length in upstream response")

// errMalformedResponse is a sentinel error returned by readForwardableResponse
// when the response contains a malformed header field name or
// forbidden control octet in a header value (RFC 9110 §5.5 / RFC 9112 §11.1).
var errMalformedResponse = errors.New("malformed upstream response header")

// errSwitchedProtocols is a sentinel error returned by readForwardableResponse
// for a 101. The proxy forwards no Upgrade field, so no server may answer with
// it (RFC 9110 §7.8), and its connection no longer carries HTTP.
var errSwitchedProtocols = errors.New("server answered 101 Switching Protocols")

// errUpstreamRejectedAuth is a sentinel error returned by readUpstreamResponse
// when the upstream proxy answers 407: it refused this proxy's credentials.
var errUpstreamRejectedAuth = errors.New("upstream proxy answered 407 Proxy Authentication Required")

// readUpstreamResponse reads one response from the upstream proxy with
// readForwardableResponse. A 407 becomes errUpstreamRejectedAuth: it concerns
// this proxy's own credentials (RFC 9110 §11.7.2), so the client could not act
// on it.
func readUpstreamResponse(upstreamReader *headReader, req *http.Request, pseudonym string) (*http.Response, error) {
	resp, err := readForwardableResponse(upstreamReader, req, pseudonym)
	if err == nil && resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, errUpstreamRejectedAuth
	}
	return resp, err
}

// readForwardableResponse reads one HTTP response, from the upstream proxy or
// from a direct target, and makes it fit to forward: it validates the
// Content-Length and header bytes, resolves a Transfer-Encoding /
// Content-Length conflict, removes hop-by-hop fields and adds Via and a missing
// Date.
//
// The response it returns may be a 1xx interim response: http.ReadResponse
// does not read past one (only http.Transport does), so relay loops that must
// reach the final response go through readThroughInterim.
//
// On success it returns the parsed response (caller must close Body).
// On Content-Length errors it returns errContentLengthInvalid so the caller
// can send a 502. Other parse failures are returned unchanged for callers to
// pass to classifyResponseError. The body of a rejected response is not closed,
// because Close reads it to its end; the caller closes the connection.
func readForwardableResponse(upstreamReader *headReader, req *http.Request, pseudonym string) (*http.Response, error) {
	resp, err := upstreamReader.readResponse(req)
	if err != nil {
		// E2 (RFC 9112 §6.1): Go's ReadResponse rejects responses
		// with invalid Content-Length (e.g. non-numeric values,
		// conflicting duplicates). Detect this so callers return 502
		// instead of raw-relaying the malformed response.
		//
		// The match on the error string is deliberate: Go's
		// net/http does not export a typed error for this case.
		// If the wording changes in a future Go release, the
		// error is returned unchanged and handled as a generic parse failure.
		// The response remains rejected by handleUpstreamResponseError.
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

	// RFC 9112 §6.1: if both Transfer-Encoding and Content-Length
	// are present in the response, Transfer-Encoding frames the body whatever
	// Content-Length says, so remove Content-Length before validating it.
	if cl := resp.Header.Get(headerContentLength); len(resp.TransferEncoding) > 0 && cl != "" {
		logTECLConflict("response", resp.TransferEncoding, cl)
		resp.Header.Del(headerContentLength)
		// Reset to -1 so resp.Write uses chunked framing instead
		// of a fixed-length body derived from the removed header.
		resp.ContentLength = -1
	}

	// E2 (RFC 9112 §6.1): reject responses with invalid Content-Length.
	// Defense-in-depth: Go's ReadResponse currently rejects most
	// invalid Content-Length values before this point, but our
	// validator catches edge cases (e.g. comma-separated differing
	// values) and guards against future Go stdlib changes.
	if pe := validateResponseContentLength(resp); pe != nil {
		return nil, errContentLengthInvalid
	}

	// RFC 9110 §5.5 / RFC 9112 §11.1: reject responses whose header field
	// names or values contain forbidden control octets (response-splitting
	// defence-in-depth). Go's textproto parser already rejects most such
	// content, but a bare CR mid-value or a NUL byte can survive parsing.
	if pe := validateResponseHeaderBytes(resp); pe != nil {
		return nil, errMalformedResponse
	}

	// B1 (RFC 9110 §7.6.1): ReadResponse has already turned Connection: close
	// into resp.Close, so removing the header does not lose the signal.
	removeResponseHops(resp)

	// B3 (RFC 9110 §11.7.2): Proxy-Authenticate is hop-by-hop — it applies
	// only between the client and the next inbound proxy. Strip it before
	// relaying the response downstream.
	resp.Header.Del(headerProxyAuthenticate)
	resp.Header.Del("Proxy-Authentication-Info")

	// RFC 9110 §7.6.3: a forward proxy MUST add Via to responses.
	if opensTunnel(req, resp) {
		// Keep each received line on a successful CONNECT, including Via.
		resp.Header.Add(headerVia, strings.TrimPrefix(resp.Proto, "HTTP/")+" "+pseudonym)
	} else {
		injectVia(resp.Header, resp.Proto, pseudonym)
	}

	// RFC 9112 §2.3: a proxy sends its own version. ReadResponse has already
	// used the received one to frame the body and to set resp.Close.
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1

	// RFC 9110 §6.6.1: a proxy adds the time of receipt to a response without
	// Date.
	if _, ok := resp.Header[headerDate]; !ok {
		resp.Header.Set(headerDate, time.Now().UTC().Format(http.TimeFormat))
	}

	return resp, nil
}

// opensTunnel reports whether resp starts a tunnel. Such a response has no body,
// and its framing fields mean nothing (RFC 9110 §9.3.6).
func opensTunnel(req *http.Request, resp *http.Response) bool {
	return req.Method == http.MethodConnect && resp.StatusCode/100 == 2
}

// isInterimResponse reports whether resp is a 1xx interim response that the
// proxy must relay or drop before reading the final response.
// readForwardableResponse has already refused a 101.
func isInterimResponse(resp *http.Response) bool {
	return resp.StatusCode >= 100 && resp.StatusCode < 200
}

// clientCannotParseInterim reports whether the client that sent req cannot
// parse a 1xx response. RFC 9110 §15.2 forbids sending one to an HTTP/1.0
// client, while any HTTP/1.1-or-later client MUST be able to accept one it did
// not ask for.
func clientCannotParseInterim(req *http.Request) bool {
	return !req.ProtoAtLeast(1, 1)
}

// relayInterimResponse relays one interim response to the client, or drops it
// when the client speaks HTTP/1.0 (RFC 9110 §15.2). resp must already carry
// the proxy's Via header, which RFC 9110 §7.6.3 requires on every forwarded
// response. A write error means the client connection is gone.
func relayInterimResponse(client net.Conn, req *http.Request, resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	if clientCannotParseInterim(req) {
		return nil
	}
	resp.Close = false // the final response decides
	return writeResponseHead(client, resp, false)
}

// Request.Write closes its input even on a failed write. The net/http body
// would drain unread content then, possibly waiting forever for a client.
// Only the session owns that input. EOF includes the last chunk and trailers.
type uploadBody struct {
	io.Reader
	done bool
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.done = errors.Is(err, io.EOF)
	return n, err
}
func (*uploadBody) Close() error { return nil }

func consumed(req *http.Request) bool {
	if b, ok := req.Body.(*uploadBody); ok {
		return b.done
	}
	return req.Body == nil || req.Body == http.NoBody
}

// exchangeRequest reads responses while an Expect upload is being written, so
// a client waiting for 100 Continue can receive it before sending its body.
// Other requests retain the synchronous write-before-read path.
func exchangeRequest(client net.Conn, clientReader *headReader, upstream *responseConn, req *http.Request, writeRequest func() error, readOne func() (*http.Response, error)) (resp *http.Response, requestWriteErr, clientWriteErr, err error) {
	if !consumed(req) {
		req.Body = &uploadBody{Reader: req.Body}
	}
	expectContinue := false
	for _, value := range req.Header.Values("Expect") {
		for token := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "100-continue") {
				expectContinue = true
				break
			}
		}
	}
	if req.Body == nil || req.Body == http.NoBody || !expectContinue {
		if requestWriteErr = writeRequest(); requestWriteErr != nil {
			return
		}
		resp, clientWriteErr, err = readThroughInterim(client, req, readOne, nil)
		return
	}

	upstream.startUpload(clientReader)
	written := make(chan error, 1)
	go func() {
		writeErr := writeRequest()
		upstream.uploadDone()
		if writeErr != nil {
			// Wake a response read if the upload fails without a response.
			upstream.abortRead()
		}
		written <- writeErr
	}()
	resp, clientWriteErr, err = readThroughInterim(client, req, readOne, func() { upstream.bodyExpected.Store(true) })
	select {
	case requestWriteErr = <-written:
	default:
		// A final response (for example 417) or a read/relay failure can
		// arrive while the client still withholds its body. Unblock both
		// possible upload waits and join before either reader is reused.
		_ = client.SetReadDeadline(time.Now())
		_ = upstream.SetWriteDeadline(time.Now())
		requestWriteErr = <-written
		if requestWriteErr == nil {
			// The write completed before cancellation took effect, but the
			// response still beat the upload. The upstream may have answered
			// without reading the body (RFC 9110 §10.1.1 allows an early 417),
			// so any body bytes it never consumed stay ahead of the next
			// request: the connection must not be reused.
			_ = client.SetReadDeadline(time.Time{})
			_ = upstream.SetWriteDeadline(time.Time{})
			if resp != nil {
				resp.Close = true
			}
		} else if resp == nil {
			// Report the response/relay failure that caused cancellation.
			requestWriteErr = nil
		}
	}
	// A failed/cancelled upload must not prevent reading an early final body.
	clientReader.src.received = nil
	upstream.resumeRead()
	if resp != nil && requestWriteErr != nil {
		// Preserve an early final response, but never reuse its incomplete
		// request stream, even if the upload failed before we could cancel it.
		resp.Close = true
		requestWriteErr = nil
	}
	return
}

// readThroughInterim reads responses with readOne until the final response
// arrives. Every 1xx is interim (RFC 9110 §15.2): it is relayed
// to an HTTP/1.1 client and dropped for an HTTP/1.0 client, and then the read
// continues, because the final response to the request is still outstanding.
// Draining this way keeps the upstream reader aligned with the client's
// request stream, so a following request on a reused connection is answered by
// its own response.
//
// readOne returns one response from readForwardableResponse: its header bytes
// must be validated, because an interim response is serialized by hand.
// continued, if not nil, is called before a 100 (Continue) is relayed. The
// returned clientWriteErr reports a failed write of an interim response to the
// client; err reports any other failure. Both are nil on success.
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
