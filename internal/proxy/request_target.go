package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// errRequestTarget says all about a refused target that may be logged.
var errRequestTarget = errors.New("invalid request target")

func validRequestTarget(req *http.Request) bool {
	switch {
	case req.Method == http.MethodConnect:
		// validateRequest checks the authority and port together.
		return true
	case req.RequestURI == "*":
		return req.Method == http.MethodOptions
	case strings.HasPrefix(req.RequestURI, "/"):
		return true // Includes paths starting with two slashes.
	default:
		return req.URL.IsAbs() && req.URL.Hostname() != ""
	}
}

// splitTarget returns the positions where the authority of an origin-form or
// absolute-form target starts and where its path and query start. All that
// follows the authority belongs to the path and query, also a "#". It reports
// false for any other target. The proxy refuses those, except "*".
//
// A "#" does not end the authority here, so net/http refuses it as a part of
// the host. Such a target has no path that could be passed on unchanged.
func splitTarget(target string) (authority, path int, ok bool) {
	if strings.HasPrefix(target, "/") {
		return 0, 0, true
	}
	scheme, rest, ok := strings.Cut(target, "://")
	if !ok || strings.ContainsAny(scheme, ":/?#") {
		return 0, 0, false
	}
	authority = len(scheme) + len("://")
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		return authority, authority + i, true
	}
	return authority, len(target), true
}

// hideTargetPath replaces the path and query of the target in a request head
// with "/". net/http refuses some octets there and encodes others, but the next
// server must get what the client sent (HTTP-19). The caller keeps target, and
// writeRequest puts the path and query back.
func hideTargetPath(head []byte, method, target string) []byte {
	if method == http.MethodConnect {
		return head
	}
	_, path, ok := splitTarget(target)
	if !ok {
		return head
	}
	start := len(method) + len(" ")
	return slices.Replace(head, start+path, start+len(target), '/')
}

// pathToSend returns the path and query for the next server, as the client sent
// them. An empty path becomes "/", but not for OPTIONS: without a path it asks
// about the server as a whole and with "/" about one resource (RFC 9110
// §4.2.3). An origin server gets "*" then (RFC 9112 §3.2.4), another proxy the
// target as it is.
func pathToSend(req *http.Request, toProxy bool) string {
	_, start, ok := splitTarget(req.RequestURI)
	path := req.RequestURI[start:]
	switch {
	case !ok, strings.HasPrefix(path, "/"), req.Method == http.MethodOptions && toProxy:
		return path
	case req.Method == http.MethodOptions && path == "":
		return "*"
	}
	return "/" + path
}

// writeRequest writes req, which readRequest returned, to another proxy or to an
// origin server.
func writeRequest(conn io.Writer, req *http.Request, toProxy bool) error {
	w := &targetWriter{conn: conn, path: pathToSend(req, toProxy)}
	if toProxy {
		return req.WriteProxy(w)
	}
	return req.Write(w)
}

// targetWriter passes on a request that net/http writes and puts path in the
// place of its one-octet path. net/http cannot do that itself: it would take an
// origin-form target that starts with two slashes for an authority.
type targetWriter struct {
	conn io.Writer
	path string
	done bool
}

func (w *targetWriter) Write(p []byte) (int, error) {
	if w.done {
		return w.conn.Write(p)
	}
	// net/http formats the request line at once, and a bufio.Writer does not
	// split what comes first. So the line is complete.
	at := bytes.Index(p, []byte(" HTTP/1.1"+crlf)) - 1
	if at < 0 || p[at] != '/' && p[at] != '*' {
		return 0, errors.New("no request target to replace")
	}
	w.done = true
	buf := relayBufferPool.Get().(*[]byte)
	defer relayBufferPool.Put(buf)
	out := append((*buf)[:0], p[:at]...)
	out = append(out, w.path...)
	out = append(out, p[at+1:]...)
	if _, err := w.conn.Write(out); err != nil {
		return 0, err // the count would be about other bytes than p
	}
	return len(p), nil
}

// ReadFrom keeps the way of the connection to copy a body.
func (w *targetWriter) ReadFrom(r io.Reader) (int64, error) { return io.Copy(w.conn, r) }

// hasControlByte reports whether target holds a control character. No form of
// target allows one.
func hasControlByte(target string) bool {
	for i := range len(target) {
		if target[i] < ' ' || target[i] == 0x7f {
			return true
		}
	}
	return false
}

// A CONNECT target is one authority. On malformed input even a slash
// may precede user information. For other methods preserve path and query.
func targetWithoutUserinfo(method, target string) string {
	if method == http.MethodConnect {
		return target[strings.LastIndexByte(target, '@')+1:]
	}
	start, end, ok := splitTarget(target)
	if !ok {
		return target
	}
	if at := strings.LastIndexByte(target[start:end], '@'); at >= 0 {
		return target[:start] + target[start+at+1:]
	}
	return target
}

// net/http can quote the request line. Even the inner error of a
// *url.Error can quote part of the target, such as a port or escape.
func requestReadLogError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return errRequestTarget.Error()
	}
	// readRequest marks all net/http parse errors as malformed. Keep
	// our own framing diagnostics and transport errors separate.
	if !errors.Is(err, errMalformedRequest) {
		return err.Error()
	}
	for _, reason := range []error{errRequestTarget, errBareRequestLF, errBareRequestCR, errConflictingRequestFraming, errHostField} {
		if errors.Is(err, reason) {
			return reason.Error()
		}
	}
	return errMalformedRequest.Error()
}
