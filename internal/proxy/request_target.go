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

var errRequestTarget = errors.New("invalid request target")

func validRequestTarget(req *http.Request) bool {
	switch {
	case req.Method == http.MethodConnect:
		return true
	case req.RequestURI == "*":
		return req.Method == http.MethodOptions
	case strings.HasPrefix(req.RequestURI, "/"):
		return true
	default:
		return req.URL.IsAbs() && req.URL.Hostname() != ""
	}
}

// splitTarget returns where the authority of an origin-form or absolute-form
// target starts and where its path and query start. A "#" stays in the
// authority so net/http refuses it as part of the host.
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
// with "/" so net/http can parse it; writeRequest puts the original back (HTTP-19).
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

// pathToSend returns the path and query for the next server as the client sent
// them. An empty path becomes "/", or for OPTIONS "*" at an origin server and
// nothing at another proxy (RFC 9110 §4.2.3, RFC 9112 §3.2.4).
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

func writeRequest(conn io.Writer, req *http.Request, toProxy bool) error {
	w := &targetWriter{conn: conn, path: pathToSend(req, toProxy)}
	if toProxy {
		return req.WriteProxy(w)
	}
	return req.Write(w)
}

// targetWriter replaces net/http's one-octet path with path, because net/http
// would take an origin-form target starting with two slashes for an authority.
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
		return 0, err
	}
	return len(p), nil
}

func (w *targetWriter) ReadFrom(r io.Reader) (int64, error) { return io.Copy(w.conn, r) }

func hasControlByte(target string) bool {
	for i := range len(target) {
		if target[i] < ' ' || target[i] == 0x7f {
			return true
		}
	}
	return false
}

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
