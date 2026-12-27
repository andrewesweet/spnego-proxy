package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// keepEmptyOptionsPath makes req keep a request target without a path when it
// is written, if it is an OPTIONS request. OPTIONS without a path asks about
// the server as a whole and OPTIONS with "/" about one resource (RFC 9110
// §4.2.3), but net/http writes "/" for both. An origin server gets "*"
// (RFC 9112 §3.2.4), another proxy the target as the client sent it.
func keepEmptyOptionsPath(req *http.Request, toProxy bool) {
	if req.Method != http.MethodOptions || req.URL.Host == "" || req.URL.Path != "" {
		return
	}
	if toProxy {
		target, _, _ := strings.Cut(req.RequestURI, "?")
		_, authority, _ := strings.Cut(target, "://")
		// RFC 9110 §4.2.4: userinfo is not passed on.
		req.URL.Opaque = "//" + authority[strings.LastIndexByte(authority, '@')+1:]
	} else if req.URL.RawQuery == "" && !req.URL.ForceQuery {
		req.URL.Opaque = "*"
	}
}

// Keep paths and queries intact. For CONNECT or a malformed target
// without a host, the last @ is the only reliable boundary for logging.
func targetWithoutUserinfo(req *http.Request) string {
	target := req.RequestURI
	if !strings.Contains(target, "@") {
		return target
	}
	if req.Method == http.MethodConnect || !strings.HasPrefix(target, "/") && req.URL.Hostname() == "" {
		return target[strings.LastIndexByte(target, '@')+1:]
	}
	if req.URL.User == nil {
		return target
	}
	// Use the original spelling of the scheme and escaped path.
	scheme, rest, ok := strings.Cut(target, "://")
	if !ok {
		return target[strings.LastIndexByte(target, '@')+1:]
	}
	authority := rest
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	return scheme + "://" + rest[strings.LastIndexByte(authority, '@')+1:]
}

// net/http can quote the request line. Even the inner error of a
// *url.Error can quote part of the target, such as a port or escape.
func requestReadLogError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "invalid request target"
	}
	if isExpectedCloseError(err) || isTimeoutError(err) || errors.Is(err, io.ErrUnexpectedEOF) {
		return err.Error()
	}
	return "malformed request"
}
