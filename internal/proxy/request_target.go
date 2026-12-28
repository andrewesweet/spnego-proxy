package proxy

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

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

// A CONNECT target is one authority. On malformed input even a slash
// may precede user information. For other methods preserve path and query.
func targetWithoutUserinfo(method, target string) string {
	if method == http.MethodConnect {
		return target[strings.LastIndexByte(target, '@')+1:]
	}
	if !strings.Contains(target, "@") {
		return target
	}
	scheme, _, ok := strings.Cut(target, "://")
	if !ok || strings.ContainsAny(scheme, ":/?#") {
		return target
	}
	start := len(scheme) + len("://")
	authority := target[start:]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		return target[:start] + target[start+at+1:]
	}
	return target
}

// net/http can quote the request line. Even the inner error of a
// *url.Error can quote part of the target, such as a port or escape.
func requestReadLogError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "invalid request target"
	}
	// readRequest marks all net/http parse errors as malformed. Keep
	// our own framing diagnostics and transport errors separate.
	if !errors.Is(err, errMalformedRequest) {
		return err.Error()
	}
	for _, reason := range []error{errBareRequestLF, errBareRequestCR, errConflictingRequestFraming, errHostField} {
		if errors.Is(err, reason) {
			return reason.Error()
		}
	}
	return errMalformedRequest.Error()
}
