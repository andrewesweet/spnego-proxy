package proxy

import (
	"errors"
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

// targetWithoutUserinfo keeps the raw spelling of the target for diagnostics
// and TRACE. Like net/url, split at the last @ in the authority. A CONNECT
// target can be just an authority, even when validation will reject it.
func targetWithoutUserinfo(method, target string) string {
	if !strings.Contains(target, "@") {
		return target
	}
	start := 0
	if scheme, _, ok := strings.Cut(target, "://"); ok && !strings.ContainsAny(scheme, ":/?#") {
		start = len(scheme) + len("://")
	} else if method != http.MethodConnect {
		return target
	} else if strings.HasPrefix(target, "//") {
		start = len("//")
	}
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
