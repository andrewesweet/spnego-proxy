package proxy

import (
	"net/http"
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
