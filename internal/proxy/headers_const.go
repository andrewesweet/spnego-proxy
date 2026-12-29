package proxy

const (
	headerForwarded          = "Forwarded"
	headerXForwardedFor      = "X-Forwarded-For"
	headerXForwardedProto    = "X-Forwarded-Proto"
	headerXForwardedHost     = "X-Forwarded-Host"
	headerVia                = "Via"
	headerDate               = "Date"
	headerConnection         = "Connection"
	headerKeepAlive          = "Keep-Alive"
	headerProxyConnection    = "Proxy-Connection"
	headerTE                 = "TE"
	headerTrailer            = "Trailer"
	headerUpgrade            = "Upgrade"
	headerProxyAuthorization = "Proxy-Authorization"
	headerProxyAuthenticate  = "Proxy-Authenticate"
	headerContentLength      = "Content-Length"
	headerContentType        = "Content-Type"
	headerAllow              = "Allow"
	headerMaxForwards        = "Max-Forwards"
	headerUserAgent          = "User-Agent"
	headerProxyStatus        = "Proxy-Status"
)

const (
	negotiateScheme     = "Negotiate " // RFC 4559: trailing SP required
	connectionClose     = "close"
	contentTypeTextUTF8 = "text/plain; charset=utf-8"
	proxyStatusPrefix   = "spnego-proxy; error=" // RFC 9209: trailing '=' required
	schemeHTTP          = "http"
	allowMethods        = "GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT" // PATCH per RFC 5789 §3.1
)
