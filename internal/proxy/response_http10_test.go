package proxy

import "testing"

// RFC 9112 §6.1: Transfer-Encoding in an HTTP/1.0 response is faulty framing.
func TestHTTP10TransferEncodingRefused(t *testing.T) {
	checkUnusableResponse(t, "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
}
