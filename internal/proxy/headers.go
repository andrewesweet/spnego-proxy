package proxy

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
)

// randomHex returns n random bytes encoded as 2*n lowercase hex characters.
// If the OS entropy source is unavailable, the process exits immediately.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		slog.Error("entropy source failure: crypto/rand is unavailable", "error", err)
		os.Exit(1)
	}
	return hex.EncodeToString(b)
}

// generateObfuscatedID returns a random RFC 7239 §6.3 obfuscated identifier
// of the form "_xxxxxxxx" (underscore followed by 8 lowercase hex characters).
// Using 4 random bytes gives 2^32 unique values — sufficient to avoid
// collisions in practice while keeping the identifier short.
func generateObfuscatedID() string {
	return "_" + randomHex(4)
}

// appendHeaderValue appends value to the comma-separated header identified by
// key. A header sent on several field lines becomes one line that keeps every
// value in order (RFC 9110 §5.3).
func appendHeaderValue(header http.Header, key, value string) {
	values := slices.DeleteFunc(header.Values(key), func(v string) bool { return v == "" })
	header.Set(key, strings.Join(append(values, value), ", "))
}

// injectForwardingHeaders adds RFC 7239 Forwarded and/or de-facto
// X-Forwarded-* headers to the request according to fwdCfg. It is called
// after sanitizeHopByHop so that any client-supplied hop-by-hop headers have
// already been stripped before we append our own values.
func injectForwardingHeaders(req *http.Request, clientAddr string, fwdCfg ForwardingConfig) {
	if !fwdCfg.ForwardedEnabled && !fwdCfg.XForwardedForEnabled {
		return
	}

	// H1: RFC 7239 Forwarded header.
	if fwdCfg.ForwardedEnabled {
		obfID := generateObfuscatedID()
		entry := fmt.Sprintf("for=%s;proto=http", obfID)
		appendHeaderValue(req.Header, headerForwarded, entry)
	}

	// H2/H3/H4
	if fwdCfg.XForwardedForEnabled {
		clientIP := extractHost(clientAddr)
		// H2
		appendHeaderValue(req.Header, headerXForwardedFor, clientIP)
		req.Header.Set(headerXForwardedProto, schemeHTTP)
		req.Header.Set(headerXForwardedHost, req.Host)
	}
}

// GenerateViaPseudonym returns a unique pseudonym for this proxy instance,
// used in the Via header to identify this specific process. The format is
// "spnego-proxy-<8-hex-chars>", providing 2^32 unique identifiers — sufficient
// for loop detection across chains of spnego-proxy instances.
func GenerateViaPseudonym() string {
	return "spnego-proxy-" + randomHex(4)
}

// injectVia appends a Via header entry to the given HTTP headers per
// RFC 9110 §7.6.3. The entry identifies this proxy instance using the
// protocol version received and the proxy's pseudonym.
func injectVia(header http.Header, proto, pseudonym string) {
	appendHeaderValue(header, headerVia, strings.TrimPrefix(proto, "HTTP/")+" "+pseudonym)
}

// writeConnectOK writes a raw CONNECT 2xx response to conn without using
// http.Response.Write, which would emit Content-Length: 0 and Connection:
// close headers. Per RFC 9110 §9.3.6, a successful CONNECT response consists
// only of a status line and optional headers — there is no message body, so
// Content-Length is semantically meaningless. HTTP clients like Bun and undici
// interpret Content-Length: 0 literally and close the connection before the
// TLS handshake can begin.
func writeConnectOK(conn net.Conn, resp *http.Response) error {
	var buf strings.Builder
	fmt.Fprintf(&buf, "HTTP/%d.%d %d %s\r\n",
		resp.ProtoMajor, resp.ProtoMinor,
		resp.StatusCode, http.StatusText(resp.StatusCode))
	// The response reader already removed hop-by-hop fields. Preserve
	// the remaining fields, including repeats, without framing the tunnel.
	if err := resp.Header.WriteSubset(&buf, map[string]bool{
		headerContentLength: true, "Transfer-Encoding": true, headerTrailer: true,
	}); err != nil {
		return err
	}
	buf.WriteString("\r\n")
	_, err := io.WriteString(conn, buf.String())
	return err
}

// removeHopByHop deletes the hop-by-hop fields that requests and responses
// share (RFC 9110 §7.6.1): every field that Connection names, Connection
// itself, and the well-known ones, including the non-standard
// Proxy-Connection (K3) and the unsupported Upgrade (J2).
func removeHopByHop(header http.Header, connection []string) {
	for _, v := range connection {
		for name := range strings.SplitSeq(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range []string{
		headerConnection, headerKeepAlive, headerProxyConnection,
		headerTE, headerUpgrade,
	} {
		header.Del(name)
	}
}

// net/http declares trailers before writing the head, then merges the
// received values into the same map on the last read. Apply the original
// Connection options at both points, including to undeclared late fields.
func removeResponseHops(resp *http.Response) {
	connection := resp.Header[headerConnection]
	removeHopByHop(resp.Header, connection)
	if resp.Trailer != nil {
		removeHopByHop(resp.Trailer, connection)
		resp.Body = &trailerFilter{resp.Body, resp.Trailer, connection}
	}
}

type trailerFilter struct {
	io.ReadCloser
	trailer    http.Header
	connection []string
}

func (f *trailerFilter) Read(p []byte) (int, error) {
	n, err := f.ReadCloser.Read(p)
	if err == io.EOF {
		removeHopByHop(f.trailer, f.connection)
	}
	return n, err
}

// sanitizeHopByHop removes hop-by-hop headers from the request before
// forwarding to the upstream proxy per RFC 9110 §7.6.1. It also handles
// the Transfer-Encoding / Content-Length conflict (RFC 9112 §6.1) and
// strips the client's Proxy-Authorization (RFC 9110 §11.7.1).
//
// The function accepts *http.Request (not bare http.Header) because Go's
// ReadRequest moves Transfer-Encoding into req.TransferEncoding and
// Trailer into req.Trailer, removing both from req.Header. We clear
// req.Trailer so WriteProxy does not re-emit it. We intentionally
// preserve req.TransferEncoding so the proxy relays the body framing
// (e.g. chunked) to the upstream — clearing it would break body
// forwarding.
func sanitizeHopByHop(req *http.Request) {
	header := req.Header

	removeHopByHop(header, header[headerConnection])
	header.Del(headerTrailer)
	// B2 (RFC 9110 §11.7.1): consume the client's Proxy-Authorization before
	// the proxy injects its own SPNEGO token after this function returns.
	header.Del(headerProxyAuthorization)
	req.Trailer = nil // ReadRequest moves Trailer into this field

	// E1 (RFC 9112 §6.1): when both Transfer-Encoding and Content-Length
	// are present, remove Content-Length to prevent request smuggling, and
	// close both connections after the exchange.
	// ReadRequest moves Transfer-Encoding into req.TransferEncoding, so
	// we check that field rather than the header map.
	if cl := header.Get(headerContentLength); len(req.TransferEncoding) > 0 && cl != "" {
		logTECLConflict("request", req.TransferEncoding, cl)
		header.Del(headerContentLength)
		req.Close = true
	}
}

// writeMaxForwardsResponse sends a local 200 OK response when a TRACE or
// OPTIONS request arrives with Max-Forwards: 0 per RFC 9110 §7.6.2. This
// proxy is the designated final recipient for that request; it MUST NOT
// forward it further.
//
// A terminal TRACE echoes the screened original head before any rewrites.
func writeMaxForwardsResponse(conn net.Conn, req *http.Request, trace []byte) {
	resp := &http.Response{
		StatusCode: http.StatusOK,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			headerContentType: {contentTypeTextUTF8},
			headerConnection:  {connectionClose},
		},
		Body: http.NoBody,
	}
	// OPTIONS: advertise the request methods this proxy accepts.
	if req.Method == http.MethodOptions {
		resp.Header.Set(headerAllow, allowMethods)
	} else {
		resp.Header.Set(headerContentType, "message/http")
		resp.Body = io.NopCloser(bytes.NewReader(trace))
		resp.ContentLength = int64(len(trace))
	}
	_ = resp.Write(conn)
}
