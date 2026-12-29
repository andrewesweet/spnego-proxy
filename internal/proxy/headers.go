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

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		slog.Error("entropy source failure: crypto/rand is unavailable", "error", err)
		os.Exit(1)
	}
	return hex.EncodeToString(b)
}

// generateObfuscatedID returns a random RFC 7239 §6.3 obfuscated identifier.
func generateObfuscatedID() string {
	return "_" + randomHex(4)
}

func appendHeaderValue(header http.Header, key, value string) {
	values := slices.DeleteFunc(header.Values(key), func(v string) bool { return v == "" })
	header.Set(key, strings.Join(append(values, value), ", "))
}

func injectForwardingHeaders(req *http.Request, clientAddr string, fwdCfg ForwardingConfig) {
	if !fwdCfg.ForwardedEnabled && !fwdCfg.XForwardedForEnabled {
		return
	}

	if fwdCfg.ForwardedEnabled {
		obfID := generateObfuscatedID()
		entry := fmt.Sprintf("for=%s;proto=http", obfID)
		appendHeaderValue(req.Header, headerForwarded, entry)
	}

	if fwdCfg.XForwardedForEnabled {
		clientIP := extractHost(clientAddr)
		appendHeaderValue(req.Header, headerXForwardedFor, clientIP)
		req.Header.Set(headerXForwardedProto, schemeHTTP)
		req.Header.Set(headerXForwardedHost, req.Host)
	}
}

// GenerateViaPseudonym returns a unique pseudonym for this proxy instance, used in the Via header.
func GenerateViaPseudonym() string {
	return "spnego-proxy-" + randomHex(4)
}

func injectVia(header http.Header, proto, pseudonym string) {
	appendHeaderValue(header, headerVia, strings.TrimPrefix(proto, "HTTP/")+" "+pseudonym)
}

// writeConnectOK writes a raw CONNECT 2xx response. Per RFC 9110 §9.3.6 it has no
// body, and http.Response.Write would emit Content-Length: 0 and Connection:
// close, which clients like Bun and undici take literally and close before the
// TLS handshake.
func writeConnectOK(conn net.Conn, resp *http.Response) error {
	var buf strings.Builder
	fmt.Fprintf(&buf, "HTTP/%d.%d %d %s\r\n",
		resp.ProtoMajor, resp.ProtoMinor,
		resp.StatusCode, http.StatusText(resp.StatusCode))
	if err := resp.Header.WriteSubset(&buf, map[string]bool{
		headerContentLength: true, "Transfer-Encoding": true, headerTrailer: true,
	}); err != nil {
		return err
	}
	buf.WriteString("\r\n")
	_, err := io.WriteString(conn, buf.String())
	return err
}

// removeHopByHop deletes hop-by-hop fields shared by requests and responses
// (RFC 9110 §7.6.1), including Proxy-Connection (K3) and Upgrade (J2).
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

// net/http declares trailers before writing the head and merges received values
// into the same map on the last read, so apply the Connection options at both.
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
// forwarding (RFC 9110 §7.6.1, RFC 9112 §6.1, RFC 9110 §11.7.1) and keeps
// req.TransferEncoding so the upstream receives the original body framing.
func sanitizeHopByHop(req *http.Request) {
	header := req.Header

	removeHopByHop(header, header[headerConnection])
	header.Del(headerTrailer)
	// B2 (RFC 9110 §11.7.1): consume the client's Proxy-Authorization before injecting SPNEGO.
	header.Del(headerProxyAuthorization)
	req.Trailer = nil

	// E1 (RFC 9112 §6.1): with both Transfer-Encoding and Content-Length, remove
	// Content-Length to prevent request smuggling and close both connections.
	if cl := header.Get(headerContentLength); len(req.TransferEncoding) > 0 && cl != "" {
		logTECLConflict("request", req.TransferEncoding, cl)
		header.Del(headerContentLength)
		req.Close = true
	}
}

// writeMaxForwardsResponse sends a local 200 OK for a TRACE or OPTIONS request
// with Max-Forwards: 0 (RFC 9110 §7.6.2). A terminal TRACE echoes trace.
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
	if req.Method == http.MethodOptions {
		resp.Header.Set(headerAllow, allowMethods)
	} else {
		resp.Header.Set(headerContentType, "message/http")
		resp.Body = io.NopCloser(bytes.NewReader(trace))
		resp.ContentLength = int64(len(trace))
	}
	_ = resp.Write(conn)
}
