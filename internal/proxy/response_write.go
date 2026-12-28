package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// relayResponse writes resp, the answer to resp.Request, to the client. When
// the server stops part-way through a body that only the end of the connection
// delimits, an orderly close would make the message look complete (RFC 9112
// §8), so the client connection is reset instead. server is the connection that
// the body comes from.
func relayResponse(conn net.Conn, resp *http.Response, server *responseConn) error {
	if endsAtHead(resp) {
		return writeResponseHead(conn, resp, resp.StatusCode != http.StatusNoContent)
	}
	if !resp.Request.ProtoAtLeast(1, 1) {
		// RFC 9112 §6.1: an HTTP/1.0 client gets no Transfer-Encoding. The end
		// of the connection delimits the decoded body.
		resp.TransferEncoding = nil
	}
	endsWithConnection := delimitedByClose(resp)
	// Arm the reset before sending a close-delimited CONNECT refusal.
	// At the drain deadline even process exit can close the socket
	// before this goroutine sees a read or write failure.
	tc, tcp := transportOf(conn).(*net.TCPConn)
	armed := tcp && endsWithConnection && resp.Request.Method == http.MethodConnect
	if armed {
		_ = tc.SetLinger(0)
	}
	out := newResponseBuffer(conn)
	server.beforeWait = out.flush
	err := resp.Write(out)
	server.beforeWait = nil
	if ferr := out.flush(); err == nil {
		err = ferr
	}
	out.release()
	if tcp && err != nil && endsWithConnection {
		resetConn(tc)
	} else if armed {
		_ = tc.SetLinger(-1)
	}
	return err
}

// delimitedByClose reports whether only the end of the connection ends the body.
func delimitedByClose(resp *http.Response) bool {
	return resp.ContentLength < 0 && len(resp.TransferEncoding) == 0
}

// endsAtHead reports whether resp ends at the empty line after its header
// section, whatever framing fields it carries (RFC 9112 §6.3).
func endsAtHead(resp *http.Response) bool {
	return resp.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
}

// writeResponseHead writes a response that has no body. Response.Write cannot
// do it: it drops the Content-Length of a 304, sends a last chunk after a
// chunked 204 or 304, and announces a close for a HEAD response without
// Content-Length. The caller must have validated the header bytes.
func writeResponseHead(w io.Writer, resp *http.Response, withLength bool) error {
	code := strconv.Itoa(resp.StatusCode)
	reason := strings.TrimPrefix(strings.TrimPrefix(resp.Status, code), " ")
	var buf strings.Builder
	fmt.Fprintf(&buf, "HTTP/%d.%d %s %s\r\n", resp.ProtoMajor, resp.ProtoMinor, code, reason)
	if err := resp.Header.WriteSubset(&buf, map[string]bool{
		headerContentLength: !withLength,
		"Transfer-Encoding": true,
		headerTrailer:       true,
	}); err != nil {
		return err
	}
	if resp.Close {
		buf.WriteString("Connection: close\r\n")
	}
	buf.WriteString("\r\n")
	_, err := io.WriteString(w, buf.String())
	return err
}
