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
	tc, tcp := transportOf(conn).(*net.TCPConn)
	armed := tcp && endsWithConnection && resp.Request.Method == http.MethodConnect
	if armed {
		_ = tc.SetLinger(0)
	}
	// A client that still sends a body may read nothing until it has sent it all.
	bodiless := resp.Request.Body == nil || resp.Request.Body == http.NoBody
	if bodiless && resp.Request.Method != http.MethodConnect && (resp.ContentLength < 0 || resp.ContentLength > responseBufferSize) {
		room := newSendRoom(conn, server)
		defer room.end()
		conn = boundWrites(conn, room)
	}
	err := server.writeBuffered(conn, resp.Write)
	if tcp && err != nil && endsWithConnection {
		resetConn(tc)
	} else if armed {
		_ = tc.SetLinger(-1)
	}
	return err
}

func delimitedByClose(resp *http.Response) bool {
	return resp.ContentLength < 0 && len(resp.TransferEncoding) == 0
}

// endsAtHead reports whether resp ends at the empty line after its header
// section, whatever framing fields it carries (RFC 9112 §6.3).
func endsAtHead(resp *http.Response) bool {
	return resp.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
}

// writeResponseHead writes a response that has no body. Response.Write
// mishandles 304, chunked 204 or 304, and HEAD without Content-Length.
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
