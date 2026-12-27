package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// headReader reads HTTP messages from one connection. It looks at each message
// head before net/http parses it, for three reasons:
//
//   - net/http deletes fields that the proxy has to act on: Connection when a
//     response's value contains "close", and with it the names of the fields
//     to remove (RFC 9110 §7.6.1), and Content-Length beside
//     Transfer-Encoding (RFC 9112 §6.1). headReader puts them back.
//   - Whitespace before a colon in a response has to go first (RFC 9112 §5.1):
//     net/http would take "Content-Length " for an unknown field and frame the
//     body without it. In a request it is an error, and stays.
//   - net/http takes the host of an absolute-form target and hides whether the
//     request had a valid Host field (RFC 9112 §3.2).
//
// The embedded bufio.Reader holds whatever follows the last message, so a
// tunnel can continue from it.
type headReader struct {
	*bufio.Reader
	src pushbackReader

	// method is the method of the last request, also when readRequest refused
	// it, and empty if it had no valid request line.
	method string
}

func newHeadReader(conn io.Reader) *headReader {
	r := &headReader{src: pushbackReader{conn: conn}}
	r.Reader = bufio.NewReader(&r.src)
	return r
}

// errOldTransferEncoding reports an HTTP/1.0 response with Transfer-Encoding,
// whose framing is faulty (RFC 9112 §6.1).
var errOldTransferEncoding = errors.New("Transfer-Encoding in an HTTP/1.0 response")

// readResponse parses the next response.
func (r *headReader) readResponse(req *http.Request) (*http.Response, error) {
	removed, err := r.prepareHead(true)
	if err != nil {
		// net/http would parse the part that arrived and hide the error.
		return nil, err
	}
	resp, err := http.ReadResponse(r.Reader, req)
	if err != nil {
		return nil, err
	}
	// net/http ignores Transfer-Encoding in HTTP/1.0 and would frame the body
	// without it.
	if len(removed.transferEncoding) > 0 && !resp.ProtoAtLeast(1, 1) && !opensTunnel(req, resp) {
		return nil, errOldTransferEncoding
	}
	removed.restore(resp.Header, resp.TransferEncoding)
	return resp, nil
}

// errMalformedRequest wraps an error in a request whose header section arrived,
// as opposed to an error of the connection.
var errMalformedRequest = errors.New("malformed request")

// readRequest parses the next request. Its error wraps errMalformedRequest if
// the request itself is at fault.
func (r *headReader) readRequest() (*http.Request, error) {
	removed, headErr := r.prepareHead(false)
	r.method = removed.method
	req, err := http.ReadRequest(r.Reader) // meets headErr again
	if err == nil {
		err = checkHost(req, removed.host)
	}
	if err != nil {
		if headErr == nil {
			err = fmt.Errorf("%w: %w", errMalformedRequest, err)
		}
		return nil, err
	}
	removed.restore(req.Header, req.TransferEncoding)
	return req, nil
}

// removedFields holds the values of the fields that net/http may delete, and the
// method of a request. host is not put back: net/http keeps it in Request.Host.
type removedFields struct {
	method                                            string
	connection, contentLength, transferEncoding, host []string
}

func (f removedFields) restore(header http.Header, transferEncoding []string) {
	if len(f.connection) > 0 {
		header[headerConnection] = f.connection
	}
	if len(transferEncoding) > 0 && len(f.contentLength) > 0 {
		header[headerContentLength] = f.contentLength
	}
}

// prepareHead reads the next message head, rejoins folded field lines
// (RFC 9112 §5.2), in a response removes whitespace between a field name and
// its colon, and puts the result back in front of the unread bytes, also after a
// read error. It drops one empty line before a request. The error is io.EOF only
// if no other byte arrived. It stops at a line that net/http will reject, so that
// a peer that sends no more gets its answer now.
func (r *headReader) prepareHead(response bool) (removed removedFields, err error) {
	var head []byte
	lineStart := 0
	for n := 0; ; n++ {
		var line []byte
		line, err = r.readLine()
		if n == 0 && !response && err == nil && len(trimEOL(line)) == 0 {
			line, err = r.readLine() // RFC 9112 §2.2: ignore one empty line
		}
		isFieldLine := true
		if n > 1 && isFolded(line) {
			head = append(trimEOL(head), ' ')
			line = bytes.TrimLeft(line, " \t")
		} else {
			lineStart = len(head)
			isFieldLine = !isFolded(line) && bytes.IndexByte(line, ':') >= 0
			if response && n > 0 && !isFolded(line) {
				line = trimFieldName(line)
			}
		}
		head = append(head, line...)
		if err != nil || len(trimEOL(line)) == 0 && lineStart == len(head)-len(line) ||
			n == 0 && !isStartLine(line, response) || n > 0 && !isFieldLine {
			break
		}
	}
	if first, _, _ := bytes.Cut(head, []byte("\n")); !response && isStartLine(first, false) {
		method, _, _ := bytes.Cut(first, []byte(" "))
		removed.method = string(method)
	}
	for line := range bytes.SplitSeq(head, []byte("\n")) {
		name, value, ok := bytes.Cut(line, []byte(":"))
		switch {
		case !ok:
		case strings.EqualFold(string(name), headerConnection):
			removed.connection = append(removed.connection, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), headerContentLength):
			removed.contentLength = append(removed.contentLength, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), "Transfer-Encoding"):
			removed.transferEncoding = append(removed.transferEncoding, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), "Host"):
			removed.host = append(removed.host, string(bytes.TrimSpace(value)))
		}
	}
	r.unread(head)
	if errors.Is(err, io.EOF) && len(head) > 0 {
		err = io.ErrUnexpectedEOF
	}
	return removed, err
}

// readLine returns a copy of the next line with its line ending, or the bytes
// before the error.
func (r *headReader) readLine() ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// Buffered returns the number of bytes received and not yet read.
func (r *headReader) Buffered() int {
	return r.Reader.Buffered() + len(r.src.pushed)
}

// unread puts p in front of the bytes not yet read.
func (r *headReader) unread(p []byte) {
	buffered, _ := r.Peek(r.Reader.Buffered())
	p = append(p, buffered...)
	r.src.pushed = append(p, r.src.pushed...)
	r.Reset(&r.src)
}

// trimFieldName removes whitespace between a field name and its colon.
func trimFieldName(line []byte) []byte {
	name, rest, ok := bytes.Cut(line, []byte(":"))
	trimmed := bytes.TrimRight(name, " \t")
	if !ok || len(trimmed) == len(name) {
		return line
	}
	return slices.Concat(trimmed, []byte(":"), rest)
}

// isStartLine reports whether line has the form of a status line or a request
// line, as net/http checks it.
func isStartLine(line []byte, response bool) bool {
	first, rest, _ := strings.Cut(string(trimEOL(line)), " ")
	if !response {
		target, proto, _ := strings.Cut(rest, " ")
		_, _, ok := http.ParseHTTPVersion(proto)
		return ok && first != "" && target != ""
	}
	code, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
	n, err := strconv.Atoi(code)
	_, _, ok := http.ParseHTTPVersion(first)
	return ok && len(code) == 3 && err == nil && n >= 0
}

func isFolded(line []byte) bool {
	return len(line) > 0 && (line[0] == ' ' || line[0] == '\t')
}

// trimEOL removes one line ending, the way net/textproto recognises it.
func trimEOL(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

// pushbackReader reads pushed and then conn.
type pushbackReader struct {
	conn     io.Reader
	pushed   []byte
	received *atomic.Bool // when not nil, set as soon as conn delivers a byte
}

func (p *pushbackReader) Read(b []byte) (int, error) {
	if len(p.pushed) == 0 {
		n, err := p.conn.Read(b)
		if n > 0 && p.received != nil {
			p.received.Store(true)
		}
		return n, err
	}
	n := copy(b, p.pushed)
	if p.pushed = p.pushed[n:]; len(p.pushed) == 0 {
		p.pushed = nil // release the memory for the life of the connection
	}
	return n, nil
}

// WriteTo lets io.Copy use the connection's own fast path in a tunnel.
func (p *pushbackReader) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(p.pushed)
	p.pushed = p.pushed[n:]
	if err != nil {
		return int64(n), err
	}
	p.pushed = nil // release the memory for the life of the tunnel
	rest, err := io.Copy(w, p.conn)
	return int64(n) + rest, err
}
