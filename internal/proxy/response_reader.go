package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// responseReader reads HTTP responses from one connection. It looks at each
// response head before http.ReadResponse does, because ReadResponse deletes
// the Connection field when it contains "close", and with it the names of the
// fields that must be removed (RFC 9110 §7.6.1). It also has to remove
// whitespace before a colon first: ReadResponse would take "Content-Length "
// for an unknown field and frame the body without it.
//
// The embedded bufio.Reader holds whatever follows the last response, so a
// tunnel can continue from it.
type responseReader struct {
	*bufio.Reader
	src pushbackReader
}

func newResponseReader(conn io.Reader) *responseReader {
	r := &responseReader{src: pushbackReader{conn: conn}}
	r.Reader = bufio.NewReader(&r.src)
	return r
}

// readResponse parses the next response. Unlike http.ReadResponse, it keeps
// the Connection field in the header whatever its value.
func (r *responseReader) readResponse(req *http.Request) (*http.Response, error) {
	connection := r.prepareHead()
	resp, err := http.ReadResponse(r.Reader, req)
	if err != nil {
		return nil, err
	}
	if len(connection) > 0 {
		resp.Header[headerConnection] = connection
	}
	return resp, nil
}

// prepareHead reads the next response head, rejoins folded field lines
// (RFC 9112 §5.2), removes whitespace between a field name and its colon
// (RFC 9112 §5.1), and puts the result back in front of the unread bytes. It
// returns the values of the Connection field lines. A read error is left for
// http.ReadResponse to report. So is a line that it will reject: there is no
// waiting for the rest of such a head.
func (r *responseReader) prepareHead() (connection []string) {
	var head []byte
	lineStart := 0
	for n := 0; ; n++ {
		line, err := r.readLine()
		isFieldLine := true
		if n > 1 && isFolded(line) {
			head = append(trimEOL(head), ' ')
			line = bytes.TrimLeft(line, " \t")
		} else {
			lineStart = len(head)
			isFieldLine = !isFolded(line) && bytes.IndexByte(line, ':') >= 0
			if n > 0 && !isFolded(line) {
				line = trimFieldName(line)
			}
		}
		head = append(head, line...)
		if err != nil || len(trimEOL(line)) == 0 && lineStart == len(head)-len(line) ||
			n == 0 && !isStatusLine(line) || n > 0 && !isFieldLine {
			break
		}
	}
	for line := range bytes.SplitSeq(head, []byte("\n")) {
		name, value, ok := bytes.Cut(line, []byte(":"))
		if ok && strings.EqualFold(string(name), headerConnection) {
			connection = append(connection, string(bytes.TrimSpace(value)))
		}
	}
	r.unread(head)
	return connection
}

// readLine returns a copy of the next line with its line ending, or the bytes
// before the error.
func (r *responseReader) readLine() ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// unread puts p in front of the bytes not yet read.
func (r *responseReader) unread(p []byte) {
	buffered, _ := r.Peek(r.Buffered())
	p = append(p, buffered...)
	r.src.pushed = append(p, r.src.pushed...)
	r.Reset(&r.src)
}

// isStatusLine reports whether line has the form of a status line, as net/http
// checks it.
func isStatusLine(line []byte) bool {
	proto, rest, _ := strings.Cut(string(trimEOL(line)), " ")
	code, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
	n, err := strconv.Atoi(code)
	_, _, ok := http.ParseHTTPVersion(proto)
	return ok && len(code) == 3 && err == nil && n >= 0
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
	conn   io.Reader
	pushed []byte
}

func (p *pushbackReader) Read(b []byte) (int, error) {
	if len(p.pushed) == 0 {
		return p.conn.Read(b)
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
