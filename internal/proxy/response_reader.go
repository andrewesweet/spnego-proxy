package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// responseReader reads HTTP responses from one connection. It looks at each
// response head before http.ReadResponse does, because ReadResponse deletes
// the Connection field when it contains "close", and with it the names of the
// fields that must be removed (RFC 9110 §7.6.1).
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
	connection, err := r.prepareHead()
	if err != nil {
		return nil, err
	}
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
// (RFC 9112 §5.2), and puts the result back in front of the unread bytes. It
// returns the values of the Connection field lines. A read error is left for
// http.ReadResponse to report. Reject invalid fields before looking for the
// next line, which might never arrive.
func (r *responseReader) prepareHead() (connection []string, err error) {
	var head []byte
	for n := 0; ; n++ {
		line, err := r.readLine()
		value := trimEOL(line)
		if err != nil || len(value) == 0 {
			head = append(head, line...)
			break
		}
		if n == 0 {
			if !isStatusLine(line) {
				head = append(head, line...)
				break
			}
		} else {
			if n > 1 && isFolded(line) {
				head = append(trimEOL(head), ' ')
				line = bytes.TrimLeft(line, " \t")
			} else {
				name, field, ok := bytes.Cut(trimEOL(line), []byte(":"))
				if !ok || !isValidFieldName(string(name)) {
					return nil, errMalformedResponse
				}
				value = field
			}
			if hasForbiddenFieldValueByte(string(value)) {
				return nil, errMalformedResponse
			}
		}
		head = append(head, line...)
	}
	for line := range bytes.SplitSeq(head, []byte("\n")) {
		name, value, ok := bytes.Cut(line, []byte(":"))
		if ok && strings.EqualFold(string(name), headerConnection) {
			connection = append(connection, string(bytes.TrimSpace(value)))
		}
	}
	r.unread(head)
	return connection, nil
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
	buffered, _ := r.Peek(r.Reader.Buffered())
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

// Buffered includes bytes read ahead while inspecting the response head.
// Neither layer may hold an answer when the connection is reused.
func (r *responseReader) Buffered() int {
	return r.Reader.Buffered() + len(r.src.pushed)
}
