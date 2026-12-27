package contract

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// HeaderField is one header field line, preserving its received name case and
// order. This lets cases assert duplicate same-name field lines in order.
type HeaderField struct {
	Name  string
	Value string
}

// Message is one parsed HTTP request or response. Body is de-framed.
type Message struct {
	Proto       string // e.g. HTTP/1.1
	RequestLine string
	StatusLine  string
	Method      string
	Target      string
	Reason      string
	StatusCode  int
	Fields      []HeaderField
	Trailers    []HeaderField
	Body        []byte
	RawHead     []byte
}

func (m *Message) Values(name string) []string {
	var out []string
	for _, f := range m.Fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

func (m *Message) Joined(name string) string {
	return strings.Join(m.Values(name), ", ")
}

func (m *Message) TrailerValues(name string) []string {
	var out []string
	for _, f := range m.Trailers {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

func (m *Message) Header(name string) (string, bool) {
	vs := m.Values(name)
	if len(vs) == 0 {
		return "", false
	}
	return strings.Join(vs, ", "), true
}

func readLineLimited(br *bufio.Reader, limit int) (string, error) {
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		b = append(b, chunk...)
		if len(b) > limit {
			return "", fmt.Errorf("line exceeds %d bytes", limit)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(b) > 0 && errors.Is(err, io.EOF) {
			return "", io.ErrUnexpectedEOF
		}
		return "", err
	}
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s, nil
}

func parseFields(br *bufio.Reader) ([]HeaderField, []byte, error) {
	var fields []HeaderField
	var raw bytes.Buffer
	for {
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			return nil, raw.Bytes(), err
		}
		raw.WriteString(line)
		raw.WriteString("\r\n")
		if line == "" {
			return fields, raw.Bytes(), nil
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, raw.Bytes(), fmt.Errorf("malformed header line %q", line)
		}
		fields = append(fields, HeaderField{Name: name, Value: strings.Trim(value, " \t")})
	}
}

func parseStatusLine(line string) (proto string, code int, reason string, err error) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return "", 0, "", fmt.Errorf("malformed status line %q", line)
	}
	code, err = strconv.Atoi(parts[1])
	if err != nil {
		return "", 0, "", fmt.Errorf("malformed status line %q", line)
	}
	if len(parts) == 3 {
		reason = parts[2]
	}
	return parts[0], code, reason, nil
}

// parseRequestLine splits at SP alone. A target may hold octets that Unicode
// counts as white space (HTTP-19).
func parseRequestLine(line string) (method, target, proto string, err error) {
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/") ||
		strings.ContainsAny(line, "\t\v\f\r") {
		return "", "", "", fmt.Errorf("malformed request line %q", line)
	}
	return parts[0], parts[1], parts[2], nil
}

func parseChunked(br *bufio.Reader) ([]byte, []HeaderField, error) {
	var body bytes.Buffer
	for {
		line, err := readLineLimited(br, 1<<20)
		if err != nil {
			return body.Bytes(), nil, err
		}
		sizePart := line
		if i := strings.IndexByte(sizePart, ';'); i >= 0 {
			sizePart = sizePart[:i]
		}
		sizePart = strings.TrimSpace(sizePart)
		n, err := strconv.ParseInt(sizePart, 16, 64)
		if err != nil || n < 0 {
			return body.Bytes(), nil, fmt.Errorf("bad chunk size %q", sizePart)
		}
		if n == 0 {
			// Read trailers until the blank line.
			var trailers []HeaderField
			for {
				tline, err := readLineLimited(br, 1<<20)
				if err != nil {
					return body.Bytes(), trailers, err
				}
				if tline == "" {
					return body.Bytes(), trailers, nil
				}
				name, value, ok := strings.Cut(tline, ":")
				if !ok {
					return body.Bytes(), trailers, fmt.Errorf("malformed trailer %q", tline)
				}
				trailers = append(trailers, HeaderField{Name: name, Value: strings.Trim(value, " \t")})
			}
		}
		if n > 64<<20 {
			return body.Bytes(), nil, fmt.Errorf("chunk too large")
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return body.Bytes(), nil, err
		}
		body.Write(buf)
		crlf, err := readLineLimited(br, 16)
		if err != nil {
			return body.Bytes(), nil, err
		}
		if crlf != "" {
			return body.Bytes(), nil, fmt.Errorf("chunk not followed by CRLF: %q", crlf)
		}
	}
}

func hasChunked(fields []HeaderField) bool {
	for _, f := range fields {
		if strings.EqualFold(f.Name, "Transfer-Encoding") {
			for _, tok := range strings.Split(f.Value, ",") {
				if strings.EqualFold(strings.TrimSpace(tok), "chunked") {
					return true
				}
			}
		}
	}
	return false
}

func contentLength(fields []HeaderField) (int64, bool, error) {
	var n int64
	seen := false
	for _, f := range fields {
		if !strings.EqualFold(f.Name, "Content-Length") {
			continue
		}
		seen = true
		for _, part := range strings.Split(f.Value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			v, err := strconv.ParseInt(part, 10, 64)
			if err != nil || v < 0 {
				return 0, true, fmt.Errorf("invalid Content-Length %q", part)
			}
			if n == 0 {
				n = v
			} else if v != n {
				return 0, true, fmt.Errorf("conflicting Content-Length")
			}
		}
	}
	return n, seen, nil
}

// ReadResponse reads one response from br. connect is true when the request was
// CONNECT so a 2xx response has no HTTP body (the tunnel begins immediately).
func ReadResponse(br *bufio.Reader, connect bool) (*Message, error) {
	return ReadResponseFor(br, connect, "")
}

// ReadResponseFor reads one response to a request whose method is method.
// A HEAD response ends at the empty line whatever its framing headers say,
// so the caller does not consume bytes that belong to the next response.
func ReadResponseFor(br *bufio.Reader, connect bool, method string) (*Message, error) {
	m := &Message{}
	line, err := readLineLimited(br, 1<<20)
	if err != nil {
		return nil, err
	}
	m.StatusLine = line
	m.Proto, m.StatusCode, m.Reason, err = parseStatusLine(line)
	if err != nil {
		return nil, err
	}
	fields, raw, err := parseFields(br)
	if err != nil {
		return nil, err
	}
	m.Fields = fields
	m.RawHead = append([]byte(line+"\r\n"), raw...)

	noBody := strings.EqualFold(method, "HEAD") ||
		(m.StatusCode >= 100 && m.StatusCode < 200) || m.StatusCode == 204 || m.StatusCode == 304 ||
		(connect && m.StatusCode >= 200 && m.StatusCode < 300)
	if noBody {
		return m, nil
	}
	if hasChunked(fields) {
		body, trailers, err := parseChunked(br)
		if err != nil {
			return m, err
		}
		m.Body = body
		m.Trailers = trailers
		return m, nil
	}
	if n, ok, err := contentLength(fields); err != nil {
		return m, err
	} else if ok {
		if n > 64<<20 {
			return m, fmt.Errorf("body too large")
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return m, err
		}
		m.Body = buf
		return m, nil
	}
	// Close-delimited response body.
	body, err := io.ReadAll(br)
	if err != nil {
		return m, err
	}
	m.Body = body
	return m, nil
}

// ReadRequest reads one request from br. If headOnly is true, the body framing
// is not consumed; the caller reads body bytes separately.
func ReadRequest(br *bufio.Reader, headOnly bool) (*Message, error) {
	m := &Message{}
	line, err := readLineLimited(br, 1<<20)
	if err != nil {
		return nil, err
	}
	m.RequestLine = line
	m.Method, m.Target, m.Proto, err = parseRequestLine(line)
	if err != nil {
		return nil, err
	}
	fields, raw, err := parseFields(br)
	if err != nil {
		return nil, err
	}
	m.Fields = fields
	m.RawHead = append([]byte(line+"\r\n"), raw...)
	if headOnly {
		return m, nil
	}
	if hasChunked(fields) {
		body, trailers, err := parseChunked(br)
		if err != nil {
			return m, err
		}
		m.Body = body
		m.Trailers = trailers
		return m, nil
	}
	if n, ok, err := contentLength(fields); err != nil {
		return m, err
	} else if ok && n > 0 {
		if n > 64<<20 {
			return m, fmt.Errorf("body too large")
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return m, err
		}
		m.Body = buf
	}
	return m, nil
}

// readUntil reads from r until marker is found (inclusive) or n bytes are read
// or EOF. Exactly one of marker/n/eof is used.
func readUntil(r *bufio.Reader, marker []byte, n int64, eof bool, timeout time.Duration) ([]byte, error) {
	if marker == nil && n == 0 && !eof {
		return nil, errors.New("readUntil: no bound")
	}
	var out []byte
	buf := make([]byte, 4096)
	for {
		if marker != nil {
			if idx := bytes.Index(out, marker); idx >= 0 {
				return out, nil
			}
		}
		if n > 0 && int64(len(out)) >= n {
			return out[:n], nil
		}
		if n > 0 {
			want := n - int64(len(out))
			if want > int64(len(buf)) {
				want = int64(len(buf))
			}
			m, err := io.ReadAtLeast(r, buf[:want], int(want))
			out = append(out, buf[:m]...)
			if err != nil {
				return out, err
			}
			continue
		}
		m, err := r.Read(buf)
		out = append(out, buf[:m]...)
		if marker != nil {
			if idx := bytes.Index(out, marker); idx >= 0 {
				return out, nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && eof {
				return out, nil
			}
			if errors.Is(err, io.EOF) {
				return out, io.ErrUnexpectedEOF
			}
			return out, err
		}
	}
}

func readAllUntilEOF(conn net.Conn, br *bufio.Reader, timeout time.Duration) ([]byte, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	data, err := io.ReadAll(br)
	if err != nil {
		return data, err
	}
	return data, nil
}
