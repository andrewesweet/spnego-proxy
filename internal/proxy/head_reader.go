package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// maxRequestHead is the largest request head, in raw octets from the first
// octet of the request line through the final CRLF inclusive, that the proxy
// serves (HTTP-1). A preceding empty CRLF, the body and any bytes of the next
// exchange are not counted. The contract allows a tolerance band above this
// size; rejecting as soon as the head exceeds 1 MiB lies in that band.
const maxRequestHead = 1 << 20

// maxResponseHead bounds each response head, interim or final, from the first
// octet of the status line through the empty line (HTTP-17).
const maxResponseHead = 1 << 20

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

	// Per-request state, reset at the start of prepareRequest.
	requestHeadLen      int
	requestLineDone     bool
	sawRequestHeadOctet bool
	traceHead           []byte // raw TRACE head, see traceRequestHead
}

func newHeadReader(conn io.Reader) *headReader {
	r := &headReader{src: pushbackReader{conn: conn}}
	r.Reader = readerPool.Get().(*bufio.Reader)
	r.Reset(&r.src)
	return r
}

var readerPool = sync.Pool{New: func() any { return bufio.NewReader(nil) }}

// release gives the buffer back. Nobody may use r after that.
func (r *headReader) release() {
	if r.Reader != nil {
		r.Reset(nil)
		readerPool.Put(r.Reader)
		r.Reader = nil
	}
}

// errOldTransferEncoding reports an HTTP/1.0 response with Transfer-Encoding,
// whose framing is faulty (RFC 9112 §6.1).
var errOldTransferEncoding = errors.New("Transfer-Encoding in an HTTP/1.0 response")

// readResponse parses the next response.
func (r *headReader) readResponse(req *http.Request) (*http.Response, error) {
	removed, err := r.prepareResponse(req.Method == http.MethodConnect)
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
	if len(removed.transferEncoding) > 0 && !resp.ProtoAtLeast(1, 1) {
		return nil, errOldTransferEncoding
	}
	removed.restore(resp.Header, resp.TransferEncoding)
	return resp, nil
}

// errMalformedRequest wraps an error in a request whose header section arrived,
// as opposed to an error of the connection.
var errMalformedRequest = errors.New("malformed request")

// Errors for request-head rules that need a status other than 400, or that the
// handler has to distinguish from a complete malformed head.
var (
	errBareRequestLF             = errors.New("bare LF in request head")
	errBareRequestCR             = errors.New("bare CR in request head")
	errConflictingRequestFraming = errors.New("request has both Content-Length and Transfer-Encoding")
	errRequestTargetTooLong      = errors.New("request target too long")
	errRequestHeadTooLarge       = errors.New("request head too large")
	errPartialRequestTimeout     = errors.New("partial request timed out")
)

// requestErrorStatus returns the status code for a request-head error from
// readRequest (HTTP-1, HTTP-3, HTTP-4, HTTP-5), or 0 for any other error.
func requestErrorStatus(err error) int {
	switch {
	case errors.Is(err, errPartialRequestTimeout):
		return http.StatusRequestTimeout
	case errors.Is(err, errRequestTargetTooLong):
		return http.StatusRequestURITooLong
	case errors.Is(err, errRequestHeadTooLarge):
		return http.StatusRequestHeaderFieldsTooLarge
	case errors.Is(err, errMalformedRequest):
		return http.StatusBadRequest
	}
	return 0
}

// readRequest parses the next request. RequestURI holds the target as received.
// URL has no path and query of its own, see hideTargetPath. Its error wraps errMalformedRequest if
// the request itself is at fault, and uses the size and timeout sentinels above
// when another answer applies.
func (r *headReader) readRequest() (*http.Request, error) {
	removed, headErr := r.prepareRequest()
	r.method = removed.method
	if headErr != nil {
		err := headErr
		if errors.Is(err, io.EOF) && r.sawRequestHeadOctet {
			err = io.ErrUnexpectedEOF
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() && r.sawRequestHeadOctet && !errors.Is(err, errMalformedRequest) {
			err = fmt.Errorf("%w: %w", errPartialRequestTimeout, err)
		}
		return nil, err
	}
	// HTTP-3: reject the conflict from the raw head, before net/http removes
	// Content-Length or frames the body as chunked.
	if len(removed.contentLength) > 0 && len(removed.transferEncoding) > 0 {
		return nil, fmt.Errorf("%w: %w", errMalformedRequest, errConflictingRequestFraming)
	}
	if removed.method == http.MethodConnect && (len(removed.contentLength) > 1 || len(removed.transferEncoding) != 0) {
		return nil, fmt.Errorf("%w: invalid CONNECT framing", errMalformedRequest)
	}
	if hasControlByte(removed.target) {
		return nil, fmt.Errorf("%w: %w", errMalformedRequest, errRequestTarget)
	}
	req, err := http.ReadRequest(r.Reader)
	if err == nil {
		req.RequestURI = removed.target
	}
	// net/http accepts opaque URLs and URLs without an authority.
	// Reject them before logging, local TRACE or routing (RFC 9112 §3.2).
	if err == nil && !validRequestTarget(req) {
		return nil, errMalformedRequest
	}
	// net/http silently drops transfer codings on HTTP/1.0 requests.
	// Reject the original field before forwarding (RFC 9112 §6.1).
	if err == nil && !req.ProtoAtLeast(1, 1) && len(removed.transferEncoding) != 0 {
		return nil, fmt.Errorf("%w: Transfer-Encoding in HTTP/1.0 request", errMalformedRequest)
	}
	if err == nil {
		err = checkHost(req, removed.host)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformedRequest, err)
	}
	removed.restore(req.Header, req.TransferEncoding)
	return req, nil
}

// removedFields holds the values of the fields that net/http may delete, and the
// method and target of a request. host is not put back: net/http keeps it in Request.Host.
type removedFields struct {
	method, target                                    string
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

func collectRemovedFields(head []byte) (f removedFields) {
	for line := range bytes.SplitSeq(head, []byte("\n")) {
		name, value, ok := bytes.Cut(line, []byte(":"))
		switch {
		case !ok:
		case strings.EqualFold(string(name), headerConnection):
			f.connection = append(f.connection, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), headerContentLength):
			f.contentLength = append(f.contentLength, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), "Transfer-Encoding"):
			f.transferEncoding = append(f.transferEncoding, string(bytes.TrimSpace(value)))
		case strings.EqualFold(string(name), "Host"):
			f.host = append(f.host, string(bytes.TrimSpace(value)))
		}
	}
	return f
}

// prepareRequest reads the next request head with the HTTP-1 raw-octet budget.
// It rejects bare LF or CR (HTTP-4), captures the original head of a TRACE
// request before local changes, and rejoins folded field lines. A preceding
// empty CRLF is ignored and not counted. The head is put back in front of the
// unread bytes so net/http can parse it.
func (r *headReader) prepareRequest() (removed removedFields, err error) {
	r.requestHeadLen = 0
	r.requestLineDone = false
	r.sawRequestHeadOctet = false
	r.traceHead = nil

	var head []byte
	skippedEmpty := false
	for n := 0; ; n++ {
		lineStart := len(head)
		var line []byte
		head, line, err = r.appendRequestLine(head)
		if err != nil {
			if errors.Is(err, errMalformedRequest) && n == 0 && isStartLine(line, false) {
				method, _, _ := bytes.Cut(trimEOL(line), []byte(" "))
				removed.method = string(method)
			}
			return removed, err
		}
		// RFC 9112 §2.2: ignore one empty CRLF before the request line. It is
		// excluded from the head budget and from the TRACE echo.
		if n == 0 && !skippedEmpty && len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			head = head[:lineStart]
			r.requestHeadLen = 0
			r.sawRequestHeadOctet = false
			skippedEmpty = true
			n--
			continue
		}
		if n == 0 {
			if !isStartLine(line, false) {
				return removed, fmt.Errorf("%w: malformed request line", errMalformedRequest)
			}
			method, rest, _ := bytes.Cut(line, []byte(" "))
			target, _, _ := bytes.Cut(rest, []byte(" "))
			removed.method, removed.target = string(method), string(target)
			r.requestLineDone = true
			if removed.method == http.MethodTrace {
				r.traceHead = append(r.traceHead, line...)
			}
			head = hideTargetPath(head, removed.method, removed.target)
			continue
		}
		rawLine := head[lineStart:]
		if isFolded(rawLine) && n > 1 {
			if r.traceHead != nil {
				r.traceHead = append(r.traceHead, rawLine...)
			}
			head = foldContinuation(head, lineStart)
			continue
		}
		if isFolded(rawLine) {
			return removed, fmt.Errorf("%w: folded first request field line", errMalformedRequest)
		}
		if len(trimEOL(rawLine)) == 0 {
			if r.traceHead != nil {
				r.traceHead = append(r.traceHead, rawLine...)
			}
			break
		}
		if bytes.IndexByte(rawLine, ':') < 0 {
			return removed, fmt.Errorf("%w: malformed request field line", errMalformedRequest)
		}
		if r.traceHead != nil {
			r.traceHead = append(r.traceHead, rawLine...)
		}
	}
	fields := collectRemovedFields(head)
	fields.method, fields.target = removed.method, removed.target
	r.unread(head)
	return fields, nil
}

// appendRequestLine appends one raw line to head, checking the request-head
// budget as each chunk arrives so an unfinished line is never read whole. On a
// complete line it requires CRLF and rejects a bare CR (HTTP-4).
func (r *headReader) appendRequestLine(head []byte) ([]byte, []byte, error) {
	start := len(head)
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > 0 {
			if r.requestHeadLen+len(part) > maxRequestHead {
				return head, nil, r.requestHeadLimitError()
			}
			head = append(head, part...)
			r.requestHeadLen += len(part)
			r.sawRequestHeadOctet = true
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return head, head[start:], err
	}
	line := head[start:]
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return head, line, fmt.Errorf("%w: %w", errMalformedRequest, errBareRequestLF)
	}
	if bytes.IndexByte(line[:len(line)-2], '\r') >= 0 {
		return head, line, fmt.Errorf("%w: %w", errMalformedRequest, errBareRequestCR)
	}
	return head, line, nil
}

func (r *headReader) requestHeadLimitError() error {
	if !r.requestLineDone {
		return fmt.Errorf("%w: request line exceeds %d octets", errRequestTargetTooLong, maxRequestHead)
	}
	return fmt.Errorf("%w: request head exceeds %d octets", errRequestHeadTooLarge, maxRequestHead)
}

// foldContinuation replaces the previous line ending with one space and drops
// the leading whitespace of the continuation line at lineStart.
func foldContinuation(head []byte, lineStart int) []byte {
	cont := bytes.TrimLeft(head[lineStart:], " \t")
	kept := len(trimEOL(head[:lineStart]))
	// Dropping CRLF and leading whitespace always frees at least
	// enough space for the single separator.
	head = head[:kept+1+len(cont)]
	copy(head[kept+1:], cont)
	head[kept] = ' '
	return head
}

// prepareResponse reads the next response head, rejoins folded field lines
// (RFC 9112 §5.2), removes whitespace between a field name and its colon,
// accepts CRLF and bare LF independently on every line, rejects a bare CR, and
// puts the result back in front of the unread bytes. It stops at a line that
// net/http will reject, so that a peer that sends no more gets its answer now.
func (r *headReader) prepareResponse(connect bool) (removed removedFields, err error) {
	var tunnel, oldHTTP, skip bool
	var head []byte
	budget := maxResponseHead
	for n := 0; ; n++ {
		var line []byte
		line, err = r.readLine(budget)
		if errors.Is(err, errResponseHeadTooLarge) {
			return removed, err
		}
		budget -= len(line)
		value := trimEOL(line)
		if err != nil || len(value) == 0 {
			head = append(head, line...)
			break
		}
		if n == 0 {
			if bytes.IndexByte(value, '\r') >= 0 {
				return removed, errMalformedResponse
			}
			if !isStartLine(line, true) {
				return removed, errors.New("invalid upstream status line")
			}
			proto, status, _ := bytes.Cut(value, []byte(" "))
			tunnel = connect && bytes.TrimLeft(status, " ")[0] == '2'
			oldHTTP = string(proto) == "HTTP/1.0"
		} else {
			if n > 1 && isFolded(line) {
				if !skip {
					head = append(trimEOL(head), ' ')
					line = bytes.TrimLeft(line, " \t")
				}
			} else {
				line = trimFieldName(line)
				name, field, ok := bytes.Cut(trimEOL(line), []byte(":"))
				if !ok || !isValidFieldName(string(name)) {
					return removed, errMalformedResponse
				}
				// A successful CONNECT has no HTTP body. Remove framing
				// before net/http can reject it or consume tunnel data.
				te := equalFold(name, "Transfer-Encoding")
				if oldHTTP && te {
					return removed, errOldTransferEncoding
				}
				skip = tunnel && (te || equalFold(name, headerContentLength))
				value = field
			}
			if hasForbiddenFieldValueByte(string(value)) {
				return removed, errMalformedResponse
			}
		}
		if !skip {
			head = append(head, line...)
		}
	}
	removed = collectRemovedFields(head)
	r.unread(head)
	if errors.Is(err, io.EOF) && len(head) > 0 {
		err = io.ErrUnexpectedEOF
	}
	return removed, err
}

// errResponseHeadTooLarge reports a response head above maxResponseHead.
var errResponseHeadTooLarge = errors.New("response head too large")

// readLine returns a copy of the next line with its line ending, or the bytes
// before the error. It gives up on a line longer than budget without waiting
// for its end.
func (r *headReader) readLine(budget int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > budget {
			return nil, errResponseHeadTooLarge
		}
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

// traceRequestHead returns the raw request head captured by the last readRequest
// when the method was TRACE: request line, field lines and final empty line
// with their original octets and CRLF line endings, before local changes. It is
// nil for any other method or when no request head was parsed.
func (r *headReader) traceRequestHead() []byte {
	return r.traceHead
}

// traceOmittedFieldNames are the substrings whose presence in a field name,
// ignoring ASCII case, makes a TRACE echo omit the whole field (HTTP-13).
var traceOmittedFieldNames = [...]string{
	"auth", "cookie", "token", "secret", "password", "session", "key", "jwt", "signature",
}

// filterTraceHead returns the message/http echo body for a received TRACE
// request head. It omits target user information and preserves the rest of the
// request line, retained fields and final empty line with their original
// octets, order, spacing, case and CRLF. A field and its continuations go when
// its name contains one of traceOmittedFieldNames ignoring ASCII case. Only
// field names are tested; values and the request line never omit a field. The
// input is not modified. The returned slice's length is the Content-Length for
// the echo.
func filterTraceHead(head []byte) []byte {
	out := make([]byte, 0, len(head))
	rest := head
	first := true
	keepField := false
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		var line []byte
		if i < 0 {
			line, rest = rest, nil
		} else {
			line, rest = rest[:i+1], rest[i+1:]
		}
		content := trimEOL(line)
		switch {
		case first:
			out = appendTraceRequestLine(out, line)
			first = false
		case len(content) == 0:
			out = append(out, line...) // final empty line
		case content[0] == ' ' || content[0] == '\t':
			if keepField {
				out = append(out, line...)
			}
		default:
			name, _, _ := bytes.Cut(content, []byte(":"))
			keepField = !traceFieldOmitted(name)
			if keepField {
				out = append(out, line...)
			}
		}
	}
	return out
}

// Keep the method, separators and HTTP version exactly as received.
func appendTraceRequestLine(dst, line []byte) []byte {
	first, last := bytes.IndexByte(line, ' '), bytes.LastIndexByte(line, ' ')
	if first < 0 || first == last {
		return append(dst, line...)
	}
	target := targetWithoutUserinfo(http.MethodTrace, string(line[first+1:last]))
	dst = append(dst, line[:first+1]...)
	dst = append(dst, target...)
	return append(dst, line[last:]...)
}

func traceFieldOmitted(name []byte) bool {
	for _, word := range traceOmittedFieldNames {
		if containsFoldASCII(name, word) {
			return true
		}
	}
	return false
}

func containsFoldASCII(b []byte, lower string) bool {
	for i := 0; i+len(lower) <= len(b); i++ {
		j := 0
		for ; j < len(lower); j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lower[j] {
				break
			}
		}
		if j == len(lower) {
			return true
		}
	}
	return false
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
	failed   error        // the error that conn has returned, which a socket tells only once
}

func (p *pushbackReader) Read(b []byte) (int, error) {
	if len(p.pushed) == 0 {
		if p.failed != nil {
			return 0, p.failed
		}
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
