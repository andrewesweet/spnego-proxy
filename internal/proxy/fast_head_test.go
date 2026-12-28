package proxy

import (
	"bufio"
	"bytes"
	"io"
	"maps"
	"net"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// generalRequest returns what the general path forwards for the request at the
// start of message, or nil if it does not forward it.
func generalRequest(message string) (sent *http.Request, raw []byte) {
	req, err := newHeadReader(strings.NewReader(message)).readRequest()
	if err != nil {
		return nil, nil
	}
	s := &ClientSession{cfg: Config{Pseudonym: testPseudonym}}
	if proceed, _ := s.validateRequest(req); !proceed {
		return nil, nil
	}
	injectVia(req.Header, req.Proto, testPseudonym)
	req.Body = nil
	var out bytes.Buffer
	length := req.ContentLength
	req.ContentLength = 0
	if req.Method == http.MethodConnect {
		err = req.WriteProxy(&out)
	} else {
		err = writeRequest(&out, req, true)
	}
	if err != nil {
		return nil, nil
	}
	sent, err = newHeadReader(bytes.NewReader(out.Bytes())).readRequest()
	if err != nil {
		return nil, nil
	}
	sent.ContentLength = length
	delete(sent.Header, headerContentLength)
	return sent, out.Bytes()
}

// joined returns header with the lines of each field joined, which means the
// same (RFC 9110 §5.3).
func joined(header http.Header) map[string]string {
	out := map[string]string{}
	for name, values := range header {
		out[name] = strings.Join(values, ", ")
	}
	return out
}

// rawFields returns the fields of a message head as they are sent. net/http adds
// and removes some when it reads a head, and would hide a difference.
func rawFields(t *testing.T, head []byte) map[string]string {
	t.Helper()
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(head)))
	if _, err := r.ReadLine(); err != nil {
		t.Fatal(err)
	}
	fields, err := r.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("%q: %v", head, err)
	}
	delete(fields, headerContentLength)
	delete(fields, headerDate)
	return joined(http.Header(fields))
}

// checkFastRequest fails if appendFastRequest accepts a request that the
// general path refuses or forwards with another meaning.
func checkFastRequest(t *testing.T, message string) (accepted bool) {
	t.Helper()
	head := message[:headEnd([]byte(message))]
	out, host, bodyLen, ok := appendFastRequest(nil, []byte(head), testPseudonym)
	if !ok || head == "" {
		return false
	}
	want, raw := generalRequest(message)
	if want == nil {
		t.Fatalf("the general path refuses %q", message)
	}
	got, err := newHeadReader(bytes.NewReader(out)).readRequest()
	if err != nil {
		t.Fatalf("%q was forwarded as %q: %v", message, out, err)
	}
	if line, _, _ := strings.Cut(message, crlf); !bytes.HasPrefix(out, []byte(line+crlf)) {
		t.Errorf("%q was forwarded as %q", message, out)
	}
	delete(got.Header, headerContentLength)
	if got.Method != want.Method || got.RequestURI != want.RequestURI || got.Host != want.Host || string(host) != want.Host ||
		got.Proto != want.Proto || got.ContentLength != want.ContentLength || bodyLen != want.ContentLength || got.Close != want.Close ||
		!maps.Equal(rawFields(t, out), rawFields(t, raw)) {
		t.Errorf("%q\n fast    %q\n general %q", message, out, raw)
	}
	return true
}

// checkFastResponse fails if appendFastResponse accepts a response that the
// general path refuses or relays with another meaning.
func checkFastResponse(t *testing.T, message string) (accepted bool) {
	t.Helper()
	head := message[:headEnd([]byte(message))]
	out, bodyLen, ok := appendFastResponse(nil, []byte(head), testPseudonym)
	if !ok || head == "" {
		return false
	}
	req := &http.Request{Method: http.MethodGet, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	want, err := readUpstreamResponse(newHeadReader(strings.NewReader(message)), req, testPseudonym) //nolint:bodyclose // it is replaced
	if err != nil {
		t.Fatalf("the general path refuses %q: %v", message, err)
	}
	length, closing := want.ContentLength, want.Close
	want.Body, want.ContentLength = io.NopCloser(strings.NewReader(strings.Repeat("x", int(min(length, 1<<16))))), min(length, 1<<16)
	var relayed bytes.Buffer
	if err := want.Write(&relayed); err != nil {
		t.Fatal(err)
	}
	raw := relayed.Bytes()
	want, err = http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req) //nolint:bodyclose // it reads from memory
	if err != nil {
		t.Fatal(err)
	}
	got, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(out)+crlf)), req) //nolint:bodyclose // it reads from memory
	if err != nil {
		t.Fatalf("%q was relayed as %q: %v", message, out, err)
	}
	// The two paths may add the date in different seconds.
	dates := got.Header[headerDate]
	if len(dates) == 0 || strings.Contains(strings.ToLower(message), "\ndate:") && !slices.Equal(dates, want.Header[headerDate]) {
		t.Errorf("%q was relayed with Date %q", message, dates)
	}
	if got.Status != want.Status || got.Proto != want.Proto || got.ContentLength != length || bodyLen != length || closing || got.Close ||
		!maps.Equal(rawFields(t, append(out, crlf...)), rawFields(t, raw)) {
		t.Errorf("%q\n fast    %q\n general %q", message, out, raw)
	}
	return true
}

// checkFastConnectReply fails if appendFastConnectReply accepts an answer that
// the general path refuses or relays differently.
func checkFastConnectReply(t *testing.T, message string) (accepted bool) {
	t.Helper()
	head := message[:headEnd([]byte(message))]
	got, ok := appendFastConnectReply(nil, []byte(head), testPseudonym)
	if !ok || head == "" {
		return false
	}
	req := &http.Request{Method: http.MethodConnect, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	resp, err := readUpstreamResponse(newHeadReader(strings.NewReader(message)), req, testPseudonym) //nolint:bodyclose // it reads from memory
	if err != nil {
		t.Fatalf("the general path refuses %q: %v", message, err)
	}
	// The two readers can see different seconds. Check the generated date
	// before using it for the byte comparison below.
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(got)))
	if _, err := r.ReadLine(); err != nil {
		t.Fatal(err)
	}
	fields, err := r.ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	date := fields.Get(headerDate)
	if _, err := http.ParseTime(date); err != nil {
		t.Fatalf("fast CONNECT Date %q: %v", date, err)
	}
	resp.Header.Set(headerDate, date)
	client, conn := net.Pipe()
	go func() {
		_, _ = conn.Write(connectOK(resp))
		_ = conn.Close()
	}()
	if want, _ := io.ReadAll(client); !bytes.Equal(got, want) {
		t.Errorf("%q\n fast    %q\n general %q", message, got, want)
	}
	return true
}

var plainRequests = []string{
	"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com:8080/a/b?q=1&r=a:b HTTP/1.1\r\nhost: other.example\r\nAccept: */*\r\naccept: text/html\r\nConnection: Keep-Alive\r\nProxy-Connection: keep-alive\r\nKeep-Alive: 5\r\nTE: gzip\r\nUpgrade: h2c\r\nProxy-Authorization: Basic x\r\n\r\n",
	"HEAD http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\nUser-Agent: \t t \r\nVia: 1.1 other\r\nX-Empty:\r\nMax-Forwards: 0\r\nCookie: a=b; c=d\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nVia:\r\n\r\n",
	"GET http://example.com/%41%zz%?a=%#f HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com//a/../\"<>[\\]^`{|}\x80\x85\xa0\xff\u2028?\"<>[\\]^`{|}\xff HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
	"PUT http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
	"CONNECT example.com:443 HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT 10.0.0.1:8443 HTTP/1.1\r\nHost: 10.0.0.1:8443\r\nUser-Agent: t\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic x\r\nX: y\r\n\r\nhello",
}

var otherRequests = []string{
	"GET http://example.com/a\tb HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com/a\x7f HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com#f HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com?q=/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://user@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com:99999/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com/ HTTP/1.0\r\nHost: example.com\r\n\r\n",
	"GET http://example.com/  HTTP/1.1\r\nHost: example.com\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a b\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\nHost: a\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nX : b\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nX: b\r\n folded\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nX: b\rc\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nX: b\x00\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nConnection: X\r\nX: 1\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nVia: 1.1 " + testPseudonym + "\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
	"GET http://example.com/ HTTP/1.1\r\nHost: a\r\nPragma: no-cache\r\n\r\n",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\n\r\n",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\nx",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\nx",
	"OPTIONS http://example.com/ HTTP/1.1\r\nHost: a\r\n\r\n",
	"TRACE http://example.com/ HTTP/1.1\r\nHost: a\r\n\r\n",
	"POST http://example.com/ HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
	"CONNECT example.com HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT example.com: HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT example.com:0 HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT :443 HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT [::1]:443 HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT u@example.com:443 HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT http://example.com:443/ HTTP/1.1\r\nHost: a\r\n\r\n",
	"CONNECT example.com:443 HTTP/1.0\r\nHost: a\r\n\r\n",
	"CONNECT example.com:443 HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx",
	"CONNECT example.com:443 HTTP/1.1\r\nHost: a\r\nVia: 1.1 " + testPseudonym + "\r\n\r\n",
}

var plainConnectReplies = []string{
	"HTTP/1.1 200 OK\r\n\r\n",
}

var otherConnectReplies = []string{
	"HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\nDate: Sat, 26 Dec 2026 12:00:00 GMT\r\nConnection: close\r\n\r\nhello",
	"HTTP/1.0 200 OK\r\n\r\n",
	"HTTP/1.1 200\r\n\r\n",
	"HTTP/1.1 204 No Content\r\n\r\n",
	"HTTP/1.1 100 Continue\r\n\r\n",
	"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
	"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 200 OK\r\nVia: 1.1 other\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
	"HTTP/1.1 200 OK\r\nX : y\r\n\r\n",
	"HTTP/1.1 200 OK\r\nX: a\x00\r\n\r\n",
}

var plainResponses = []string{
	"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
	"HTTP/1.1 200 \r\nContent-Length: 0\r\nVia:\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nDate:\r\n\r\n",
	"HTTP/1.1 404 Not Found\r\ndate: Sat, 26 Dec 2026 12:00:00 GMT\r\ncontent-length: 1\r\nconnection: keep-alive\r\nKeep-Alive: 5\r\nVia: 1.1 other\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\nProxy-Authenticate: Basic\r\nUpgrade: h2c\r\nTE: x\r\nProxy-Connection: x\r\n\r\nx",
}

var otherResponses = []string{
	"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 100 Continue\r\n\r\n",
	"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
	"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 200 OK\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
	"HTTP/1.1 200 OK\r\nContent-Length: 1, 1\r\n\r\nx",
	"HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\nx",
	"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: X\r\nX: 1\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: a\rb\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: a\x7f\r\n\r\n",
	"HTTP/1.1 200 O\x01K\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nPragma: no-cache\r\n\r\n",
	"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
}

// TestFastHeadsMatchGeneralPath checks that the short way takes plain messages,
// leaves the others alone, and forwards what the general path would.
func TestFastHeadsMatchGeneralPath(t *testing.T) {
	for _, tc := range []struct {
		messages []string
		check    func(*testing.T, string) bool
		want     bool
	}{
		{plainRequests, checkFastRequest, true},
		{otherRequests, checkFastRequest, false},
		{plainResponses, checkFastResponse, true},
		{otherResponses, checkFastResponse, false},
		{plainConnectReplies, checkFastConnectReply, true},
		{otherConnectReplies, checkFastConnectReply, false},
	} {
		for _, message := range tc.messages {
			if got := tc.check(t, message); got != tc.want {
				t.Errorf("accepted = %v, want %v: %q", got, tc.want, message)
			}
		}
	}
}

func FuzzFastHeadsMatchGeneralPath(f *testing.F) {
	for _, message := range slices.Concat(plainRequests, otherRequests, plainResponses, otherResponses, plainConnectReplies, otherConnectReplies) {
		f.Add(message)
	}
	f.Fuzz(func(t *testing.T, message string) {
		checkFastRequest(t, message)
		checkFastResponse(t, message)
		checkFastConnectReply(t, message)
	})
}

func TestFastRequestHeadBoundFallback(t *testing.T) {
	head := []byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Pad: " + strings.Repeat("a", maxRequestHead) + "\r\n\r\n")
	if _, _, _, ok := appendFastRequest(nil, head, testPseudonym); ok {
		t.Error("appendFastRequest accepted a head over the 1 MiB bound")
	}
}

// TestAllValueBytesAgreesWithTable checks each byte at each place of the eight
// that are looked at together, and in the rest.
func TestAllValueBytesAgreesWithTable(t *testing.T) {
	for size := 1; size <= 17; size++ {
		for at := range size {
			for c := range 256 {
				for _, around := range []byte(" a~") {
					p := bytes.Repeat([]byte{around}, size)
					p[at] = byte(c)
					if got, want := allValueBytes(p), valueBytes[c]; got != want {
						t.Fatalf("allValueBytes(%q) = %v, want %v", p, got, want)
					}
				}
			}
		}
	}
}

func TestDateFieldFollowsTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, step := range []time.Duration{0, 999 * time.Millisecond, time.Millisecond, 25 * time.Hour} {
			time.Sleep(step)
			want := "Date: " + time.Now().UTC().Format(http.TimeFormat) + crlf
			if got := string(appendDate(nil)); got != want {
				t.Errorf("appendDate() = %q, want %q", got, want)
			}
		}
	})
}
