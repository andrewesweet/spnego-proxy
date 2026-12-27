package contract

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
)

func http10TestError(status int, token, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d Error\r\nProxy-Status: spnego-proxy; error=%s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		status, token, len(body), body))
}

func TestHTTP10TransferEncodingGoodAnswers(t *testing.T) {
	body := "spnego-proxy error: http_request_error\n"
	good := http10TestError(400, "http_request_error", body)
	for _, tc := range []struct {
		name   string
		raw    []byte
		endErr error
	}{
		{"ordinary close", good, io.EOF},
		{"reset close", good, syscall.ECONNRESET},
		{"empty error body", http10TestError(400, "http_request_error", ""), io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := http10CheckTransferEncodingAnswer(tc.raw, tc.endErr, false, http10LeakMarker); err != nil {
				t.Fatalf("good answer rejected: %v", err)
			}
		})
	}
}

func TestHTTP10TransferEncodingCatchesPlantedFaults(t *testing.T) {
	body := "spnego-proxy error: http_request_error\n"
	good := http10TestError(400, "http_request_error", body)
	noStatus := []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	chunked := []byte("HTTP/1.1 400 Bad Request\r\nProxy-Status: spnego-proxy; error=http_request_error\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	noLength := []byte("HTTP/1.1 400 Bad Request\r\nProxy-Status: spnego-proxy; error=http_request_error\r\nConnection: close\r\n\r\n" + body)
	shortLength := bytes.Replace(good, []byte(fmt.Sprintf("Content-Length: %d", len(body))), []byte("Content-Length: 1"), 1)
	noClose := bytes.ReplaceAll(good, []byte("Connection: close\r\n"), nil)
	keepAlive := bytes.Replace(good, []byte("Connection: close"), []byte("Connection: keep-alive"), 1)
	bareLF := []byte(strings.ReplaceAll(string(good), "\r\n", "\n"))
	secondAnswer := append(append([]byte(nil), good...), []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")...)
	leaked := http10TestError(400, "http_request_error", body+http10LeakMarker)
	faults := []struct {
		name     string
		raw      []byte
		endErr   error
		timedOut bool
	}{
		{"accepts with 200", http10TestError(200, "http_request_error", body), io.EOF, false},
		{"reports upstream error 502", http10TestError(502, "http_request_error", body), io.EOF, false},
		{"uses http_protocol_error", http10TestError(400, "http_protocol_error", body), io.EOF, false},
		{"uses proxy_internal_error", http10TestError(400, "proxy_internal_error", body), io.EOF, false},
		{"omits Proxy-Status", noStatus, io.EOF, false},
		{"omits Connection close", noClose, io.EOF, false},
		{"announces keep-alive", keepAlive, io.EOF, false},
		{"uses chunked response coding", chunked, io.EOF, false},
		{"omits Content-Length", noLength, io.EOF, false},
		{"declares short Content-Length", shortLength, io.EOF, false},
		{"truncates body before close", good[:len(good)-1], io.EOF, false},
		{"adds a second response", secondAnswer, io.EOF, false},
		{"uses bare LF in head", bareLF, io.EOF, false},
		{"leaks upstream marker", leaked, io.EOF, false},
		{"leaves connection open", good, nil, true},
		{"gives no answer", nil, io.EOF, false},
		{"ends with unexpected error", good, errors.New("unexpected read failure"), false},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			if err := http10CheckTransferEncodingAnswer(tc.raw, tc.endErr, tc.timedOut, http10LeakMarker); err == nil {
				t.Fatal("planted fault passed the case")
			}
		})
	}
}
