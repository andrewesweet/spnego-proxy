package contract

import (
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

func placeRaw(data string, endErr error, timedOut bool) placeRawResponse {
	return placeRawResponse{
		data:     []byte(data),
		endErr:   endErr,
		timedOut: timedOut,
	}
}

func TestPlaceCheckWaitTiming(t *testing.T) {
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		bad     bool
	}{
		{"early by more than the tolerance", placeW - placeTol - time.Millisecond, true},
		{"half a second early", placeW - placeTol/2, true},
		{"exact W", placeW, false},
		{"latest allowed", placeW + placeTol, false},
		{"late by more than the tolerance", placeW + placeTol + time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := placeCheckWaitTiming("waiter", tc.elapsed)
			if (err != nil) != tc.bad {
				t.Errorf("elapsed %s: got %v, want bad=%v", tc.elapsed, err, tc.bad)
			}
		})
	}
}

func TestPlaceConnectionClose(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []HeaderField
		close  bool
	}{
		{"close", []HeaderField{{Name: "Connection", Value: "close"}}, true},
		{"case and space", []HeaderField{{Name: "connection", Value: "Keep-Alive, Close"}}, true},
		{"second field line", []HeaderField{{Name: "Connection", Value: "keep-alive"}, {Name: "Connection", Value: "close"}}, true},
		{"keep alive only", []HeaderField{{Name: "Connection", Value: "keep-alive"}}, false},
		{"similar token", []HeaderField{{Name: "Connection", Value: "closed"}}, false},
		{"absent", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := placeHasClose(tc.fields); got != tc.close {
				t.Errorf("got %v, want %v", got, tc.close)
			}
		})
	}
}

func TestPlaceProxyStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []HeaderField
		bad    bool
	}{
		{"own member", []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; error=proxy_internal_response"}}, false},
		{"own member is the last", []HeaderField{{Name: "Proxy-Status", Value: "other; error=x, spnego-proxy; error=proxy_internal_response"}}, false},
		{"wrong error", []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; error=connection_limit_reached"}}, true},
		{"missing error", []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; received-status=503"}}, true},
		{"wrong proxy", []HeaderField{{Name: "Proxy-Status", Value: "upstream; error=proxy_internal_response"}}, true},
		{"absent", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := placeCheckOwnProxyStatus(tc.fields, "proxy_internal_response")
			if (err != nil) != tc.bad {
				t.Errorf("got %v, want bad=%v", err, tc.bad)
			}
		})
	}
}

func TestPlaceValidateRefusal(t *testing.T) {
	const valid = "HTTP/1.1 503 Service Unavailable\r\n" +
		"Proxy-Status: spnego-proxy; error=proxy_internal_response\r\n" +
		"Connection: close\r\n" +
		"Content-Length: 4\r\n\r\nfull"
	const empty = "HTTP/1.1 503 Service Unavailable\r\n" +
		"Proxy-Status: spnego-proxy; error=proxy_internal_response\r\n" +
		"Connection: close\r\n" +
		"Content-Length: 0\r\n\r\n"
	const headNoBody = "HTTP/1.1 503 Service Unavailable\r\n" +
		"Proxy-Status: spnego-proxy; error=proxy_internal_response\r\n" +
		"Connection: close\r\n" +
		"Content-Length: 12\r\n\r\n"
	const denied = "HTTP/1.1 403 Forbidden\r\n" +
		"Proxy-Status: spnego-proxy; error=http_request_denied\r\n" +
		"Connection: close\r\n" +
		"Content-Length: 4\r\n\r\ndeni"
	for _, tc := range []struct {
		name       string
		res        placeRawResponse
		head       bool
		wantStatus int
		wantError  string
		require    bool
		bad        bool
		contains   string
	}{
		{"valid with body", placeRaw(valid, io.EOF, false), false, 503, "proxy_internal_response", true, false, ""},
		{"valid empty body", placeRaw(empty, io.EOF, false), false, 503, "proxy_internal_response", true, false, ""},
		{"HEAD without content", placeRaw(headNoBody, io.EOF, false), true, 503, "proxy_internal_response", true, false, ""},
		{"HEAD with content", placeRaw(headNoBody+"full", io.EOF, false), true, 503, "proxy_internal_response", true, true, "content"},
		{"Retry-After present", placeRaw(strings.Replace(valid, "Connection: close", "Connection: close\r\nRetry-After: 1", 1), io.EOF, false), false, 503, "proxy_internal_response", true, true, "Retry-After"},
		{"Connection close absent", placeRaw(strings.Replace(valid, "Connection: close\r\n", "", 1), io.EOF, false), false, 503, "proxy_internal_response", true, true, "Connection"},
		{"wrong Proxy-Status", placeRaw(strings.Replace(valid, "proxy_internal_response", "connection_limit_reached", 1), io.EOF, false), false, 503, "proxy_internal_response", true, true, "Proxy-Status"},
		{"second final answer", placeRaw(valid+"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", io.EOF, false), false, 503, "proxy_internal_response", true, true, "exactly one final"},
		{"cut body", placeRaw(strings.TrimSuffix(valid, "full"), io.EOF, false), false, 503, "proxy_internal_response", true, true, "cut"},
		{"connection reset after refusal", placeRaw(valid, syscall.ECONNRESET, false), false, 503, "proxy_internal_response", true, true, "FIN"},
		{"connection stayed open", placeRaw(valid, errors.New("timeout"), true), false, 503, "proxy_internal_response", true, true, "stayed open"},
		{"closed without answer", placeRaw("", io.EOF, false), false, 503, "proxy_internal_response", true, true, "without an answer"},
		{"wrong status", placeRaw(strings.Replace(valid, "503 Service Unavailable", "502 Bad Gateway", 1), io.EOF, false), false, 503, "proxy_internal_response", true, true, "status"},
		{"own 403 error", placeRaw(denied, io.EOF, false), false, 403, "http_request_denied", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, err := placeValidateRefusal("test", tc.res, tc.head, tc.wantStatus, tc.wantError, tc.require)
			if (err != nil) != tc.bad {
				t.Fatalf("got error %v, want bad=%v", err, tc.bad)
			}
			if !tc.bad && status != tc.wantStatus {
				t.Errorf("status %d, want %d", status, tc.wantStatus)
			}
			if tc.bad && tc.contains != "" && !strings.Contains(err.Error(), tc.contains) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.contains)
			}
		})
	}
}
