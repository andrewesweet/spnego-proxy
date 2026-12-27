package contract

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
)

func http234TestError(status int, token, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d Error\r\nProxy-Status: spnego-proxy; error=%s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
		status, token, len(body), body))
}

// Covers the three http234-bare-cr-response-* cases: each uses the same
// checker, and these mutations stand in for a proxy with each planted fault.
func TestHTTP234BareCRCatchesPlantedFaults(t *testing.T) {
	good := http234TestError(502, "http_protocol_error", "spnego-proxy error: http_protocol_error\n")
	if err := http234CheckBareCRAnswer(good, io.EOF, false); err != nil {
		t.Fatalf("good 502 rejected: %v", err)
	}
	lfHead := []byte(strings.ReplaceAll(string(http234TestError(200, "http_protocol_error", "ok")), "\r\n", "\n"))
	noClose := bytes.ReplaceAll(good, []byte("Connection: close\r\n"), nil)
	faults := []struct {
		name     string
		raw      []byte
		endErr   error
		timedOut bool
	}{
		{"relays 200 with bare CR in head", []byte("HTTP/1.1 200 OK\r\nX-End: final\r" + http234BareMarker + "\r\nContent-Length: 0\r\n\r\n"), io.EOF, false},
		{"accepts bare CR as 200", http234TestError(200, "http_protocol_error", "ok"), io.EOF, false},
		{"uses another Proxy-Status error", http234TestError(502, "proxy_internal_error", "bad"), io.EOF, false},
		{"leaks malformed field marker", http234TestError(502, "http_protocol_error", http234BareMarker), io.EOF, false},
		{"sends bare LF response head", lfHead, io.EOF, false},
		{"omits Connection close", noClose, io.EOF, false},
		{"leaves connection open", good, nil, true},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			if err := http234CheckBareCRAnswer(tc.raw, tc.endErr, tc.timedOut); err == nil {
				t.Fatal("planted fault passed the case")
			}
		})
	}
}

// Covers http234-chunk-lf-upstream and http234-chunk-lf-direct. Mutations of
// the client answer plant the faults that the live case must reject.
func TestHTTP234ChunkLFCatchesPlantedFaults(t *testing.T) {
	const chunkedHead = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	good := []struct {
		name         string
		raw          []byte
		endErr       error
		clientHTTP11 bool
	}{
		{"502 before final bytes", http234TestError(502, "http_protocol_error", "spnego-proxy error: http_protocol_error\n"), io.EOF, true},
		{"partial chunk on reset", []byte(chunkedHead + "2\r\nHE\r\n3\r\nL"), syscall.ECONNRESET, true},
		{"cut in chunk-size line", []byte(chunkedHead + "5\r"), io.EOF, true},
		{"incomplete declared length", []byte("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nHELLO"), io.EOF, true},
		{"chunked cut by FIN before last chunk", []byte(chunkedHead + "5\r\nHELLO\r\n"), io.EOF, true},
		{"chunked cut by reset before last chunk", []byte(chunkedHead + "5\r\nHELLO\r\n"), syscall.ECONNRESET, true},
		{"close-delimited cut by reset", []byte("HTTP/1.1 200 OK\r\n\r\nHELLO"), syscall.ECONNRESET, true},
		{"HTTP/1.0 close-delimited cut by reset", []byte("HTTP/1.1 200 OK\r\n\r\nHELLO"), syscall.ECONNRESET, false},
	}
	for _, tc := range good {
		t.Run(tc.name, func(t *testing.T) {
			if err := http234CheckChunkLF(tc.raw, tc.endErr, false, tc.clientHTTP11); err != nil {
				t.Fatalf("good answer rejected: %v", err)
			}
		})
	}
	faults := []struct {
		name         string
		raw          []byte
		endErr       error
		timedOut     bool
		clientHTTP11 bool
	}{
		{"complete declared length despite reset", []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO"), syscall.ECONNRESET, false, true},
		{"part of post-fault data", []byte(chunkedHead + "3\r\nhtt\r\n"), io.EOF, false, true},
		{"copies LF data terminator", []byte(chunkedHead + "5\r\nHELLO\n"), io.EOF, false, true},
		{"accepts LF chunk-size and completes", []byte(chunkedHead + "13\r\n" + http234AfterFault + "\r\n0\r\n\r\n"), io.EOF, false, true},
		{"accepts LF chunk-size extension and completes", []byte(chunkedHead + "5\r\nHELLO\r\n0\r\n\r\n"), io.EOF, false, true},
		{"accepts LF chunk-size and leaks post-fault data", []byte(chunkedHead + "13\r\n" + http234AfterFault + "\r\n"), io.EOF, false, true},
		{"accepts LF last chunk and completes", []byte(chunkedHead + "5\r\nHELLO\r\n0\r\n\r\n"), io.EOF, false, true},
		{"accepts LF chunk-data end and leaks post-fault data", []byte(chunkedHead + "5\r\nHELLO\r\n13\r\n" + http234AfterFault + "\r\n"), io.EOF, false, true},
		{"sends a second 502 after the 200", []byte(chunkedHead + "5\r\nHELLO\r\nHTTP/1.1 502 Bad Gateway\r\n\r\n"), io.EOF, false, true},
		{"ends HTTP/1.0 response with FIN", []byte("HTTP/1.1 200 OK\r\n\r\nHELLO"), io.EOF, false, false},
		{"gives HTTP/1.0 client chunked framing", []byte(chunkedHead + "5\r\nHELLO\r\n"), syscall.ECONNRESET, false, false},
		{"leaves connection open", []byte(chunkedHead + "5\r\nHELLO\r\n"), nil, true, true},
		{"502 uses wrong error token", http234TestError(502, "proxy_internal_error", "bad"), io.EOF, false, true},
		{"starts with LF head", []byte(strings.ReplaceAll(chunkedHead, "\r\n", "\n") + "5\r\nHELLO\r\n"), io.EOF, false, true},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			if err := http234CheckChunkLF(tc.raw, tc.endErr, tc.timedOut, tc.clientHTTP11); err == nil {
				t.Fatal("planted fault passed the case")
			}
		})
	}
}

func http234TestLogs(entries ...string) []byte {
	return []byte(strings.Join(entries, "\n") + "\n")
}

const (
	http234ListenLog = `{"level":"INFO","msg":"listening","addr":"[::]:1234"}`
	http234WarnLog   = `{"level":"WARN","msg":"unrestricted listener: -allowed-ips is empty","addr":"[::]:1234"}`
)

// Covers the three http234-listener-* cases through the observer shared with
// their live checks.
func TestHTTP234ListenerCatchesPlantedFaults(t *testing.T) {
	withOne := listenerObservation{
		listenLogged:   true,
		exchangeStatus: 400,
		logs:           http234TestLogs(http234ListenLog, http234WarnLog),
	}
	if err := checkListenerObservation(withOne, 1); err != nil {
		t.Fatalf("good warning observation rejected: %v", err)
	}
	quiet := listenerObservation{
		listenLogged:   true,
		exchangeStatus: 400,
		logs:           http234TestLogs(http234ListenLog),
	}
	if err := checkListenerObservation(quiet, 0); err != nil {
		t.Fatalf("good quiet observation rejected: %v", err)
	}
	twoWarnings := withOne
	twoWarnings.logs = http234TestLogs(http234ListenLog, http234WarnLog, http234WarnLog)
	wrongLevel := withOne
	wrongLevel.logs = http234TestLogs(http234ListenLog, `{"level":"INFO","msg":"unrestricted listener: -allowed-ips is empty"}`)
	noListen := withOne
	noListen.listenLogged = false
	failedExchange := withOne
	failedExchange.exchangeErr = errors.New("dial refused")
	wrongStatus := withOne
	wrongStatus.exchangeStatus = 200
	faults := []struct {
		name string
		obs  listenerObservation
		want int
	}{
		{"missing warning", quiet, 1},
		{"warns twice", twoWarnings, 1},
		{"warns on loopback host name", withOne, 0},
		{"warning at INFO level", wrongLevel, 1},
		{"no listening log", noListen, 1},
		{"proxy stopped serving", failedExchange, 1},
		{"wrong exchange status", wrongStatus, 1},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkListenerObservation(tc.obs, tc.want); err == nil {
				t.Fatal("planted fault passed the case")
			}
		})
	}
	if got := listenerDialAddr("::", "1234"); got != net.JoinHostPort(net.IPv6loopback.String(), "1234") {
		t.Errorf("IPv6 wildcard dial address = %q, want loopback", got)
	}
	if err := checkListenerObservation(listenerObservation{}, 1); err == nil {
		t.Error("empty observation passed the listener check")
	}
}

func http234TestTraceAnswer(body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: message/http\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

// Covers http234-trace-forwarding-flags and the refusal checker used by
// http234-trace-invalid-host and http234-trace-invalid-target.
func TestHTTP234TraceCatchesPlantedFaults(t *testing.T) {
	const want = "TRACE http://example.com/x HTTP/1.1\r\nHost: example.com\r\nMax-Forwards: 0\r\nForwarded: for=_old\r\n\r\n"
	good := http234TestTraceAnswer(want)
	if err := http234CheckTraceAnswer(good, io.EOF, false, want, "hidden"); err != nil {
		t.Fatalf("good TRACE answer rejected: %v", err)
	}
	added := strings.Replace(want, "Max-Forwards: 0\r\n", "Max-Forwards: 0\r\nForwarded: for=_new;proto=http\r\n", 1)
	replaced := strings.Replace(want, "Forwarded: for=_old", "X-Forwarded-Proto: http", 1)
	leaked := strings.Replace(want, "\r\n\r\n", "\r\nX-Forwarded-Authorization: hidden\r\n\r\n", 1)
	faults := []struct {
		name     string
		raw      []byte
		endErr   error
		timedOut bool
		wantBody string
	}{
		{"adds Forwarded to echo", http234TestTraceAnswer(added), io.EOF, false, want},
		{"replaces received forwarding field", http234TestTraceAnswer(replaced), io.EOF, false, want},
		{"echoes empty body", http234TestTraceAnswer(""), io.EOF, false, want},
		{"leaks excluded field in echo", http234TestTraceAnswer(leaked), io.EOF, false, want},

		{"adds Via response head", bytes.ReplaceAll(good, []byte("\r\n\r\n"), []byte("\r\nVia: 1.1 x\r\n\r\n")), io.EOF, false, want},
		{"adds Allow response head", bytes.ReplaceAll(good, []byte("\r\n\r\n"), []byte("\r\nAllow: TRACE\r\n\r\n")), io.EOF, false, want},
		{"omits Connection close", bytes.ReplaceAll(good, []byte("Connection: close\r\n"), nil), io.EOF, false, want},
		{"wrong Content-Length", bytes.ReplaceAll(good, []byte(fmt.Sprintf("Content-Length: %d", len(want))), []byte(fmt.Sprintf("Content-Length: %d", len(want)-1))), io.EOF, false, want},
		{"wrong Content-Type", bytes.ReplaceAll(good, []byte("message/http"), []byte("text/plain")), io.EOF, false, want},
		{"leaves connection open", good, nil, true, want},
		{"answers 400 to valid TRACE", http234TestError(400, "http_request_error", "bad"), io.EOF, false, want},
	}
	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			if err := http234CheckTraceAnswer(tc.raw, tc.endErr, tc.timedOut, tc.wantBody, "hidden"); err == nil {
				t.Fatal("planted fault passed the case")
			}
		})
	}

	const marker = "http234-refusal-marker"
	refusal := http234TestError(400, "http_request_error", "spnego-proxy error: http_request_error\n")
	if err := http234CheckProxyErrorAnswer(refusal, io.EOF, false, 400, "http_request_error", marker); err != nil {
		t.Fatalf("good refusal rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"echoes invalid TRACE", http234TestTraceAnswer("TRACE " + marker + "\r\n\r\n")},
		{"wrong refusal token", http234TestError(400, "connection_refused", marker)},
		{"refusal omits Connection close", bytes.ReplaceAll(refusal, []byte("Connection: close\r\n"), nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := http234CheckProxyErrorAnswer(tc.raw, io.EOF, false, 400, "http_request_error", marker); err == nil {
				t.Fatal("planted fault passed the refusal case")
			}
		})
	}
}

func TestPersistentChunkError(t *testing.T) {
	first := strings.Replace(string(http234TestError(502, "http_protocol_error", "error")), "Connection: close\r\n", "", 1)
	next := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfresh"
	for _, tc := range []struct {
		name, answers string
		good          bool
	}{
		{"fresh server", first + next, true},
		{"ended after local error", first, false},
		{"announced close", string(http234TestError(502, "http_protocol_error", "error")) + next, false},
		{"answer from old connection", first + strings.Replace(next, "fresh", "stale", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var probe bytes.Buffer
			err := afterChunkError(&probe, bufio.NewReader(strings.NewReader(tc.answers)), "next GET")
			if (err == nil) != tc.good || tc.good && probe.String() != "next GET" {
				t.Fatalf("probe %q, error %v", probe.String(), err)
			}
		})
	}
}
