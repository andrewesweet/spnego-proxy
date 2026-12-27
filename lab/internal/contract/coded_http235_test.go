package contract

import (
	"bufio"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestResponseHeadBudget(t *testing.T) {
	reader := func(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
	for _, connect := range []bool{true, false} {
		wire := limitAnswer("boundary", connect)
		if len(wire) != 2*(1<<20)+2 {
			t.Fatal("wrong boundary fixture")
		}
		const local = "HTTP/1.1 502 Bad Gateway\r\nProxy-Status: spnego-proxy; error=http_protocol_error\r\nContent-Length: 0\r\n"
		const follow = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nfresh"
		if len(limitAnswer("aggregate", connect)) != (1<<20)+(8<<10)+3 {
			t.Fatal("wrong aggregate fixture")
		}
		many := limitAnswer("many", connect)
		if len(many) != (1<<20)+2 || checkBoundary(reader(many), connect, true) != nil || checkBoundary(reader(strings.Replace(many, "X-Row-202", "X-Ignored", 1)), connect, true) == nil {
			t.Error("wrong verdict for many fields")
		}
		if err := checkBoundary(reader(wire), connect, false); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{strings.Replace(wire, "ppp", "pqp", 1), strings.ReplaceAll(wire, "X-Pad", "Other"), wire[:len(wire)-1], local + "\r\n"} {
			if checkBoundary(reader(bad), connect, false) == nil {
				t.Errorf("CONNECT=%t: accepted damaged boundary response", connect)
			}
		}
		good := local + "\r\n" + follow
		if connect {
			good = local + "Connection: close\r\n\r\n"
		}
		if err := checkOverLimit(io.Discard, reader(good), connect, "GET"); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{limitAnswer("oversize", connect), limitAnswer("aggregate", connect), strings.Replace(good, "502", "504", 1), strings.Replace(good, "http_protocol_error", "connection_timeout", 1), local + "\r\n"} {
			if checkOverLimit(io.Discard, reader(bad), connect, "GET") == nil {
				t.Errorf("CONNECT=%t: accepted wrong handling of oversized response", connect)
			}
		}
	}
}

func TestEarlyUploadAnswer(t *testing.T) {
	for _, status := range []int{200, 302, 413, 503} {
		m := &Message{StatusCode: status, Body: []byte(shortAnswer), Fields: []HeaderField{{"Connection", "Other, Close"}}}
		if err := checkUploadAnswer(m, status, time.Second+ptTol); err != nil {
			t.Fatal(err)
		}
		if (checkUploadAnswer(m, status, 5*time.Second) != nil) != (status >= 400) {
			t.Errorf("wrong timing verdict for %d", status)
		}
		m.Fields = nil
		if (checkUploadAnswer(m, status, time.Second) != nil) != (status >= 400) {
			t.Errorf("wrong close verdict for %d", status)
		}
		m.StatusCode = 504
		if checkUploadAnswer(m, status, time.Second) == nil {
			t.Error("accepted replacement status")
		}
		m.StatusCode = status
		m.Body = m.Body[:3]
		if checkUploadAnswer(m, status, time.Second) == nil {
			t.Error("accepted truncated answer")
		}
	}
	for _, tc := range []struct {
		wire        string
		chunked, ok bool
	}{
		{"xxxx", false, true}, {"xxx", false, false}, {"xxxy", false, false},
		{"4\r\nxxxx\r\n0\r\n\r\n", true, true}, {"3\r\nxxx\r\n0\r\n\r\n", true, false}, {"4\r\nxxxx\r\n", true, false},
	} {
		frame := HeaderField{"Content-Length", "4"}
		if tc.chunked {
			frame = HeaderField{"Transfer-Encoding", "chunked"}
		}
		err := checkUploadBody(bufio.NewReader(strings.NewReader(tc.wire)), []HeaderField{frame}, 4)
		if (err == nil) != tc.ok {
			t.Errorf("upload %q: %v", tc.wire, err)
		}
	}
}

func TestProbeTimer(t *testing.T) {
	idle := &tcpRow{state: tcpEstablished}
	armed := &tcpRow{state: tcpEstablished, timer: 2, expires: 1500}
	if checkProbeTimer(idle, "0", time.Second) != nil || checkProbeTimer(armed, "2s", time.Second) != nil {
		t.Fatal("wrong verdict for correct timers")
	}
	if checkProbeTimer(idle, "2s", time.Second) == nil || checkProbeTimer(armed, "0", time.Second) == nil {
		t.Fatal("missed inverted keepalive setting")
	}
	armed.expires = 750
	if checkProbeTimer(armed, "2s", 250*time.Millisecond) == nil {
		t.Fatal("missed one-second period")
	}
	armed.expires = 30000
	if checkProbeTimer(armed, "2s", time.Second) == nil {
		t.Fatal("missed default keepalive period")
	}
	armed.tx = 1
	if !isNotMeasured(checkProbeTimer(armed, "2s", time.Second)) {
		t.Fatal("judged a busy socket")
	}
}

func TestBlockedRefusalEnd(t *testing.T) {
	if judgeRefusalEnd([]byte("part"), false, syscall.ECONNRESET) != nil || judgeRefusalEnd([]byte("part"), false, nil) == nil {
		t.Error("cut close-delimited body needs reset")
	}
	if judgeRefusalEnd([]byte("4\r\npart\r\n"), true, nil) != nil || judgeRefusalEnd([]byte("4\r\npart\r\n0\r\n\r\n"), true, nil) == nil {
		t.Error("cut chunked refusal must lack its last chunk")
	}
}

func TestUploadDrain(t *testing.T) {
	if checkUploadDrain(syscall.EPIPE, time.Second) == nil || checkUploadDrain(syscall.ECONNRESET, time.Second) == nil {
		t.Fatal("missed immediate close after FIN")
	}
	if checkUploadDrain(nil, time.Second) != nil || checkUploadDrain(syscall.EPIPE, ptF) != nil {
		t.Fatal("rejected complete upload or drain at F")
	}
}
