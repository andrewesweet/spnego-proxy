package proxy

import (
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestDirectDialErrorLogHasErrorType checks that a failed direct dial is logged
// with the error type the client gets, as a failed upstream dial is.
func TestDirectDialErrorLogHasErrorType(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want []string
	}{
		{"refused", syscall.ECONNREFUSED, []string{`msg="noproxy direct dial failed"`, "error_type=connection_refused"}},
		{"timeout", os.ErrDeadlineExceeded, []string{`msg="noproxy direct dial timeout"`, "error_type=connection_timeout"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureSlog(t)
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, client) }()
			s := &ClientSession{conn: server, clientAddr: "192.0.2.1:1234"}
			s.handleDialError(nil, tt.err, "example.test:80", "HTTP")
			_ = server.Close()
			_ = client.Close()
			for _, want := range tt.want {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log = %q, want it to contain %q", logs.String(), want)
				}
			}
		})
	}
}
