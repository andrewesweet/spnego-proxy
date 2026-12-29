package proxy

import (
	"net"
	"testing"
	"time"
)

func forEachRoute(t *testing.T, server string, test func(t *testing.T, client net.Conn, direct bool)) {
	t.Helper()
	for _, route := range []string{"upstream", "direct"} {
		t.Run(route, func(t *testing.T) {
			cfg := defaultTestConfig(server, &stubTokenProvider{token: "test-token"})
			if route == "direct" {
				cfg.NoProxy = NewNoProxyMatcher("127.0.0.1")
			}
			addr, _, _ := startServeForTest(t, cfg, time.Second)
			test(t, dialRawClient(t, addr), route == "direct")
		})
	}
}
