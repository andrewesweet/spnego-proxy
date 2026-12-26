package proxy

import (
	"fmt"
	"io"
	"testing"
)

func writeProxyConnect(t *testing.T, w io.Writer, target string) {
	t.Helper()
	if _, err := fmt.Fprintf(w, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
}
