package proxy

import "testing"

// TestUnrequestedUpgradeRefused checks that a 101 is not relayed: the proxy
// forwards no Upgrade field, so no server may switch protocols (RFC 9110 §7.8).
func TestUnrequestedUpgradeRefused(t *testing.T) {
	const upgrade = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n"
	for name, answer := range map[string]string{
		"101":           upgrade + "more bytes",
		"101 after 103": "HTTP/1.1 103 Early Hints\r\n\r\n" + upgrade,
	} {
		t.Run(name, func(t *testing.T) { checkUnusableResponse(t, answer) })
	}
}
