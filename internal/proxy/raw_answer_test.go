package proxy

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
)

// startAnsweringServer answers every request head with answer, or with a body
// "second" when the target ends in /second. It sends each head it reads on
// the channel.
func startAnsweringServer(t *testing.T, answer string) (addr string, heads <-chan string) {
	t.Helper()
	received := make(chan string, 8)
	srv := startRawTCPServer(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		for {
			head, err := readRawHead(reader)
			if err != nil {
				return
			}
			received <- head
			reply := answer
			if line, _, _ := strings.Cut(head, "\r\n"); strings.Contains(line, "/second ") {
				reply = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond"
			}
			if _, err := io.WriteString(conn, reply); err != nil {
				return
			}
		}
	})
	return srv.Addr(), received
}

// readRawHead reads up to and including the next empty line.
func readRawHead(reader *bufio.Reader) (string, error) {
	var head strings.Builder
	for {
		line, err := reader.ReadString('\n')
		head.WriteString(line)
		if err != nil || line == "\r\n" {
			return head.String(), err
		}
	}
}
