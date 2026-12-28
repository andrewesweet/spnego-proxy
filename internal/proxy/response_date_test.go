package proxy

import (
	"bufio"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

// TestDateAddedToResponse checks RFC 9110 §6.6.1: a proxy adds Date to a
// response without one, interim responses included, and does not change the
// value a server sent.
func TestDateAddedToResponse(t *testing.T) {
	const original = "Tue, 15 Nov 1994 08:12:31 GMT"
	for _, tt := range []struct{ name, status, date string }{
		{"missing", "200 OK", ""},
		{"missing from a 304", "304 Not Modified", ""},
		{"present", "200 OK", original},
	} {
		t.Run(tt.name, func(t *testing.T) {
			field := ""
			if tt.date != "" {
				field = "Date: " + tt.date + "\r\n"
			}
			server, _ := startAnsweringServer(t, "HTTP/1.1 103 Early Hints\r\n"+field+"\r\nHTTP/1.1 "+tt.status+"\r\nContent-Length: 0\r\n"+field+"\r\n")
			forEachRoute(t, server, func(t *testing.T, client net.Conn, _ bool) {
				start := time.Now().Truncate(time.Second)
				writeProxyGet(t, client, server, "/")
				reader := bufio.NewReader(client)
				for _, status := range []string{"103 Early Hints", tt.status} {
					raw, err := readRawHead(reader)
					line, fields, _ := strings.Cut(raw, "\r\n")
					if err != nil || line != "HTTP/1.1 "+status {
						t.Fatalf("head = %q, error %v, want status %s", raw, err, status)
					}
					header, err := textproto.NewReader(bufio.NewReader(strings.NewReader(fields))).ReadMIMEHeader()
					if err != nil {
						t.Fatalf("parse fields of %q: %v", raw, err)
					}
					got := header["Date"]
					if len(got) != 1 {
						t.Errorf("%s: Date = %q, want one value", status, got)
						continue
					}
					if tt.date != "" {
						if got[0] != tt.date {
							t.Errorf("%s: Date = %q, want %q", status, got[0], tt.date)
						}
						continue
					}
					date, err := time.Parse(http.TimeFormat, got[0])
					if err != nil || date.Before(start) || date.After(time.Now()) {
						t.Errorf("%s: Date = %q (error %v), want the time of receipt", status, got[0], err)
					}
				}
			})
		})
	}
}
