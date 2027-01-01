package upstream

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHeadInTwoPieces(t *testing.T) {
	srv, err := Start("")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	for i := range 3 {
		token := ""
		if i == 0 {
			token = "Proxy-Authorization: Negotiate YWJj\r\n"
		}
		head := "GET http://a.example/bytes/16 HTTP/1.1\r\nHost: a.example\r\n" + token + "X-Long: " + strings.Repeat("a", 5000) + "\r\n\r\n"
		for _, piece := range []string{head[:4096], head[4096:]} {
			if _, err := io.WriteString(c, piece); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 || len(body) != 16 {
			t.Errorf("request %d: %s with %d bytes, %v", i, res.Status, len(body), err)
		}
	}
	if st := srv.Stats(); len(st.Violations) != 0 || !slices.Equal(srv.sample, []string{"YWJj"}) {
		t.Errorf("violations %v, tokens %q", st.Violations, srv.sample)
	}
}
