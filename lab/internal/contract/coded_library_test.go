package contract

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestLibraryDNS(t *testing.T) {
	// A DNS question with one EDNS additional record; only the question belongs in the reply.
	q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 'X', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	for n := 0; n < len(q); n++ {
		if reply, _ := libraryDNSReply(q[:n], "x.test"); reply != nil {
			t.Fatalf("answered %d bytes of a truncated question", n)
		}
	}
	for _, tc := range []struct {
		want              string
		typ, rcode, count byte
	}{
		{"x.test", 1, 0, 1}, {"x.test", 28, 0, 0}, {"other.test", 1, 3, 0},
	} {
		q[len(q)-3] = tc.typ
		query := append(bytes.Clone(q), 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
		reply, name := libraryDNSReply(query, tc.want)
		if name != "x.test" || len(reply) != len(q)+int(tc.count)*16 || !bytes.Equal(reply[:2], q[:2]) || reply[3]&15 != tc.rcode || reply[7] != tc.count || binary.BigEndian.Uint32(reply[8:]) != 0 || !bytes.Equal(reply[12:len(q)], q[12:]) {
			t.Errorf("answer to %+v: %s %x", tc, name, reply)
		}
	}
}

func TestLibraryTypeReport(t *testing.T) {
	for _, c := range []struct {
		log  string
		want bool
	}{
		{"KDC_ERR_ETYPE_NOSUPP KDC has no support for encryption type", false},
		{"KDC has no support for encryption type while getting credentials", false},
		{"KDC error 14: etype not supported", false},
		{"login ok: AS-REP etype=18", false},
		{"unsupported default_tgs_enctypes, KDC_ERR_ETYPE_NOSUPP", true},
		{"unsupported default_tkt_enctypes", false},
		{"default_tgs_enctypes = aes256", false},
		{"circuit breaker open", false},
		{"no supported encryption types", true},
		{"no usable default_tgs_enctypes\nKDC_ERR_ETYPE_NOSUPP", true},
	} {
		if localTypeReport(c.log, "empty-tgs-open") != c.want {
			t.Errorf("diagnostic %q: want %t", c.log, c.want)
		}
	}
}

func TestScriptedDNSDelaysTheFirstQueryOnly(t *testing.T) {
	const delay = 500 * time.Millisecond
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	d := serveLibrary235ScriptedDNS(server, "x.test", delay)
	defer d.Close()
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sent := time.Now()
	for _, typ := range []byte{1, 28, 1} {
		if _, err := client.Write([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, typ, 0, 1}); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 512)
	_ = client.SetReadDeadline(sent.Add(10 * time.Second))
	for i := range 3 {
		if _, err := client.Read(buf); err != nil {
			t.Fatalf("answer %d: %v", i+1, err)
		}
		if i == 0 {
			if waited := time.Since(sent); waited < delay {
				t.Errorf("the first answer came after %s, want at least %s", waited, delay)
			}
			_ = client.SetReadDeadline(time.Now().Add(delay * 4 / 5))
		}
	}
}
