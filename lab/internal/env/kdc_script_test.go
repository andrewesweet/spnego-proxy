package env

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scriptFakeKDC struct {
	port  int
	tcp   net.Listener
	udp   net.PacketConn
	seen  atomic.Int64
	reply []byte
}

func startScriptFakeKDC(t *testing.T, reply []byte) *scriptFakeKDC {
	t.Helper()
	var tcp net.Listener
	var udp net.PacketConn
	var port int
	for range 30 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			_ = ln.Close()
			continue
		}
		tcp, udp, port = ln, pc, p
		break
	}
	if tcp == nil {
		t.Fatal("could not bind fake KDC")
	}
	f := &scriptFakeKDC{port: port, tcp: tcp, udp: udp, reply: reply}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(hdr[:])
				if n > 1<<20 {
					return
				}
				buf := make([]byte, n)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				f.seen.Add(1)
				_ = writeKDCFrame(c, f.reply)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				f.seen.Add(1)
				_, _ = udp.WriteTo(f.reply, addr)
			}
		}
	}()
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
	})
	return f
}

func scriptTestKDC(t *testing.T, fake *scriptFakeKDC) *KDC {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "krb5.conf")
	body := fmt.Sprintf("[libdefaults]\n default_realm = TEST.LOCAL\n[realms]\n TEST.LOCAL = {\n  kdc = 127.0.0.1:%d\n }\n", fake.port)
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &KDC{Dir: dir, Realm: "TEST.LOCAL", Krb5Conf: conf, port: fake.port}
}

func scriptTestASReq(proof bool) []byte {
	fields := append(derWrap(0xa1, derInt(0x02, 5)), derWrap(0xa2, derInt(0x02, 10))...)
	if proof {
		item := derWrap(0x30, append(derWrap(0xa1, derInt(0x02, 2)), derWrap(0xa2, derWrap(0x04, []byte{1, 2, 3}))...))
		fields = append(fields, derWrap(0xa3, derWrap(0x30, item))...)
	}
	return derWrap(0x6a, derWrap(0x30, fields))
}

func scriptTestTGSReq(renew bool) []byte {
	flags := make([]byte, 4)
	if renew {
		const bit = 30
		flags[bit/8] |= 1 << uint(7-bit%8)
	}
	body := derWrap(0x30, derWrap(0xa0, derWrap(0x03, append([]byte{0}, flags...))))
	fields := append(derWrap(0xa1, derInt(0x02, 5)), derWrap(0xa2, derInt(0x02, 12))...)
	fields = append(fields, derWrap(0xa4, body)...)
	return derWrap(0x6c, derWrap(0x30, fields))
}

func scriptWriteTCP(t *testing.T, addr string, body []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeKDCFrame(c, body); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	reply := make([]byte, n)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestScriptedKDCDropsProofAnswersAndCountsProofs(t *testing.T) {
	fake := startScriptFakeKDC(t, []byte{0x6a, 0x00})
	k := scriptTestKDC(t, fake)
	p, err := k.Script(KDCProxyOptions{DropProofAnswers: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	conf, _ := os.ReadFile(k.Krb5Conf)
	if !strings.Contains(string(conf), fmt.Sprintf("127.0.0.1:%d", p.Port())) {
		t.Fatalf("krb5.conf was not pointed at the relay: %s", conf)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", p.Port())

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeKDCFrame(c, scriptTestASReq(true)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err == nil {
		t.Fatal("relay forwarded the answer to a proof although DropProofAnswers is set")
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := writeKDCFrame(c, scriptTestASReq(false)); err != nil {
		t.Fatal(err)
	}
	var h2 [4]byte
	if _, err := io.ReadFull(c, h2[:]); err != nil {
		t.Fatalf("non-proof request got no forwarded answer: %v", err)
	}
	if got := int(binary.BigEndian.Uint32(h2[:])); got != len(fake.reply) {
		t.Fatalf("reply length = %d, want %d", got, len(fake.reply))
	}
	if p.ProofRequests() != 1 {
		t.Fatalf("ProofRequests = %d, want 1", p.ProofRequests())
	}
	if fake.seen.Load() != 2 {
		t.Fatalf("upstream KDC saw %d requests, want 2 (both requests forwarded)", fake.seen.Load())
	}
	// Switching the drop off lets a later proof answer through.
	p.SetDropProofAnswers(false)
	if err := writeKDCFrame(c, scriptTestASReq(true)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, h2[:]); err != nil {
		t.Fatalf("proof answer was not forwarded after SetDropProofAnswers(false): %v", err)
	}
	if p.ProofRequests() != 2 {
		t.Fatalf("ProofRequests after second proof = %d, want 2", p.ProofRequests())
	}
}

func TestScriptedKDCDeclinesAndCountsRenewal(t *testing.T) {
	fake := startScriptFakeKDC(t, []byte{0x6d, 0x00})
	k := scriptTestKDC(t, fake)
	p, err := k.Script(KDCProxyOptions{DeclineRenewal: true})
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", p.Port())
	reply := scriptWriteTCP(t, addr, scriptTestTGSReq(true))
	if fake.seen.Load() != 0 {
		t.Fatalf("declined renewal was forwarded to the KDC (%d request(s))", fake.seen.Load())
	}
	v, ok := derRead(reply)
	if !ok || v.tag != 0x7e {
		t.Fatalf("declined renewal answer is not a KRB-ERROR: %x", reply)
	}
	seq, ok := derRead(v.content)
	if !ok || seq.tag != 0x30 {
		t.Fatalf("KRB-ERROR has no sequence: %x", reply)
	}
	codeBytes, ok := derChild(seq.content, 0xa6)
	if !ok {
		t.Fatalf("KRB-ERROR has no error-code: %x", reply)
	}
	code, ok := derRead(codeBytes)
	if !ok || code.tag != 0x02 || len(code.content) != 1 || code.content[0] != 12 {
		t.Fatalf("KRB-ERROR error-code = %v (%x), want 12", code.content, code.content)
	}
	sname, ok := derChild(seq.content, 0xaa)
	if !ok {
		t.Fatalf("KRB-ERROR has no sname: %x", reply)
	}
	if sv, ok := derRead(sname); !ok || sv.tag != 0x30 {
		t.Fatalf("KRB-ERROR sname is not a PrincipalName sequence: %x", sname)
	}
	if p.RenewRequests() != 1 || p.RenewGranted() != 0 {
		t.Fatalf("renew counts = %d/%d, want 1/0", p.RenewRequests(), p.RenewGranted())
	}
	// A non-renewal TGS request is still forwarded.
	_ = scriptWriteTCP(t, addr, scriptTestTGSReq(false))
	if fake.seen.Load() != 1 {
		t.Fatalf("normal TGS request count = %d, want 1", fake.seen.Load())
	}
	p.Close()

	p2, err := k.Script(KDCProxyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	addr2 := fmt.Sprintf("127.0.0.1:%d", p2.Port())
	reply = scriptWriteTCP(t, addr2, scriptTestTGSReq(true))
	if len(reply) == 0 || reply[0] != 0x6d {
		t.Fatalf("forwarded renewal reply = %x, want TGS_REP", reply)
	}
	if p2.RenewRequests() != 1 || p2.RenewGranted() != 1 {
		t.Fatalf("forwarded renew counts = %d/%d, want 1/1", p2.RenewRequests(), p2.RenewGranted())
	}
}

func TestScriptedKDCCloseClosesAcceptedSockets(t *testing.T) {
	fake := startScriptFakeKDC(t, []byte{0x6a, 0x00})
	k := scriptTestKDC(t, fake)
	p, err := k.Script(KDCProxyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.Port()), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond)
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return while an accepted socket was open")
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("accepted socket stayed open after Close")
	}
}

// TestRelayClosesEveryConnection closes a relay while clients connect. A
// connection that is accepted after Close has swept must not stay open.
func TestRelayClosesEveryConnection(t *testing.T) {
	for range 50 {
		relay, err := startKDCProxy("127.0.0.1:1", "TEST.LOCAL", 0, KDCProxyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relay.Port()), time.Second)
				if err != nil {
					return // it came after the end of the listener
				}
				defer c.Close()
				// If a reset was lost, a byte sent to the closed socket
				// elicits another. One byte cannot complete the four-byte
				// frame length, so a leaked handler still waits for input.
				end := time.Now().Add(3 * time.Second)
				_ = c.SetReadDeadline(end.Add(-2 * time.Second))
				var buf [1]byte
				_, err = c.Read(buf[:])
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					_ = c.SetDeadline(end)
					_, _ = c.Write([]byte{0})
					_, err = c.Read(buf[:])
				}
				if err == nil {
					t.Error("unexpected reply from a closed relay")
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Error("a connection stayed open after Close")
				}
			})
		}
		relay.Close()
		relay.mu.Lock()
		if n := len(relay.conns); n != 0 {
			t.Errorf("%d connections still registered after Close", n)
		}
		relay.mu.Unlock()
		wg.Wait()
	}
}

// A copy of the replica proof at the primary and one distinct primary
// retry are both allowed under BREAKER-4.
func TestPrimaryProofCount(t *testing.T) {
	replica := &KDCProxy{proofSeen: map[string]bool{"first": true}, proofDistinct: 1}
	if replica.DistinctProofRequests() != 1 {
		t.Fatal("need one replica proof")
	}
	primary := &KDCProxy{proofSeen: map[string]bool{"first": true, "retry": true}, proofDistinct: 2}
	if n := primary.ProofsOnlyHere(replica); n != 1 {
		t.Errorf("counted %d primary retries, want one", n)
	}
}
