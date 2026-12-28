package contract

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// The client of crypto/tls must take every record of the writer, and the data
// around them must stay whole in both directions.
func TestTLS13Writer(t *testing.T) {
	fx, err := newTLSFixtures()
	if err != nil {
		t.Fatal(err)
	}
	var secrets tls13Secrets
	conf := secrets.config(ptNewTLS13Server(fx))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		served <- func() error {
			raw, err := ln.Accept()
			if err != nil {
				return err
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			c := tls.Server(raw, conf)
			if err := c.Handshake(); err != nil {
				return err
			}
			w, err := secrets.writer(c, raw)
			if err != nil {
				return err
			}
			for _, send := range []func() error{
				w.ticket, func() error { return w.keyUpdate(false) }, w.ticket, func() error { return w.keyUpdate(true) }, func() error { return nil },
			} {
				if err := send(); err != nil {
					return err
				}
				if _, err := io.WriteString(w, "down"); err != nil {
					return err
				}
				got := make([]byte, 2)
				if _, err := io.ReadFull(c, got); err != nil || string(got) != "up" {
					return notMeasured("read %q: %w", got, err)
				}
			}
			return nil
		}()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	for i := range 5 {
		if i == 0 {
			if err := c.Handshake(); err != nil {
				t.Fatal(err)
			}
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "down" {
			t.Fatalf("round %d: read %q: %v", i, got, err)
		}
		if _, err := io.WriteString(c, "up"); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
