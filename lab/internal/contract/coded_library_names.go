package contract

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func libraryHosts(ctx context.Context, cc *CaseContext, names ...string) (*CaseContext, error) {
	return resolverFiles(ctx, cc, net.IPv4(127, 0, 0, 1).String()+" "+strings.Join(names, " ")+"\n", "")
}

// Only the contestant and a preliminary check see the alternate files. The
// wrappers live as long as the run's shared KDC. Never mount in the lab process.
func resolverFiles(ctx context.Context, cc *CaseContext, hosts, resolv string) (*CaseContext, error) {
	dir, err := os.MkdirTemp(cc.KDC.Dir, "resolver-")
	if err != nil {
		return nil, notMeasured("resolver directory: %w", err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	var setup strings.Builder
	for _, item := range []struct{ name, body string }{{"hosts", hosts}, {"resolv.conf", resolv}} {
		if item.body == "" {
			continue
		}
		path := filepath.Join(dir, item.name)
		if err := os.WriteFile(path, []byte(item.body), 0600); err != nil {
			return nil, notMeasured("write resolver fixture: %w", err)
		}
		fmt.Fprintf(&setup, "mount -n --bind %s /etc/%s\n", quote(path), item.name)
	}
	script := "#!/bin/sh\nexec unshare --user --map-root-user --mount --propagation private -- sh -ec " + quote(setup.String()+"exec \"$@\"") + " sh "
	out := *cc
	out.Bin = filepath.Join(dir, "proxy")
	if err := os.WriteFile(out.Bin, []byte(script+quote(cc.Bin)+" \"$@\"\n"), 0700); err != nil {
		return nil, notMeasured("resolver wrapper: %w", err)
	}
	probe := exec.CommandContext(ctx, "sh", "-c", script+"true")
	if msg, err := probe.CombinedOutput(); err != nil {
		return nil, notMeasured("private resolver mounts unavailable: %w: %s", err, strings.TrimSpace(string(msg)))
	}
	return &out, nil
}

// A single A answer is enough for both the search and absolute-name cases.
// Return NXDOMAIN for other names and an empty answer for other types.
func libraryDNSReply(q []byte, want string) ([]byte, string) {
	if len(q) < 17 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return nil, ""
	}
	i := 12
	var parts []string
	for {
		if i >= len(q) {
			return nil, ""
		}
		n := int(q[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(q) {
			return nil, ""
		}
		parts = append(parts, string(q[i:i+n]))
		i += n
	}
	if i+4 > len(q) {
		return nil, ""
	}
	name := strings.ToLower(strings.Join(parts, "."))
	r := append([]byte(nil), q[:i+4]...)
	r[2], r[3] = 0x81, 0x80
	clear(r[6:12])
	if name != want {
		r[3] |= 3
	} else if binary.BigEndian.Uint16(q[i:]) == 1 {
		r[7] = 1
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1)
	}
	return r, name
}

func nameCase(ctx context.Context, cc *CaseContext, kind string, direct bool) error {
	loop := net.IPv4(127, 0, 0, 1).String()
	host := "localhost"
	var err error
	var questions sync.Map
	switch kind {
	case "hosts":
		host = "proxy.hosts.test"
		cc, err = libraryHosts(ctx, cc, host)
	case "addresses", "families":
		host = "proxy.fallback.test"
		other := net.IPv4(127, 0, 0, 2).String()
		if kind == "families" {
			other = "::1"
		}
		cc, err = resolverFiles(ctx, cc, other+" "+host+"\n"+loop+" "+host+"\n", "")
	case "search", "absolute":
		if os.Getenv("LAB_NET") != "private" {
			return notMeasured("scripted DNS needs the lab's private network")
		}
		dns, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 1, byte(os.Getpid()), byte(time.Now().UnixNano())), Port: 53})
		if listenErr != nil {
			return notMeasured("start private DNS: %w", listenErr)
		}
		defer dns.Close()
		want := "proxy.lab.test"
		host = "proxy"
		if kind == "absolute" {
			host = want + "."
		}
		go func() {
			var buf [4096]byte
			for {
				n, from, e := dns.ReadFromUDP(buf[:])
				if e != nil {
					return
				}
				reply, name := libraryDNSReply(buf[:n], want)
				if reply != nil {
					questions.Store(name, true)
					_, _ = dns.WriteToUDP(reply, from)
				}
			}
		}()
		conf := "nameserver " + dns.LocalAddr().(*net.UDPAddr).IP.String() + "\nsearch lab.test\noptions ndots:5 attempts:1 timeout:1\n"
		cc, err = resolverFiles(ctx, cc, loop+" localhost\n", conf)
	}
	if err != nil {
		return err
	}
	// Invert the working address so selecting a fixed family or the first
	// address can never suffice. Either order is legal.
	endpoints := []string{loop}
	if kind == "addresses" {
		endpoints = append(endpoints, net.IPv4(127, 0, 0, 2).String())
	}
	if kind == "families" {
		endpoints = append(endpoints, "::1")
	}
	for _, ip := range endpoints {
		if err := nameExchange(ctx, cc, ip, host, direct, kind == "families"); err != nil {
			return fmt.Errorf("%s to %s: %w", kind, ip, err)
		}
	}
	if kind == "absolute" || kind == "search" {
		if _, ok := questions.Load("proxy.lab.test"); !ok {
			return fmt.Errorf("missing question for the scripted host")
		}
		if _, ok := questions.Load("proxy.lab.test.lab.test"); ok && kind == "absolute" {
			return fmt.Errorf("appended the search suffix to an absolute name")
		}
	}
	return nil
}

// A marker from the listener distinguishes a real dial from a local 200.
func nameExchange(ctx context.Context, cc *CaseContext, ip, host string, direct, silentOther bool) error {
	port := "0"
	if silentOther {
		// Keep an unresponsive address in the other family at the same port.
		// Swap the families so either preference sees a stalled first dial.
		blocked, err := silentLoopback(ip != "::1")
		if err != nil {
			return notMeasured("silent loopback: %w", err)
		}
		defer blocked.Close()
		_, port, _ = net.SplitHostPort(blocked.Addr())
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return notMeasured("listen on loopback: %w", err)
	}
	defer ln.Close()
	address := net.JoinHostPort(host, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	target := "origin.test:443"
	flags := []string{"-dial-timeout", "4s", "-connect-ports", "*"}
	if direct {
		flags = append(flags, "-noproxy", "*")
		target = address
	}
	p, err := cc.startProxy(ctx, cc.KDC, address, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if !direct {
			r, e := ReadRequest(bufio.NewReader(c), true)
			if e != nil || r.Method != "CONNECT" || !ptSameTarget(r.Target, target) {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		}
		_, _ = io.WriteString(c, "connected")
	}()
	c, err := net.DialTimeout("tcp", p.Addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	start := time.Now()
	if _, err = io.WriteString(c, directConnectRequest(target)); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	m, err := ReadResponse(br, true)
	if err != nil {
		return err
	}
	if silentOther && time.Since(start) > 5*time.Second {
		return fmt.Errorf("fallback exceeded the shared 4 s deadline and tolerance")
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("CONNECT status %d, want 200", m.StatusCode)
	}
	marker := make([]byte, len("connected"))
	if _, err = io.ReadFull(br, marker); err != nil || string(marker) != "connected" {
		return fmt.Errorf("no marker from the destination (%v)", err)
	}
	return nil
}

func init() {
	for _, kind := range []string{"localhost", "hosts", "search", "absolute", "addresses", "families"} {
		for _, route := range []string{"direct", "upstream"} {
			registerCoded(CodedCase{ID: "library-name-" + kind + "-" + route, Catalogue: "FEAT-RULE-57", Parallel: true,
				Catches: "cannot reach a named " + route + " endpoint using " + kind,
				Run:     func(ctx context.Context, cc *CaseContext) error { return nameCase(ctx, cc, kind, route == "direct") }})
		}
	}
}
