package contract

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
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
	// glibc may otherwise use a host cache daemon or systemd-resolved
	// through a Unix socket, even in a private network namespace.
	hosts += net.IPv4(127, 0, 0, 3).String() + " resolver-probe.test\n"
	var setup strings.Builder
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0700); err != nil {
		return nil, notMeasured("empty cache directory: %w", err)
	}
	fmt.Fprintf(&setup, "if [ -d /run/nscd ]; then mount -n --bind %s /run/nscd; fi\n", quote(empty))
	for _, item := range []struct{ name, body string }{{"nsswitch.conf", "hosts: files dns\n"}, {"hosts", hosts}, {"resolv.conf", resolv}} {
		if item.body == "" {
			continue
		}
		path := filepath.Join(dir, item.name)
		if err := os.WriteFile(path, []byte(item.body), 0600); err != nil {
			return nil, notMeasured("write resolver fixture: %w", err)
		}
		fmt.Fprintf(&setup, "mount -n --bind %s /etc/%s\n", quote(path), item.name)
	}
	script := "exec unshare --user --map-root-user --mount --propagation private -- sh -ec " + quote(setup.String()+"exec \"$@\"") + " sh "
	out := *cc
	out.Bin = filepath.Join(dir, "proxy")
	wrapper := "#!/bin/sh\nif [ \"$1\" = --lab-probe ]; then " + script + "getent ahosts resolver-probe.test; fi\n" + script + quote(cc.Bin) + " \"$@\"\n"
	if err := os.WriteFile(out.Bin, []byte(wrapper), 0700); err != nil {
		return nil, notMeasured("resolver wrapper: %w", err)
	}
	probe := exec.CommandContext(ctx, out.Bin, "--lab-probe")
	msg, err := probe.CombinedOutput()
	if err != nil {
		return nil, notMeasured("private resolver mounts unavailable: %w: %s", err, strings.TrimSpace(string(msg)))
	}
	if fields := strings.Fields(string(msg)); len(fields) == 0 || fields[0] != net.IPv4(127, 0, 0, 3).String() {
		return nil, notMeasured("native resolver missed the private hosts entry")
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
	dialLimit := 4 * time.Second
	if kind == "families-short" {
		kind = "families"
		dialLimit = time.Second
	}
	switch kind {
	case "hosts":
		host = "proxy.hosts.test"
		cc, err = libraryHosts(ctx, cc, host)
	case "addresses", "families", "families-ready":
		host = "proxy.fallback.test"
		other := net.IPv4(127, 0, 0, 2).String()
		if kind != "addresses" {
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
	if kind == "families-ready" {
		// Give each trial its own port and proxy so a late attempt from
		// another dial cannot be mistaken for a simultaneous connection.
		var uncertain error
		for range 4 {
			if err := nameExchange(ctx, cc, loop, host, direct, kind, dialLimit); err != nil {
				if !isNotMeasured(err) {
					return err
				}
				uncertain = err
			}
		}
		return uncertain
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
		if err := nameExchange(ctx, cc, ip, host, direct, kind, dialLimit); err != nil {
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
func nameExchange(ctx context.Context, cc *CaseContext, ip, host string, direct bool, kind string, dialLimit time.Duration) error {
	port := "0"
	if kind == "families" {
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
	listeners := []*net.TCPListener{ln.(*net.TCPListener)}
	if kind == "families-ready" {
		other, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: ln.Addr().(*net.TCPAddr).Port})
		if err != nil {
			return notMeasured("second loopback family: %w", err)
		}
		defer other.Close()
		listeners = append(listeners, other)
	}
	if kind == "addresses" {
		last := byte(2)
		if ip == net.IPv4(127, 0, 0, 2).String() {
			last = 1
		}
		release, err := env.HoldLoopbackPort(ln.Addr().(*net.TCPAddr).Port, last)
		if err != nil {
			return notMeasured("reserve alternate address: %w", err)
		}
		defer release()
	}
	address := net.JoinHostPort(host, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	target := "origin.test:443"
	flags := []string{"-dial-timeout", dialLimit.String(), "-connect-ports", "*"}
	if direct {
		flags = append(flags, "-noproxy", "*")
		target = address
	}
	p, err := cc.startProxy(ctx, cc.KDC, address, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	err = nameTrial(listeners, p.Addr, target, direct, kind, dialLimit)
	if errors.Is(err, errReadySpacing) {
		// Both accepts may have followed a slow first login. Repeat
		// with the same proxy and a warm ticket. A single accept on
		// this retry cannot disprove the earlier ambiguous duplicate.
		for _, ln := range listeners {
			if e := ln.SetDeadline(time.Time{}); e != nil {
				return err
			}
		}
		if e := nameTrial(listeners, p.Addr, target, direct, kind, dialLimit); e != nil && !isNotMeasured(e) {
			return e
		}
	}
	return err
}

func nameTrial(listeners []*net.TCPListener, proxy, target string, direct bool, kind string, dialLimit time.Duration) error {
	type observation struct {
		at  time.Time
		err error
	}
	accepted := make(chan observation, len(listeners))
	for _, listener := range listeners {
		go func() {
			c, e := listener.Accept()
			accepted <- observation{time.Now(), e}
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
	}
	c, err := net.DialTimeout("tcp", proxy, 3*time.Second)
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
	if m.StatusCode != 200 {
		return fmt.Errorf("CONNECT status %d, want 200 (Proxy-Status %q)", m.StatusCode, m.Joined("Proxy-Status"))
	}
	marker := make([]byte, len("connected"))
	if _, err = io.ReadFull(br, marker); err != nil || string(marker) != "connected" {
		return fmt.Errorf("no marker from the destination (%v)", err)
	}
	if kind == "families-ready" {
		// A losing connection may close without sending a byte. Count
		// accepts, including any still queued when the winner sent its marker.
		until := time.Now().Add(30 * time.Millisecond)
		for _, listener := range listeners {
			if err := listener.SetDeadline(until); err != nil {
				return notMeasured("accept deadline: %w", err)
			}
		}
		var times []time.Time
		for range listeners {
			o := <-accepted
			if o.err == nil {
				times = append(times, o.at)
			} else if !errors.Is(o.err, os.ErrDeadlineExceeded) {
				return notMeasured("accept: %w", o.err)
			}
		}
		return judgeReadyFamilies(start, times)
	}
	// Stop at TCP acceptance. Time spent on a token after the dial is
	// outside C. The start of the upstream dial itself may be hidden.
	if kind == "families" {
		select {
		case o := <-accepted:
			if o.at.Sub(start) > dialLimit+time.Second {
				if !direct {
					return notMeasured("upstream dial start hidden and TCP acceptance after C plus tolerance")
				}
				return fmt.Errorf("fallback exceeded the shared %v deadline and tolerance", dialLimit)
			}
		default:
			return errors.New("the working address received no connection")
		}
	}
	return nil
}

var errReadySpacing = errors.New("both families connected but the spacing is uncertain")

// TUNNEL-4 requires a fresh connection after admission. From sending
// CONNECT to the later accept is an upper bound on the spacing of the
// starts. Subtracting the two accept times could hide a scheduler pause.
func judgeReadyFamilies(start time.Time, times []time.Time) error {
	if len(times) == 1 && !times[0].Before(start) {
		return nil
	}
	if len(times) != 2 || times[0].Before(start) || times[1].Before(start) {
		return notMeasured("cannot tie the accepts to this CONNECT")
	}
	elapsed := max(times[0].Sub(start), times[1].Sub(start))
	if elapsed >= 10*time.Millisecond {
		return notMeasured("%w (%s since CONNECT)", errReadySpacing, elapsed)
	}
	return fmt.Errorf("both families accepted within %s of CONNECT, below the 10 ms head start", elapsed)
}

func init() {
	for _, kind := range []string{"localhost", "hosts", "search", "absolute", "addresses", "families", "families-short", "families-ready"} {
		for _, route := range []string{"direct", "upstream"} {
			why := "cannot reach a named " + route + " endpoint using " + kind
			if kind == "families-ready" {
				why = "starts both address families together on the " + route + " route"
			}
			registerCoded(CodedCase{ID: "library-name-" + kind + "-" + route, Catalogue: "FEAT-RULE-57", Parallel: true,
				Catches: why,
				Run:     func(ctx context.Context, cc *CaseContext) error { return nameCase(ctx, cc, kind, route == "direct") }})
		}
	}
}
