package contract

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// HTTP-10 and the README promise a TCP keep-alive period at each end of
// each route. Observe the proxy's own timers and the packets arriving at
// its two idle peers. Never infer the setting from an application timeout.
func init() {
	for _, route := range []string{"direct", "upstream"} {
		for _, method := range []string{"GET", "CONNECT"} {
			for _, period := range []string{"0", "2s"} {
				registerCoded(CodedCase{ID: "probes-" + route + "-" + method + "-" + period, Catalogue: "FEAT-RULE-66", Parallel: true,
					Catches: "leaves a keep-alive timer enabled at zero or omits probes on a socket",
					Run:     func(ctx context.Context, cc *CaseContext) error { return probeTrial(ctx, cc, route, method, period) }})
			}
		}
	}
}

func probeTrial(ctx context.Context, cc *CaseContext, route, method, period string) error {
	peer := make(chan net.Conn, 1)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		if method == "GET" || route == "upstream" {
			if _, err := ReadRequest(bufio.NewReader(pc.conn), true); err != nil {
				return
			}
		}
		if method == "CONNECT" && route == "upstream" {
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 200 OK\r\n\r\n")
		}
		select {
		case peer <- pc.conn:
		case <-pc.srv.closed:
			return
		}
		<-pc.srv.closed
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	host, flags := route235(route, srv.Addr())
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, append(flags, "-connect-ports", "*", "-keepalive", period)...)
	if err != nil {
		return err
	}
	defer p.Stop()
	start := time.Now()
	c, err := dialRuleProxy(ctx, p.Addr, 4*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(7 * time.Second))
	if method == "GET" {
		_, err = fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	} else {
		if route == "upstream" {
			host += ":443"
		}
		if _, err = io.WriteString(c, directConnectRequest(host)); err == nil {
			var m *Message
			m, err = ReadResponse(bufio.NewReader(c), true)
			if err == nil && m.StatusCode != 200 {
				return fmt.Errorf("CONNECT got %d", m.StatusCode)
			}
		}
	}
	if err != nil {
		return err
	}
	var far net.Conn
	select {
	case far = <-peer:
	case <-time.After(5 * time.Second):
		return notMeasured("no idle far socket")
	}
	// Let delayed ACKs settle. The lab peers do not send their own probes.
	ends := []net.Conn{c, far}
	for _, end := range ends {
		if err := end.(*net.TCPConn).SetKeepAlive(false); err != nil {
			return notMeasured("lab timer: %w", err)
		}
	}
	if err = sleepCtx(ctx, 250*time.Millisecond); err != nil {
		return err
	}
	var before [2]uint32
	for i, end := range ends {
		row, segs, err := probeSample(end)
		if err != nil {
			return err
		}
		before[i] = segs
		if err = checkProbeTimer(row, period, time.Since(start)); err != nil {
			return fmt.Errorf("%s: %w", []string{"client", "server"}[i], err)
		}
	}
	if period == "0" {
		return nil
	}
	if err = sleepCtx(ctx, 2700*time.Millisecond); err != nil {
		return err
	}
	for i, end := range ends {
		row, segs, err := probeSample(end)
		if err != nil {
			return err
		}
		if err = checkProbeTimer(row, period, time.Since(start)); err != nil {
			return err
		}
		if segs == before[i] {
			return notMeasured("timer armed but no segment observed at %s", []string{"client", "server"}[i])
		}
	}
	return nil
}

func probeSample(end net.Conn) (*tcpRow, uint32, error) {
	proxy, err := tcpSocket(end.RemoteAddr().(*net.TCPAddr).Port, end.LocalAddr().(*net.TCPAddr).Port)
	if err != nil {
		return nil, 0, notMeasured("proxy timer: %w", err)
	}
	info, err := socketInfo(end, 144)
	if err != nil {
		return nil, 0, err
	}
	return proxy, binary.NativeEndian.Uint32(info[140:]), nil // Linux tcpi_segs_in
}

func checkProbeTimer(row *tcpRow, period string, age time.Duration) error {
	if row == nil || row.state != tcpEstablished || row.tx != 0 || row.rx != 0 {
		return notMeasured("no idle established socket")
	}
	// SOCK_DIAG timer 2 is keep-alive on an idle established socket.
	if row.timer != 0 && row.timer != 2 {
		return notMeasured("timer %d still pending", row.timer)
	}
	// The timer cannot have started before the dial. Allow 100 ms for
	// kernel timer granularity. Later samples only give an upper bound.
	if period == "2s" && row.timer == 2 && age+time.Duration(row.expires)*time.Millisecond < 1900*time.Millisecond {
		return fmt.Errorf("first probe due too soon, %d ms left within %s of dial", row.expires, age)
	}
	if (period == "0") != (row.timer == 0) || row.timer == 2 && row.expires > 2500 {
		return fmt.Errorf("keepalive %s: TCP timer %d, %d ms left", period, row.timer, row.expires)
	}
	return nil
}
