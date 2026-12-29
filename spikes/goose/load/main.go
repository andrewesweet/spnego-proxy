// Drives the Goose spike programs: many tunnels at once, bulk transfer, and
// what happens to the other connections when a worker is lost.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	proxy  = flag.String("proxy", "", "address of the proxy")
	pid    = flag.Int("pid", 0, "process id of the proxy, for its CPU time and memory")
	n      = flag.Int("n", 1000, "tunnels")
	size   = flag.Int64("bytes", 1<<20, "bytes in each direction of each tunnel")
	mode   = flag.String("mode", "echo", "echo, bulk or crash")
	poison = flag.Int("poison", 0, "poisoned requests; in echo they arrive while the bytes flow")
	wait   = flag.Duration("wait", 3*time.Second, "crash: how long a tunnel may be silent")
)

func dial(target string) (net.Conn, error) {
	c, err := net.Dial("tcp", *proxy)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	want := "HTTP/1.1 200 Connection established\r\n\r\n"
	head := make([]byte, len(want))
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	if string(head) != want {
		return nil, fmt.Errorf("answer %q", head)
	}
	return c, nil
}

func origin(serve func(net.Conn)) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().String()
}

func echo(c net.Conn) {
	defer c.Close()
	// A plain copy: the splice of io.Copy would hide errors of ours behind the kernel's.
	buf := make([]byte, 32768)
	for {
		k, err := c.Read(buf)
		if k > 0 {
			if _, err := c.Write(buf[:k]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL", err)
		os.Exit(1)
	}
}

// cpu gives the user and system seconds of the proxy.
func cpu() float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", *pid))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+2:]))
	u, _ := strconv.ParseFloat(f[11], 64)
	s, _ := strconv.ParseFloat(f[12], 64)
	return (u + s) / 100
}

func status() string {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", *pid))
	if err != nil {
		return "gone"
	}
	defer f.Close()
	var out []string
	for s := bufio.NewScanner(f); s.Scan(); {
		for _, k := range []string{"VmSize:", "VmRSS:", "Threads:"} {
			if strings.HasPrefix(s.Text(), k) {
				out = append(out, strings.Join(strings.Fields(s.Text()), " "))
			}
		}
	}
	fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", *pid))
	return strings.Join(out, ", ") + fmt.Sprintf(", %d descriptors", len(fds))
}

func open(target string) []net.Conn {
	conns := make([]net.Conn, *n)
	var wg sync.WaitGroup
	gate := make(chan struct{}, 200)
	for i := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			c, err := dial(target)
			<-gate
			must(err)
			conns[i] = c
		}()
	}
	wg.Wait()
	return conns
}

func fill(b []byte, id, at int64) {
	for i := range b {
		p := at + int64(i)
		b[i] = byte(p*31 + p>>9 + id*17)
	}
}

func runEcho() {
	start := time.Now()
	conns := open(origin(echo))
	fmt.Printf("open: %d tunnels at once after %.0f ms, %s\n", len(conns), time.Since(start).Seconds()*1000, status())
	c0 := cpu()
	start = time.Now()
	var wg sync.WaitGroup
	var good atomic.Int64
	if *poison > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ended := 0
			for range *poison {
				if p, err := net.Dial("tcp", *proxy); err == nil {
					io.WriteString(p, "CONNECT poison:99999 HTTP/1.1\r\n\r\n")
					p.SetDeadline(time.Now().Add(*wait))
					if _, err := p.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
						ended++
					}
					p.Close()
				}
			}
			fmt.Printf("poison: %d requests while the bytes flowed, %d of them ended, the last after %.2f s\n",
				*poison, ended, time.Since(start).Seconds())
		}()
	}
	for i, c := range conns {
		id := int64(i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			b := make([]byte, 16384)
			for at := int64(0); at < *size; {
				k := min(int64(len(b)), *size-at)
				fill(b[:k], id, at)
				if _, err := c.Write(b[:k]); err != nil {
					return
				}
				at += k
			}
			c.(*net.TCPConn).CloseWrite()
		}()
		go func() {
			defer wg.Done()
			b, want := make([]byte, 16384), make([]byte, 16384)
			at := int64(0)
			for {
				k, err := c.Read(b)
				fill(want[:k], id, at)
				if !bytes.Equal(b[:k], want[:k]) {
					return
				}
				at += int64(k)
				if err == io.EOF && at == *size {
					good.Add(1)
				}
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	d := time.Since(start).Seconds()
	gib := float64(int64(*n)**size*2) / (1 << 30)
	fmt.Printf("echo: %d of %d tunnels byte-exact to the end of the stream, %.2f GiB in %.2f s, proxy CPU %.2f s = %.3f s/GiB\n",
		good.Load(), *n, gib, d, cpu()-c0, (cpu()-c0)/gib)
	fmt.Println("after:", status())
	if good.Load() != int64(*n) {
		os.Exit(1)
	}
}

func runBulk() {
	target := origin(func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 262144)
		for left := *size; left > 0; {
			k, err := c.Write(b[:min(left, int64(len(b)))])
			if err != nil {
				return
			}
			left -= int64(k)
		}
	})
	conns := open(target)
	c0, start := cpu(), time.Now()
	var wg sync.WaitGroup
	var total atomic.Int64
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 262144)
			for {
				k, err := c.Read(b)
				total.Add(int64(k))
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	d := time.Since(start).Seconds()
	gib := float64(total.Load()) / (1 << 30)
	fmt.Printf("bulk: %d tunnels, %.1f GiB in %.2f s = %.1f Gbit/s, proxy CPU %.3f s/GiB\n",
		*n, gib, d, gib*8.589934592/d, (cpu()-c0)/gib)
	if total.Load() != int64(*n)**size {
		os.Exit(1)
	}
}

func ping(c net.Conn, text string) error {
	c.SetDeadline(time.Now().Add(*wait))
	if _, err := io.WriteString(c, text); err != nil {
		return err
	}
	b := make([]byte, len(text))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != text {
		return errors.New("wrong bytes")
	}
	return nil
}

func runCrash() {
	conns := open(origin(echo))
	for i, c := range conns {
		must(ping(c, fmt.Sprintf("before %d", i)))
	}
	// A client that has sent half of its head when the worker is lost.
	half, err := net.Dial("tcp", *proxy)
	must(err)
	io.WriteString(half, "CONNECT 127.0.0.1:1 HT")
	time.Sleep(50 * time.Millisecond)
	fmt.Println("before:", status())

	var slowest time.Duration
	for range max(*poison, 1) {
		p, err := net.Dial("tcp", *proxy)
		must(err)
		io.WriteString(p, "CONNECT poison:99999 HTTP/1.1\r\n\r\n")
		p.SetDeadline(time.Now().Add(*wait))
		_, err = p.Read(make([]byte, 1))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			fmt.Println("poisoned client: left hanging")
		} else {
			fmt.Println("poisoned client:", err)
		}
		at := time.Now()
		c, err := dial(origin(echo))
		if err != nil {
			fmt.Println("a new client is not served:", err)
			break
		}
		must(ping(c, "new"))
		slowest = max(slowest, time.Since(at))
		c.Close()
	}
	var kept, closed, hung atomic.Int64
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := ping(c, fmt.Sprintf("after %d", i))
			switch {
			case err == nil:
				kept.Add(1)
			case errors.Is(err, os.ErrDeadlineExceeded):
				hung.Add(1)
			default:
				closed.Add(1)
			}
		}()
	}
	wg.Wait()
	io.WriteString(half, "TP/1.1\r\n\r\n")
	half.SetDeadline(time.Now().Add(*wait))
	line, err := bufio.NewReader(half).ReadString('\n')
	fmt.Printf("tunnels: %d go on, %d closed, %d left hanging\n", kept.Load(), closed.Load(), hung.Load())
	fmt.Printf("half a head: %q %v\n", strings.TrimSpace(line), err)
	fmt.Printf("a new tunnel took at most %.1f ms after the loss\n", slowest.Seconds()*1000)
	fmt.Println("after:", status())
}

func main() {
	flag.Parse()
	switch *mode {
	case "echo":
		runEcho()
	case "bulk":
		runBulk()
	case "crash":
		runCrash()
	}
}
