package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"
)

func main() {
	relayBin := os.Args[1]
	const n = 256 << 20 // 256 MiB
	upPort := os.Getenv("UPSTREAM_PORT")
	relayPort := os.Getenv("PORT")
	ln, err := net.Listen("tcp", "127.0.0.1:"+upPort)
	if err != nil {
		panic(err)
	}
	cmd := exec.Command(relayBin)
	cmd.Env = append(os.Environ(), "PORT="+relayPort, "UPSTREAM_PORT="+upPort, "MAX_CONN=1")
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	var c net.Conn
	for i := 0; i < 200; i++ {
		c, err = net.Dial("tcp", "127.0.0.1:"+relayPort)
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		panic(err)
	}
	var sinkErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		u, err := ln.Accept()
		if err != nil {
			sinkErr = err
			return
		}
		defer u.Close()
		buf := make([]byte, 65536)
		var total int64
		for total < n {
			r, err := u.Read(buf)
			if err != nil {
				sinkErr = err
				return
			}
			total += int64(r)
		}
		_, sinkErr = u.Write([]byte("OK"))
	}()
	buf := make([]byte, 65536)
	for i := range buf {
		buf[i] = byte(i)
	}
	start := time.Now()
	var sent int64
	for sent < n {
		k, err := c.Write(buf)
		if err != nil {
			panic(err)
		}
		sent += int64(k)
	}
	var ok [2]byte
	if _, err := io.ReadFull(c, ok[:]); err != nil {
		panic(err)
	}
	elapsed := time.Since(start)
	c.Close()
	<-done
	if sinkErr != nil || string(ok[:]) != "OK" {
		panic(fmt.Sprintf("sink err=%v ok=%q", sinkErr, ok))
	}
	_ = cmd.Wait()
	fmt.Printf("%.1f ms %.1f MB/s\n", float64(elapsed.Microseconds())/1000.0, float64(n)/1048576.0/elapsed.Seconds())
}
