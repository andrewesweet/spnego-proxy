// A minimal relay. "copy" hides the TCP types so io.CopyBuffer cannot splice.
package main

import (
	"io"
	"log"
	"net"
	"os"
	"sync"
)

func main() {
	ln, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go relay(c.(*net.TCPConn), os.Args[2], os.Args[3] == "splice")
	}
}

func relay(c *net.TCPConn, upstream string, splice bool) {
	defer c.Close()
	d, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	u := d.(*net.TCPConn)
	defer u.Close()
	var wg sync.WaitGroup
	pump := func(dst, src *net.TCPConn) {
		if splice {
			_, _ = io.Copy(dst, src)
		} else {
			_, _ = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, make([]byte, 64<<10))
		}
		_ = dst.CloseWrite()
	}
	wg.Go(func() { pump(u, c) })
	wg.Go(func() { pump(c, u) })
	wg.Wait()
}
