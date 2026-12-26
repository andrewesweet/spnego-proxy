// Helper targets for the load-method research spike.
//
// Modes:
//
//	origin  minimal HTTP/1.1 server with a fixed-size response body
//	sink    TCP listener that accepts connections and discards bytes
//	echo    TCP echo listener (for CONNECT first-byte latency)
package main

import (
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
)

func main() {
	mode := flag.String("mode", "origin", "origin|sink|echo")
	addr := flag.String("addr", "127.0.0.1:19000", "listen address")
	bodySize := flag.Int("body", 1024, "origin response body size in bytes")
	tlsCert := flag.String("tls-cert", "", "origin: optional TLS certificate file")
	tlsKey := flag.String("tls-key", "", "origin: optional TLS key file")
	flag.Parse()

	switch *mode {
	case "origin":
		body := []byte(strings.Repeat("x", *bodySize))
		mux := http.NewServeMux()
		mux.HandleFunc("/echo-uri", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.RequestURI+"\n")
		})
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", itoa(len(body)))
			_, _ = w.Write(body)
		})
		srv := &http.Server{Addr: *addr, Handler: mux, MaxHeaderBytes: 1 << 20}
		var err error
		if *tlsCert != "" {
			err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil {
			log.Fatal(err)
		}
	case "sink":
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	case "echo":
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	default:
		log.Fatalf("unknown mode %q", *mode)
		os.Exit(2)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
