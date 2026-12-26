package main

import (
	"io"
	"net"
	"os"
)

func main() {
	port, upPort := os.Getenv("PORT"), os.Getenv("UPSTREAM_PORT")
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		panic(err)
	}
	c, err := ln.Accept()
	if err != nil {
		panic(err)
	}
	u, err := net.Dial("tcp", "127.0.0.1:"+upPort)
	if err != nil {
		panic(err)
	}
	done := make(chan bool, 2)
	go func() { io.CopyBuffer(u, c, make([]byte, 65536)); u.(*net.TCPConn).CloseWrite(); done <- true }()
	go func() { io.CopyBuffer(c, u, make([]byte, 65536)); c.(*net.TCPConn).CloseWrite(); done <- true }()
	<-done
	<-done
}
