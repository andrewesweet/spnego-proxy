package proxy

import (
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestSecondAnswerEndsTheConnection(t *testing.T) {
	_, conn, peer, upstream := newTunnelTestConnections(t, "pipe")
	release := make(chan struct{})
	u := startUpload(conn, newHeadReader(conn), newResponseConn(peer, 0), false, func() error { <-release; return nil })
	s := &ClientSession{conn: conn}
	whole := make(chan bool, 1)
	go func() {
		whole <- s.finishUpload(u, &http.Request{Method: http.MethodPost, ProtoMajor: 1, ProtoMinor: 1}, &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1}, nil)
	}()
	if _, err := io.WriteString(upstream, "HTTP/1.1 200 OK\r\n"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if !<-whole {
		t.Error("the upload did not end whole")
	}
	expectInTime(t, "the read of the server", func() error { _, err := upstream.Read(make([]byte, 1)); return err }, io.EOF)
}

func TestUploadEitherFailsOrGoesOn(t *testing.T) {
	_, conn, peer, _ := newTunnelTestConnections(t, "pipe")
	begin := func() *upload { return &upload{client: conn, server: newResponseConn(peer, 0)} }
	failedFirst := begin()
	failedFirst.failed()
	if failedFirst.goOn() {
		t.Error("an upload that has failed goes on")
	}
	wentOn := begin()
	if !wentOn.goOn() {
		t.Fatal("a sound upload does not go on")
	}
	wentOn.failed()
	if wentOn.server.reads.stopped() {
		t.Error("an upload beside an answer cuts the answer")
	}
}

func TestFailedUploadIsTheReasonForNoAnswer(t *testing.T) {
	_, conn, peer, _ := newTunnelTestConnections(t, "pipe")
	reason := errors.New("the client went away")
	u := &upload{client: conn, reader: newHeadReader(conn), server: newResponseConn(peer, 0)}
	u.end(reason)
	if err := u.settle(nil, io.EOF); !errors.Is(err, reason) {
		t.Errorf("the reason is %v", err)
	}
}

func TestKeptRecordMeansAnUnfinishedUpload(t *testing.T) {
	_, conn, peer, _ := newTunnelTestConnections(t, "tls")
	transport := peer.(*upstreamTLSConn).transport
	u := startUpload(conn, newHeadReader(conn), newResponseConn(peer, 0), false, func() error {
		for !transport.keep([]byte("a record"), true) {
			time.Sleep(time.Millisecond)
		}
		return nil
	})
	if err := u.stop(); !errors.Is(err, errUploadStopped) {
		t.Errorf("the upload ended with %v", err)
	}
}

func TestAbandonSendsNoAlert(t *testing.T) {
	_, _, peer, upstream := newTunnelTestConnections(t, "tls12")
	u := &upload{server: newResponseConn(peer, 0)}
	u.abandon()
	if _, err := upstream.Read(make([]byte, 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("the server sees %v", err)
	}
}
