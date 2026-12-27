package contract

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// http10LeakMarker is a response body sent by the stand-in upstream. It must
// never reach a client whose request was refused locally.
const http10LeakMarker = "http10-forwarded"

// http10TransferEncodingRequest is one ordinary empty HTTP/1.0 request. The
// caller supplies the optional framing field line, if any.
func http10TransferEncodingRequest(extra string) string {
	return "GET http://example.com/http10-transfer-encoding HTTP/1.0\r\n" +
		"Host: example.com\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		extra +
		"\r\n" +
		"0\r\n\r\n"
}

func http10CheckTransferEncodingAnswer(raw []byte, endErr error, timedOut bool, forbidden ...string) error {
	if err := http234CheckProxyErrorAnswer(raw, endErr, timedOut, 400, "http_request_error", forbidden...); err != nil {
		return err
	}
	_, fields, _, err := http234ParseResponse(raw)
	if err != nil {
		return err
	}
	if len(rawHeaderValues(fields, "Transfer-Encoding")) != 0 {
		return errors.New("transfer coding in answer to HTTP/1.0")
	}
	return nil
}

func http10Exchange(ctx context.Context, addr, request string) error {
	c, err := dialRuleProxy(ctx, addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		return err
	}
	raw, endErr, timedOut := readAllClient(c, 6*time.Second)
	if err := http10CheckTransferEncodingAnswer(raw, endErr, timedOut, http10LeakMarker); err != nil {
		return fmt.Errorf("%w; raw %s", err, rawSnippet(raw, 256))
	}
	return nil
}

func runHTTP10TransferEncoding(ctx context.Context, cc *CaseContext) error {
	forwarded := make(chan struct{}, 1)
	addr, stop, err := startRawTarget(func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		select {
		case forwarded <- struct{}{}:
		default:
		}
		reply := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(http10LeakMarker), http10LeakMarker)
		_, _ = io.WriteString(c, reply)
	})
	if err != nil {
		return err
	}
	defer stop()
	k, p, err := ruleKDCAndProxy(ctx, cc, addr, "-read-timeout", "15s")
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	rows := []struct {
		name, request string
	}{
		{"chunked transfer coding only", http10TransferEncodingRequest("")},
		{"chunked transfer coding with Content-Length", http10TransferEncodingRequest("Content-Length: 0\r\n")},
	}
	var failures []error
	for _, row := range rows {
		if err := http10Exchange(ctx, p.Addr, row.request); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", row.name, err))
		}
	}
	select {
	case <-forwarded:
		failures = append(failures, errors.New("forwarded bytes for a refused HTTP/1.0 request"))
	case <-time.After(vectorRefusalWindow):
	}
	return errors.Join(failures...)
}

func init() {
	registerCoded(CodedCase{
		ID:        "http10-transfer-encoding",
		Catalogue: "STD-E1",
		Catches:   "accepts or forwards an HTTP/1.0 request with Transfer-Encoding, or fails to answer 400 http_request_error and close it",
		Run:       runHTTP10TransferEncoding,
	})
}
