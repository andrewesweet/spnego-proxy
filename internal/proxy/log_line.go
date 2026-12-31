package proxy

import (
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// LogHandler writes the lines of [slog.JSONHandler]. It writes the line of a closed
// tunnel itself, the only one that comes with each tunnel.
type LogHandler struct {
	slog.Handler
	out *lineWriter
}

type lineWriter struct {
	mu  sync.Mutex
	w   io.Writer
	buf []byte
}

// NewLogHandler returns a handler that writes to w from LogLevel on.
func NewLogHandler(w io.Writer) *LogHandler {
	out := &lineWriter{w: w}
	return &LogHandler{slog.NewJSONHandler(out, &slog.HandlerOptions{Level: LogLevel}), out}
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (h *LogHandler) tunnelClosed(t *tunnel) bool {
	if LogLevel.Level() > slog.LevelInfo || !isPlainText(t.target) || !isPlainText(t.upstream) {
		return false
	}
	l := h.out
	l.mu.Lock()
	defer l.mu.Unlock()
	var ok bool
	if l.buf, ok = appendClosedLine(l.buf[:0], time.Now(), t); !ok {
		return false
	}
	_, _ = l.w.Write(l.buf)
	return true
}

// appendClosedLine gives false if the address of the client is no plain text. The
// zone in it is the name of a network interface.
func appendClosedLine(p []byte, now time.Time, t *tunnel) ([]byte, bool) {
	p = append(p, `{"time":"`...)
	p = now.AppendFormat(p, time.RFC3339Nano)
	p = append(p, `","level":"INFO","msg":"tunnel closed","client_addr":"`...)
	address := len(p)
	if s, ok := t.halves[0].src.(interface{ remoteAddress() netip.AddrPort }); ok {
		p = s.remoteAddress().AppendTo(p)
	} else {
		p = append(p, t.halves[0].src.RemoteAddr().String()...)
	}
	if !isPlainText(p[address:]) {
		return p, false
	}
	p = append(append(p, `","target":"`...), t.target...)
	p = append(append(p, `","reason":"`...), t.reason...)
	p = strconv.AppendInt(append(p, `","bytes_up":`...), t.halves[0].sent, 10)
	p = strconv.AppendInt(append(p, `,"bytes_down":`...), t.halves[1].sent, 10)
	if t.upstream != "" {
		p = append(append(p, `,"upstream_addr":"`...), t.upstream...)
		p = append(p, '"')
	}
	return append(p, "}\n"...), true
}

// isPlainText reports whether s stands in JSON as it is.
func isPlainText[T string | []byte](s T) bool {
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
