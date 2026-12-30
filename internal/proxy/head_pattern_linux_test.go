package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"
)

func benchHeads(i int) (request, answer []byte) {
	return fmt.Appendf(nil, "GET http://127.0.0.1:18080/bytes/1024?seed=%d HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: text/html,application/xhtml+xml\r\nAccept-Language: en-GB,en;q=0.5\r\nAccept-Encoding: gzip\r\nTraceparent: 00-%032d-%016d-01\r\n\r\n", i, i, i),
		fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1024\r\nX-Body-SHA256: %064d\r\n\r\n", i)
}

func BenchmarkHeads(b *testing.B) {
	cfg := &Config{Pseudonym: testPseudonym}
	var requests, answers [64][]byte
	for i := range requests {
		requests[i], answers[i] = benchHeads(i)
	}
	for _, patterns := range []bool{false, true} {
		b.Run(fmt.Sprintf("patterns=%t", patterns), func(b *testing.B) {
			var l loopRun
			r := &loopRelay{s: &ClientSession{cfg: *cfg}}
			for i := 0; b.Loop(); i++ {
				if !patterns {
					l.requests, l.answers = headPatterns{skip: 9}, headPatterns{skip: 9}
				}
				if l.rewriteRequest(r, requests[i%64]) == 0 {
					b.Fatal("request")
				}
				r.fast.release()
				if _, ok := l.rewriteAnswer(r, answers[i%64]); !ok {
					b.Fatal("answer")
				}
			}
		})
	}
}

func rewriteAsRequest(cfg *Config, head []byte) ([]byte, int64, bool) {
	out, _, bodyLen, ok := appendFastRequest(nil, head, cfg.Pseudonym)
	return out, bodyLen, ok
}

func rewriteAsAnswer(cfg *Config, head []byte) ([]byte, int64, bool) {
	return appendFastResponse(nil, head, cfg.Pseudonym)
}

var patternDirections = []struct {
	name    string
	learn   headRewriter
	general func(*Config, []byte) ([]byte, int64, bool)
}{
	{"request", rewriteForPattern, rewriteAsRequest},
	{"answer", rewriteAnswerForPattern, rewriteAsAnswer},
}

// withoutDate leaves out the date that the proxy adds, which may differ by a second.
func withoutDate(head []byte) []byte {
	if i := bytes.LastIndex(head, []byte("Date: ")); i >= 0 && len(head)-i == len("Date: ")+len(http.TimeFormat)+len(crlf) {
		return head[:i]
	}
	return head
}

func TestHeadPatternFindsTheGaps(t *testing.T) {
	const request, answer = "GET http://a.example/%s HTTP/1.1\r\nHost: a.example\r\n%s\r\n", "HTTP/1.1 200 OK\r\n%sContent-Length: 3\r\n\r\n"
	requestHead := func(path, fields string) string { return fmt.Sprintf(request, path, fields) }
	answerHead := func(fields string) string { return fmt.Sprintf(answer, fields) }
	for _, c := range []struct {
		name      string
		direction int
		seen      []string
		next      string
		fits      bool
	}{
		{"the same request", 0, []string{requestHead("", "")}, requestHead("", ""), true},
		{"another path", 0, []string{requestHead("a", "")}, requestHead("b?c=d", ""), true},
		{"a control in the path", 0, []string{requestHead("a", "")}, requestHead("b\x01", ""), false},
		{"another host", 0, []string{requestHead("a", "")}, "GET http://b.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n", false},
		{"a new field value", 0, []string{requestHead("", "X: 1\r\n")}, requestHead("", "X: 2\r\n"), false},
		{"a value that has changed before", 0, []string{requestHead("", "X: 1\r\n"), requestHead("", "X: 2\r\n")}, requestHead("", "X: 345\r\n"), true},
		{"two of them", 0, []string{requestHead("", "X: 1\r\nTE: a\r\nY: 1\r\n"), requestHead("", "X: 2\r\nTE: a\r\nY: 1\r\n"), requestHead("", "X: 2\r\nTE: a\r\nY: 2\r\n")}, requestHead("", "X: 3\r\nTE: a\r\nY: 3\r\n"), true},
		{"a value with a blank at the end", 0, []string{requestHead("", "X: 1\r\n"), requestHead("", "X: 2\r\n")}, requestHead("", "X: 3 \r\n"), false},
		{"an empty value", 0, []string{requestHead("", "X: 1\r\n"), requestHead("", "X: 2\r\n")}, requestHead("", "X: \r\n"), false},
		{"a value with a control", 0, []string{requestHead("", "X: 1\r\n"), requestHead("", "X: 2\r\n")}, requestHead("", "X: 3\n\r\n"), false},
		{"a user agent has a rule of its own", 0, []string{requestHead("", "User-Agent: 1\r\n"), requestHead("", "User-Agent: 2\r\n")}, requestHead("", "User-Agent: 3\r\n"), false},
		{"one field more", 0, []string{requestHead("", "X: 1\r\n")}, requestHead("", "X: 1\r\nY: 1\r\n"), false},
		{"the mark itself", 0, []string{requestHead("", "X: "+patternMark+"\r\n")}, requestHead("", "X: "+patternMark+"\r\n"), false},
		{"an answer whose value has changed", 1, []string{answerHead("E: 1\r\n"), answerHead("E: 2\r\n")}, answerHead("E: 3\r\n"), true},
		{"a length has a rule of its own", 1, []string{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"}, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &Config{Pseudonym: testPseudonym}
			way := patternDirections[c.direction]
			var h headPatterns
			for _, head := range c.seen {
				h.learn(cfg, []byte(head), way.learn)
			}
			out, headLen, bodyLen, fits := h.apply(cfg, nil, []byte(c.next+"body"))
			if fits != c.fits {
				t.Fatalf("the pattern fits: %v, want %v", fits, c.fits)
			}
			if !fits {
				return
			}
			want, wantBody, _ := way.general(cfg, []byte(c.next))
			if !bytes.Equal(withoutDate(out), withoutDate(want)) || headLen != len(c.next) || bodyLen != wantBody {
				t.Errorf("got %q, %d and %d bytes, want %q", out, headLen, bodyLen, want)
			}
			if _, _, _, fits := h.apply(&Config{Pseudonym: "other"}, nil, []byte(c.next)); fits {
				t.Error("the pattern of another configuration fits")
			}
		})
	}
}

func TestHeadPatternsLearnLessAfterMisses(t *testing.T) {
	cfg := &Config{Pseudonym: testPseudonym}
	made := 0
	count := func(cfg *Config, head []byte) ([]byte, int64, bool, bool) {
		made++
		return rewriteForPattern(cfg, head)
	}
	var h headPatterns
	for i := range 1000 {
		h.learn(cfg, fmt.Appendf(nil, "GET http://h%d/ HTTP/1.1\r\nHost: a\r\n\r\n", i), count)
	}
	if made > 15 {
		t.Errorf("%d patterns for 1000 requests to different hosts", made)
	}
}

// FuzzHeadPattern compares a pattern with the rules that it stands for.
func FuzzHeadPattern(f *testing.F) {
	for i := range 3 {
		request, answer := benchHeads(i)
		request2, answer2 := benchHeads(i + 1)
		request3, answer3 := benchHeads(1 << i)
		f.Add(request, request2, request3)
		f.Add(answer, answer2, answer3)
	}
	f.Add([]byte("GET http://a/ HTTP/1.1\r\nHost: a\r\nX:1\r\nX: 2\r\n\r\n"), []byte("GET http://a/ HTTP/1.1\r\nHost: a\r\nX:1\r\nX: 3\r\n\r\n"), []byte("GET http://a/ HTTP/1.1\r\nHost: a\r\nX:1\r\nX: 4\r\n\r\n"))
	f.Fuzz(func(t *testing.T, first, second, next []byte) {
		cfg := &Config{Pseudonym: testPseudonym}
		for _, way := range patternDirections {
			var h headPatterns
			for _, head := range [][]byte{first, second} {
				if _, _, ok := way.general(cfg, head); ok && headEnd(head) == len(head) {
					h.learn(cfg, head, way.learn)
				}
			}
			out, headLen, bodyLen, ok := h.apply(cfg, nil, next)
			if !ok {
				continue
			}
			want, wantBody, valid := way.general(cfg, next[:headLen])
			if !valid || headLen != headEnd(next) || bodyLen != wantBody || !bytes.Equal(withoutDate(out), withoutDate(want)) {
				t.Errorf("%s: the pattern gives %q with %d bytes to come, the rules %q with %d", way.name, out, bodyLen, want, wantBody)
			}
		}
	})
}
