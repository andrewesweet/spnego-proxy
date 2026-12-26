package verify

import (
	"strconv"
	"strings"
)

// Header is one field line. Name is matched case-insensitively.
type Header struct {
	Name  string
	Value string
}

type Kind int

const (
	KindInvalid Kind = iota
	KindNone
	KindLength
	KindChunked
)

type Result struct {
	Kind   Kind
	Length uint64
	Reason string
}

func invalid(reason string) Result { return Result{Kind: KindInvalid, Reason: reason} }

// Decide implements the RFC 9112 section 6 request framing decision over a
// header list. It is deliberately strict: any malformed Content-Length, a
// Content-Length together with Transfer-Encoding, or a Transfer-Encoding whose
// final coding is not chunked is rejected. With bugAcceptDifferingCL it accepts
// differing duplicate Content-Length values instead of rejecting (the planted bug).
func Decide(headers []Header, bugAcceptDifferingCL bool) Result {
	var clValues []string
	var teValues []string
	for _, h := range headers {
		name := strings.ToLower(h.Name)
		switch name {
		case "content-length":
			clValues = append(clValues, h.Value)
		case "transfer-encoding":
			teValues = append(teValues, h.Value)
		}
	}
	if len(clValues) > 0 && len(teValues) > 0 {
		return invalid("both content-length and transfer-encoding")
	}
	if len(teValues) > 0 {
		var tokens []string
		for _, v := range teValues {
			for _, part := range strings.Split(v, ",") {
				tok := strings.Trim(part, " \t")
				if tok == "" {
					return invalid("empty transfer-coding")
				}
				for i := 0; i < len(tok); i++ {
					c := tok[i]
					if c <= ' ' || c >= 0x7f || strings.ContainsRune("\"(),/:;<=>?@[\\]{}", rune(c)) {
						return invalid("invalid transfer-coding byte")
					}
				}
				tokens = append(tokens, strings.ToLower(tok))
			}
		}
		if len(tokens) == 0 {
			return invalid("no transfer-coding")
		}
		if tokens[len(tokens)-1] != "chunked" {
			return invalid("final transfer-coding is not chunked")
		}
		for i := 0; i < len(tokens)-1; i++ {
			if tokens[i] == "chunked" {
				return invalid("chunked applied more than once")
			}
		}
		return Result{Kind: KindChunked}
	}
	if len(clValues) > 0 {
		var seen bool
		var want uint64
		for _, v := range clValues {
			for _, part := range strings.Split(v, ",") {
				if part == "" {
					return invalid("empty content-length")
				}
				for i := 0; i < len(part); i++ {
					if part[i] < '0' || part[i] > '9' {
						return invalid("content-length is not ASCII digits")
					}
				}
				n, err := strconv.ParseUint(part, 10, 64)
				if err != nil {
					return invalid("content-length overflow")
				}
				if seen && n != want {
					if !bugAcceptDifferingCL {
						return invalid("differing duplicate content-length")
					}
				} else {
					seen, want = true, n
				}
			}
		}
		if !seen {
			return invalid("no content-length")
		}
		return Result{Kind: KindLength, Length: want}
	}
	return Result{Kind: KindNone}
}

// Encoded forms keep the fuzz/property input as two raw strings: each line is
// one Content-Length or Transfer-Encoding field value.
func decodeLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func DecideEncoded(cl, te string, bugAcceptDifferingCL bool) Result {
	var hs []Header
	for _, v := range decodeLines(cl) {
		hs = append(hs, Header{Name: "Content-Length", Value: v})
	}
	for _, v := range decodeLines(te) {
		hs = append(hs, Header{Name: "Transfer-Encoding", Value: v})
	}
	return Decide(hs, bugAcceptDifferingCL)
}

// CheckInvariants is an independent spec predicate for a Decide result. It
// never calls Decide. It returns "" when the result obeys RFC 9112 section 6
// as tightened here.
func CheckInvariants(cl, te string, r Result) string {
	clLines := decodeLines(cl)
	teLines := decodeLines(te)
	if len(clLines) > 0 && len(teLines) > 0 {
		if r.Kind != KindInvalid {
			return "accepted both Content-Length and Transfer-Encoding"
		}
		return ""
	}
	if len(clLines) == 0 && len(teLines) == 0 {
		if r.Kind != KindNone {
			return "rejected no framing headers"
		}
		return ""
	}
	if len(teLines) > 0 {
		var tokens []string
		for _, line := range teLines {
			for _, part := range strings.Split(line, ",") {
				tok := strings.Trim(part, " \t")
				if tok == "" {
					return wantInvalid(r, "empty transfer-coding")
				}
				for i := 0; i < len(tok); i++ {
					c := tok[i]
					if c <= ' ' || c >= 0x7f || strings.ContainsRune("\"(),/:;<=>?@[\\]{}", rune(c)) {
						return wantInvalid(r, "invalid transfer-coding byte")
					}
				}
				tokens = append(tokens, strings.ToLower(tok))
			}
		}
		if len(tokens) == 0 || tokens[len(tokens)-1] != "chunked" {
			return wantInvalid(r, "final transfer-coding is not chunked")
		}
		seenChunked := 0
		for _, tok := range tokens {
			if tok == "chunked" {
				seenChunked++
			}
		}
		if seenChunked != 1 {
			return wantInvalid(r, "chunked applied more than once")
		}
		if r.Kind != KindChunked {
			return "did not accept a valid final chunked Transfer-Encoding"
		}
		return ""
	}
	// Content-Length only.
	var want uint64
	seen := false
	for _, line := range clLines {
		for _, part := range strings.Split(line, ",") {
			if part == "" {
				return wantInvalid(r, "empty Content-Length")
			}
			for i := 0; i < len(part); i++ {
				if part[i] < '0' || part[i] > '9' {
					return wantInvalid(r, "non-digit Content-Length")
				}
			}
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return wantInvalid(r, "overflowing Content-Length")
			}
			if seen && n != want {
				return wantInvalid(r, "differing duplicate Content-Length")
			}
			seen, want = true, n
		}
	}
	if !seen {
		return wantInvalid(r, "no Content-Length")
	}
	if r.Kind != KindLength || r.Length != want {
		return "wrong Content-Length decision"
	}
	return ""
}

func wantInvalid(r Result, why string) string {
	if r.Kind != KindInvalid {
		return "accepted invalid headers (" + why + ")"
	}
	return ""
}
