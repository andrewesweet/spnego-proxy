package proxy

import (
	"bytes"
	"slices"
)

const (
	patternGapsMost  = 5
	patternSkipsMost = 255
	patternMark      = "~a-gap-in-the-pattern~"
)

// headPattern is a head that was rewritten, as it came and as it went on. A head
// that differs only in its gaps goes on the same way, without the rules being
// asked again. A gap is the path of a request or the value of a field that has no
// rule of its own.
type headPattern struct {
	rules     patternRules
	head      []byte
	varies    []int    // the lines with a gap
	in, out   [][]byte // around the gaps
	bodyLen   int64
	needsDate bool
}

// patternRules is all of the configuration that a rewritten head depends on.
type patternRules struct {
	pseudonym string
	noProxy   *NoProxyMatcher
}

func rulesOf(cfg *Config) patternRules { return patternRules{cfg.Pseudonym, cfg.NoProxy} }

// headRewriter gives what goes on for a head, but for the date that it needs.
type headRewriter func(cfg *Config, head []byte) (out []byte, bodyLen int64, needsDate, ok bool)

// newHeadPattern makes a pattern of head. The lines that differ from old, a head
// with the same fields, become gaps.
func newHeadPattern(old *headPattern, cfg *Config, head []byte, rewrite headRewriter) *headPattern {
	h := &headPattern{rules: rulesOf(cfg), head: bytes.Clone(head)}
	lines := bytes.SplitAfter(h.head, []byte(crlf))
	if isRequest := !bytes.HasPrefix(head, []byte("HTTP/")); isRequest {
		h.varies = []int{0}
	}
	if old != nil && old.rules == h.rules {
		h.varies = append(h.varies, changedFields(old, lines)...)
	}
	var marked []byte
	from := 0
	for i, line := range lines {
		if slices.Contains(h.varies, i) {
			start, end := gapIn(i, line)
			at := len(h.head) - len(bytes.Join(lines[i:], nil))
			h.in = append(h.in, h.head[from:at+start])
			from = at + end
			marked = append(append(append(marked, line[:start]...), patternMark...), line[end:]...)
		} else {
			marked = append(marked, line...)
		}
	}
	h.in = append(h.in, h.head[from:])
	out, bodyLen, needsDate, ok := rewrite(cfg, marked)
	h.out, h.bodyLen, h.needsDate = bytes.Split(out, []byte(patternMark)), bodyLen, needsDate
	if !ok || len(h.out) != len(h.in) {
		return nil
	}
	return h
}

// gapIn finds the gap in line i of a head: the path without its first slash, or
// the value.
func gapIn(i int, line []byte) (start, end int) {
	if i == 0 {
		authority := bytes.Index(line, []byte("://")) + len("://")
		return authority + bytes.IndexByte(line[authority:], '/') + 1, bytes.LastIndexByte(line, ' ')
	}
	return bytes.IndexByte(line, ':') + len(": "), len(line) - len(crlf)
}

func changedFields(old *headPattern, lines [][]byte) (varies []int) {
	before := bytes.SplitAfter(old.head, []byte(crlf))
	if len(before) != len(lines) {
		return nil
	}
	for i := 1; i < len(lines); i++ {
		name, value, _ := bytes.Cut(lines[i], []byte(": "))
		if oldName, _, _ := bytes.Cut(before[i], []byte(": ")); !bytes.Equal(name, oldName) {
			return nil
		}
		if (slices.Contains(old.varies, i) || !bytes.Equal(lines[i], before[i])) && fieldBit(name) == 0 &&
			isTidyValue(bytes.TrimSuffix(value, []byte(crlf))) && len(varies) < patternGapsMost-1 {
			varies = append(varies, i)
		}
	}
	return varies
}

func isTidyValue(v []byte) bool {
	return len(v) > 0 && !isBlank(v[0]) && !isBlank(v[len(v)-1]) && allValueBytes(v)
}

// apply appends to dst what goes on for the head at the start of p.
func (h *headPattern) apply(dst, p []byte) (out []byte, headLen int, ok bool) {
	out = dst
	rest := p
	for i, part := range h.in {
		if !bytes.HasPrefix(rest, part) {
			return dst, 0, false
		}
		rest = rest[len(part):]
		out = append(out, h.out[i]...)
		if i == len(h.varies) {
			break
		}
		var n int
		if h.varies[i] == 0 {
			n = bytes.IndexByte(rest, ' ')
			ok = n >= 0 && targetBytes.containsAll(rest[:n])
		} else {
			n = bytes.IndexByte(rest, '\r')
			ok = n >= 0 && isTidyValue(rest[:n])
		}
		if !ok {
			return dst, 0, false
		}
		out = append(out, rest[:n]...)
		rest = rest[n:]
	}
	if h.needsDate {
		out = appendDate(out)
	}
	return out, len(p) - len(rest), true
}

// headPatterns holds the last pattern of a loop for one direction. After misses it
// makes fewer new ones.
type headPatterns struct {
	last         *headPattern
	missed, skip int
}

func (h *headPatterns) apply(cfg *Config, dst, p []byte) (out []byte, headLen int, bodyLen int64, ok bool) {
	if h.last == nil || h.last.rules != rulesOf(cfg) {
		return dst, 0, 0, false
	}
	if out, headLen, ok = h.last.apply(dst, p); !ok || headLen > loopHeadMost {
		return dst, 0, 0, false
	}
	h.missed = 0
	return out, headLen, h.last.bodyLen, true
}

// learn makes a pattern of a head that the last one did not fit and that the rules
// let pass.
func (h *headPatterns) learn(cfg *Config, head []byte, rewrite headRewriter) {
	if h.skip > 0 {
		h.skip--
		return
	}
	h.missed = min(2*h.missed+1, patternSkipsMost)
	if h.missed > 7 { // the first few may still find gaps
		h.skip = h.missed
	}
	h.last = newHeadPattern(h.last, cfg, head, rewrite)
}

func rewriteForPattern(cfg *Config, head []byte) (out []byte, bodyLen int64, needsDate, ok bool) {
	var fr fastRequest
	if !rewriteRequest(cfg, head, &fr) {
		return nil, 0, false, false
	}
	defer fr.release()
	return bytes.Clone(*fr.out), fr.bodyLen, false, true
}

func rewriteAnswerForPattern(cfg *Config, head []byte) (out []byte, bodyLen int64, needsDate, ok bool) {
	return appendResponseHead(nil, head, cfg.Pseudonym)
}
