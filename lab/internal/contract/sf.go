package contract

import (
	"fmt"
	"strconv"
	"strings"
)

// This is a small strict RFC 8941 structured-field parser for the subset the
// Proxy-Status tests need: lists and items built from tokens, strings,
// integers, decimals, booleans and parameters. It is intentionally independent
// of the proxy implementation so the imported httpwg vectors judge the parser
// and the parser judges the proxy's emitted Proxy-Status values.

type sfParser struct {
	s   string
	pos int
}

func (p *sfParser) eof() bool { return p.pos >= len(p.s) }
func (p *sfParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.pos]
}

func (p *sfParser) skipSP() {
	for !p.eof() && p.s[p.pos] == ' ' {
		p.pos++
	}
}

func (p *sfParser) skipOWS() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func isSFAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isSFTchar(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}
func isSFLcalpha(c byte) bool { return c >= 'a' && c <= 'z' }
func isSFDigit(c byte) bool   { return c >= '0' && c <= '9' }

func parseSFList(raw []string) (any, error) {
	s := strings.Join(raw, ", ")
	p := &sfParser{s: s}
	p.skipSP()
	if p.eof() {
		return []any{}, nil
	}
	out := []any{}
	for {
		item, err := p.parseMember()
		if err != nil {
			return nil, err
		}
		out = append(out, item)
		p.skipOWS()
		if p.eof() {
			return out, nil
		}
		if p.peek() != ',' {
			return nil, fmt.Errorf("list: unexpected %q at offset %d", p.peek(), p.pos)
		}
		p.pos++
		p.skipOWS()
		if p.eof() {
			return nil, fmt.Errorf("list: trailing comma")
		}
	}
}

func parseSFItem(raw []string) (any, error) {
	s := strings.Join(raw, ", ")
	p := &sfParser{s: s}
	p.skipSP()
	if p.eof() {
		return nil, fmt.Errorf("item: empty item")
	}
	item, err := p.parseMember()
	if err != nil {
		return nil, err
	}
	p.skipSP()
	if !p.eof() {
		return nil, fmt.Errorf("item: trailing data %q at offset %d", p.s[p.pos:], p.pos)
	}
	return item, nil
}

func (p *sfParser) parseMember() (any, error) {
	bare, err := p.parseBareItem()
	if err != nil {
		return nil, err
	}
	params, err := p.parseParameters()
	if err != nil {
		return nil, err
	}
	return []any{bare, params}, nil
}

func (p *sfParser) parseBareItem() (any, error) {
	if p.eof() {
		return nil, fmt.Errorf("bare item: empty input")
	}
	c := p.peek()
	switch {
	case c == '"':
		return p.parseString()
	case c == '?':
		return p.parseBoolean()
	case c == '-' || isSFDigit(c):
		return p.parseNumber()
	case isSFAlpha(c) || c == '*':
		return p.parseToken()
	default:
		return nil, fmt.Errorf("bare item: unexpected %q at offset %d", c, p.pos)
	}
}

func (p *sfParser) parseString() (string, error) {
	p.pos++ // opening quote
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.pos]
		p.pos++
		switch {
		case c == '"':
			return b.String(), nil
		case c == '\\':
			if p.eof() {
				return "", fmt.Errorf("string: trailing backslash")
			}
			e := p.s[p.pos]
			p.pos++
			if e != '"' && e != '\\' {
				return "", fmt.Errorf("string: invalid escape \\%c", e)
			}
			b.WriteByte(e)
		case c >= 0x20 && c <= 0x7e:
			b.WriteByte(c)
		default:
			return "", fmt.Errorf("string: invalid byte 0x%02x", c)
		}
	}
	return "", fmt.Errorf("string: unbalanced quote")
}

func (p *sfParser) parseBoolean() (any, error) {
	p.pos++ // ?
	if p.eof() {
		return nil, fmt.Errorf("boolean: missing digit")
	}
	c := p.s[p.pos]
	p.pos++
	switch c {
	case '0':
		return false, nil
	case '1':
		return true, nil
	default:
		return nil, fmt.Errorf("boolean: invalid digit %q", c)
	}
}

func (p *sfParser) parseNumber() (any, error) {
	start := p.pos
	neg := false
	if p.peek() == '-' {
		neg = true
		p.pos++
	}
	intStart := p.pos
	for !p.eof() && isSFDigit(p.s[p.pos]) {
		p.pos++
	}
	intDigits := p.pos - intStart
	if intDigits == 0 {
		return nil, fmt.Errorf("number: missing digits")
	}
	if !p.eof() && p.s[p.pos] == '.' {
		if intDigits > 12 {
			return nil, fmt.Errorf("number: too many integer digits for decimal")
		}
		p.pos++
		fracStart := p.pos
		for !p.eof() && isSFDigit(p.s[p.pos]) {
			p.pos++
		}
		fracDigits := p.pos - fracStart
		if fracDigits < 1 || fracDigits > 3 {
			return nil, fmt.Errorf("number: invalid fractional digits")
		}
		v, err := strconv.ParseFloat(p.s[start:p.pos], 64)
		if err != nil {
			return nil, err
		}
		return v, nil
	}
	if intDigits > 15 {
		return nil, fmt.Errorf("number: too many integer digits")
	}
	v, err := strconv.ParseInt(p.s[start:p.pos], 10, 64)
	if err != nil {
		return nil, err
	}
	if neg && v == 0 {
		// -0 is permitted by RFC 8941 grammar; keep numeric value.
	}
	return float64(v), nil
}

func (p *sfParser) parseToken() (any, error) {
	start := p.pos
	c := p.s[p.pos]
	if !(isSFAlpha(c) || c == '*') {
		return nil, fmt.Errorf("token: invalid first byte %q", c)
	}
	p.pos++
	for !p.eof() {
		c = p.s[p.pos]
		if isSFTchar(c) || c == ':' || c == '/' {
			p.pos++
			continue
		}
		break
	}
	return map[string]any{"__type": "token", "value": p.s[start:p.pos]}, nil
}

func (p *sfParser) parseKey() (string, error) {
	if p.eof() {
		return "", fmt.Errorf("key: missing")
	}
	start := p.pos
	c := p.s[p.pos]
	if !(isSFLcalpha(c) || c == '*') {
		return "", fmt.Errorf("key: invalid first byte %q", c)
	}
	p.pos++
	for !p.eof() {
		c = p.s[p.pos]
		if isSFLcalpha(c) || isSFDigit(c) || c == '_' || c == '-' || c == '.' || c == '*' {
			p.pos++
			continue
		}
		break
	}
	return p.s[start:p.pos], nil
}

func (p *sfParser) parseParameters() ([]any, error) {
	params := []any{}
	index := map[string]int{}
	for !p.eof() && p.peek() == ';' {
		p.pos++
		p.skipSP()
		key, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		var value any = true
		if !p.eof() && p.peek() == '=' {
			p.pos++
			value, err = p.parseBareItem()
			if err != nil {
				return nil, err
			}
		}
		if i, ok := index[key]; ok {
			params[i] = []any{key, value}
		} else {
			index[key] = len(params)
			params = append(params, []any{key, value})
		}
	}
	return params, nil
}
