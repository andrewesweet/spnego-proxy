package contract

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

type guardianHeader struct {
	Name  string
	Value string
}

type guardianCase struct {
	File    string
	Name    string
	URI     string
	Method  string
	Version string
	Headers []guardianHeader
}

func parseYAMLScalar(input string) (string, error) {
	s := strings.TrimLeft(input, " \t")
	if s == "" {
		return "", nil
	}
	switch s[0] {
	case '"':
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			c := s[i]
			switch c {
			case '"':
				return b.String(), nil
			case '\\':
				if i+1 >= len(s) {
					return "", fmt.Errorf("yaml: trailing backslash")
				}
				i++
				e := s[i]
				switch e {
				case '\\', '"', '/':
					b.WriteByte(e)
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case 'n':
					b.WriteByte('\n')
				case '0':
					b.WriteByte(0)
				case 'x':
					if i+2 >= len(s) {
						return "", fmt.Errorf("yaml: short \\x escape")
					}
					raw, err := hex.DecodeString(s[i+1 : i+3])
					if err != nil {
						return "", fmt.Errorf("yaml: bad \\x escape: %w", err)
					}
					i += 2
					b.WriteRune(rune(raw[0]))
				default:
					return "", fmt.Errorf("yaml: unsupported escape \\%c", e)
				}
			default:
				b.WriteByte(c)
			}
		}
		return "", fmt.Errorf("yaml: unterminated double-quoted scalar")
	case '\'':
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			c := s[i]
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), nil
			}
			b.WriteByte(c)
		}
		return "", fmt.Errorf("yaml: unterminated single-quoted scalar")
	default:
		return strings.TrimSpace(s), nil
	}
}

func splitYAMLKV(trimmed string) (key, value string, ok bool) {
	k, v, found := strings.Cut(trimmed, ":")
	if !found {
		return "", "", false
	}
	return strings.TrimSpace(k), v, true
}

func parseGuardianYAML(data []byte, file string) ([]guardianCase, error) {
	lines := strings.Split(string(data), "\n")
	var out []guardianCase
	cur := -1
	inHeaders := false
	inExpected := false
	for ln, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indent == 0 && strings.HasPrefix(trimmed, "- name:") {
			v, err := parseYAMLScalar(trimmed[len("- name:"):])
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", file, ln+1, err)
			}
			out = append(out, guardianCase{File: file, Name: v})
			cur = len(out) - 1
			inHeaders = false
			inExpected = false
			continue
		}
		if cur < 0 {
			continue
		}
		switch {
		case indent == 2:
			inHeaders = false
			inExpected = false
			key, val, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			switch key {
			case "uri", "method", "version":
				v, err := parseYAMLScalar(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: %w", file, ln+1, err)
				}
				switch key {
				case "uri":
					out[cur].URI = v
				case "method":
					out[cur].Method = v
				case "version":
					out[cur].Version = v
				}
			case "headers":
				inHeaders = true
			case "expected":
				inExpected = true
			}
		case indent == 4 && inHeaders:
			if strings.HasPrefix(trimmed, "- name:") {
				v, err := parseYAMLScalar(trimmed[len("- name:"):])
				if err != nil {
					return nil, fmt.Errorf("%s:%d: %w", file, ln+1, err)
				}
				out[cur].Headers = append(out[cur].Headers, guardianHeader{Name: v})
			}
		case indent == 6 && inHeaders && len(out[cur].Headers) > 0:
			key, val, ok := splitYAMLKV(trimmed)
			if ok && key == "value" {
				v, err := parseYAMLScalar(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: %w", file, ln+1, err)
				}
				out[cur].Headers[len(out[cur].Headers)-1].Value = v
			}
		case indent >= 4 && inExpected:
			// expected.tier/reason/required_message_items are not verdicts.
		}
	}
	return out, nil
}

type boundaryState int

const (
	boundaryNeedMore boundaryState = iota
	boundaryComplete
	boundaryInvalid
)

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func validHTTPFieldValue(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\t' || c >= 0x20 && c <= 0x7e || c >= 0x80 {
			continue
		}
		return false
	}
	return true
}

func parseAndValidateHeaderLine(line string) (string, string, error) {
	if line == "" {
		return "", "", fmt.Errorf("empty header line")
	}
	if line[0] == ' ' || line[0] == '\t' {
		return "", "", fmt.Errorf("RFC 9112 §5.2 obs-fold is forbidden in a request header")
	}
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", fmt.Errorf("RFC 9110 §5.1 header field line %q lacks a valid name", line)
	}
	name := line[:i]
	if !isHTTPToken(name) {
		return "", "", fmt.Errorf("RFC 9110 §5.1 header field name %q is not a token", name)
	}
	value := strings.Trim(line[i+1:], " \t")
	if !validHTTPFieldValue(value) {
		return "", "", fmt.Errorf("RFC 9110 §5.5 header field %q value contains a forbidden control octet", name)
	}
	return strings.ToLower(name), value, nil
}

// strictParseUpstreamRequest parses exactly one HTTP/1.x request as the
// upstream would see it, applying RFC 9112 §6.3 message framing. It returns
// boundaryInvalid with the governing RFC 9112 or 9110 rule when the bytes are
// ambiguous or malformed, boundaryNeedMore when a complete message has not
// arrived yet, and boundaryComplete only when exactly one unambiguous request
// is present with no trailing bytes.
func strictParseUpstreamRequest(raw []byte) (boundaryState, error) {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx < 0 {
		if bytes.Contains(raw, []byte("\n\n")) {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §3 request head does not use CRLF line endings")
		}
		return boundaryNeedMore, nil
	}
	head := raw[:idx]
	rest := raw[idx+4:]
	lines := strings.Split(string(head), "\r\n")
	if len(lines) == 0 {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §3 empty request line")
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §3 bare CR or LF in request head")
		}
	}
	reqLine := lines[0]
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §3 malformed request-line %q", reqLine)
	}
	method, target, version := parts[0], parts[1], parts[2]
	if !isHTTPToken(method) {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §3 invalid request method %q", method)
	}
	if target == "" {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §3 empty request-target")
	}
	for i := 0; i < len(target); i++ {
		if target[i] <= 0x20 || target[i] == 0x7f {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §3 invalid request-target control or space")
		}
	}
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §2.3 unsupported HTTP-version %q", version)
	}
	headers := map[string][]string{}
	for _, line := range lines[1:] {
		name, value, err := parseAndValidateHeaderLine(line)
		if err != nil {
			return boundaryInvalid, err
		}
		headers[name] = append(headers[name], value)
	}
	teVals := headers["transfer-encoding"]
	clVals := headers["content-length"]
	if len(teVals) > 0 {
		if len(clVals) > 0 {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3: forwarded request carries both Transfer-Encoding and Content-Length")
		}
		var codings []string
		chunkedCount := 0
		for _, v := range teVals {
			for _, part := range strings.Split(v, ",") {
				part = strings.Trim(part, " \t")
				if semi := strings.IndexByte(part, ';'); semi >= 0 {
					part = strings.Trim(part[:semi], " \t")
				}
				if part == "" || !isHTTPToken(part) {
					return boundaryInvalid, fmt.Errorf("RFC 9112 §6.1 invalid Transfer-Encoding coding %q", part)
				}
				if strings.EqualFold(part, "chunked") {
					chunkedCount++
				}
				codings = append(codings, strings.ToLower(part))
			}
		}
		if len(codings) == 0 {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §6.1 empty Transfer-Encoding")
		}
		if chunkedCount > 1 {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §6.1 chunked transfer coding applied more than once")
		}
		if codings[len(codings)-1] != "chunked" {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3: final Transfer-Encoding coding is not chunked")
		}
		return parseChunkedBody(rest)
	}
	if len(clVals) > 0 {
		var length uint64
		seen := false
		for _, v := range clVals {
			for _, part := range strings.Split(v, ",") {
				part = strings.Trim(part, " \t")
				if part == "" {
					return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3 empty Content-Length value")
				}
				for i := 0; i < len(part); i++ {
					if part[i] < '0' || part[i] > '9' {
						return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3 invalid Content-Length %q", part)
					}
				}
				var n uint64
				for i := 0; i < len(part); i++ {
					d := uint64(part[i] - '0')
					if n > (1<<63-1-d)/10 {
						return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3 Content-Length %q overflows", part)
					}
					n = n*10 + d
				}
				if seen && n != length {
					return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3 conflicting Content-Length values")
				}
				length = n
				seen = true
			}
		}
		if uint64(len(rest)) < length {
			return boundaryNeedMore, nil
		}
		if uint64(len(rest)) > length {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3: extra bytes after Content-Length body (message boundary desync)")
		}
		return boundaryComplete, nil
	}
	if len(rest) != 0 {
		return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3: extra bytes after a request with no body framing (message boundary desync)")
	}
	return boundaryComplete, nil
}

func parseChunkedBody(rest []byte) (boundaryState, error) {
	pos := 0
	for {
		end := bytes.Index(rest[pos:], []byte("\r\n"))
		if end < 0 {
			if bytes.ContainsAny(rest[pos:], "\r\n") {
				return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1 malformed chunk line")
			}
			return boundaryNeedMore, nil
		}
		line := string(rest[pos : pos+end])
		pos += end + 2
		sizePart := line
		if semi := strings.IndexByte(sizePart, ';'); semi >= 0 {
			sizePart = sizePart[:semi]
		}
		if sizePart == "" {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1 empty chunk size")
		}
		for i := 0; i < len(sizePart); i++ {
			c := sizePart[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1 invalid chunk size %q", sizePart)
			}
		}
		var n uint64
		for i := 0; i < len(sizePart); i++ {
			c := sizePart[i]
			var d uint64
			switch {
			case c >= '0' && c <= '9':
				d = uint64(c - '0')
			case c >= 'a' && c <= 'f':
				d = uint64(c-'a') + 10
			default:
				d = uint64(c-'A') + 10
			}
			if n > (1<<63-1-d)/16 {
				return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1 chunk size overflows")
			}
			n = n*16 + d
		}
		if n == 0 {
			for {
				tend := bytes.Index(rest[pos:], []byte("\r\n"))
				if tend < 0 {
					return boundaryNeedMore, nil
				}
				tline := string(rest[pos : pos+tend])
				pos += tend + 2
				if tline == "" {
					if pos != len(rest) {
						return boundaryInvalid, fmt.Errorf("RFC 9112 §6.3: extra bytes after chunked body (message boundary desync)")
					}
					return boundaryComplete, nil
				}
				if _, _, err := parseAndValidateHeaderLine(tline); err != nil {
					return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1.2 invalid trailer: %w", err)
				}
			}
		}
		if n > uint64(len(rest)-pos) {
			return boundaryNeedMore, nil
		}
		pos += int(n)
		if len(rest)-pos < 2 {
			return boundaryNeedMore, nil
		}
		if rest[pos] != '\r' || rest[pos+1] != '\n' {
			return boundaryInvalid, fmt.Errorf("RFC 9112 §7.1 chunk data not followed by CRLF")
		}
		pos += 2
	}
}
