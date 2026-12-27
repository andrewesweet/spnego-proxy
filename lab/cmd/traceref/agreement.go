package main

import (
	"net/http"
	"slices"
	"strings"
	"time"
)

// Walk the lines in wire order. An option on the last Connection line
// can remove a field that arrived before the first one.
func (s *server) agreement(status, head string, fields map[string][]string) string {
	drop := map[string]bool{
		"connection": true, "keep-alive": true, "proxy-connection": true, "te": true, "trailer": true, "upgrade": true,
		"proxy-authenticate": true, "proxy-authentication-info": true, "transfer-encoding": true, "content-length": true,
	}
	if s.fault != "agreement-option" {
		for _, line := range fields["connection"] {
			for option := range strings.SplitSeq(line, ",") {
				drop[strings.ToLower(strings.TrimSpace(option))] = true
			}
		}
	}
	if s.fault == "agreement-auth" {
		delete(drop, "proxy-authentication-info")
	}
	if s.fault == "agreement-framing" {
		delete(drop, "transfer-encoding")
	}
	version, _, _ := strings.Cut(head, " ")
	via := "Via: " + strings.TrimPrefix(version, "HTTP/") + " traceref"
	var kept []string
	for _, line := range strings.Split(strings.TrimRight(head, "\r\n"), "\r\n")[1:] {
		name, _, _ := strings.Cut(line, ":")
		if !drop[strings.ToLower(name)] && s.fault != "agreement-empty" {
			kept = append(kept, line)
		}
	}
	if s.fault == "agreement-reverse" {
		slices.Reverse(kept)
	}
	if (len(fields["date"]) == 0 || drop["date"]) && s.fault != "agreement-no-date" {
		kept = append(kept, "Date: "+time.Now().UTC().Format(http.TimeFormat))
	}
	if s.fault == "agreement-via-first" {
		kept = append([]string{via}, kept...)
	} else {
		kept = append(kept, via)
	}
	return status + "\r\n" + strings.Join(kept, "\r\n") + "\r\n\r\n"
}
