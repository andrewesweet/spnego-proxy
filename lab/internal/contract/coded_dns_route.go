package contract

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

const (
	dnsErrBody        = "spnego-proxy error: dns_error\n\nThe proxy could not resolve the target host name.\n\nSuggested action: Verify the target host name and the DNS configuration of this host.\n"
	dnsTimeoutErrBody = "spnego-proxy error: dns_timeout\n\nThe proxy timed out resolving the target host name.\n\nSuggested action: Verify the DNS configuration of this host and network connectivity to the DNS resolver.\n"
	unroutableErrBody = "spnego-proxy error: destination_ip_unroutable\n\nThe proxy could not reach the target address because there is no route.\n\nSuggested action: Verify the target address and the network routes of this host.\n"
)

func directConnectRequest(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

func runDirectFailure(ctx context.Context, cc *CaseContext, method, target string, flags []string, wantStatus int, bodies map[string]string) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	allFlags := append([]string{"-noproxy", "*"}, flags...)
	p, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil, allFlags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	request := directConnectRequest(target)
	if method == "GET" {
		request = "GET http://" + target + "/ HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	}
	m, err := sendRequestAndRead(p.Addr, request)
	if err != nil {
		return fmt.Errorf("read response: %w (proxy stderr: %s)", err, tailLines(string(p.Stderr()), 8))
	}
	return expectProxyErrorAllowed(m, method == "CONNECT", wantStatus, bodies)
}

func checkDNSError(ctx context.Context, cc *CaseContext, method string) error {
	target := "does-not-resolve.invalid:443"
	if method == "GET" {
		target = "does-not-resolve.invalid" // the default HTTP port
	}
	return runDirectFailure(ctx, cc, method, target, nil, 502,
		map[string]string{"dns_error": dnsErrBody})
}

func checkDNSTimeout(ctx context.Context, cc *CaseContext, method string) error {
	// A one nanosecond dial limit expires before the resolver can answer, so
	// the failure is reported during the name lookup rather than as a TCP
	// connection timeout.
	return runDirectFailure(ctx, cc, method, "does-not-resolve.invalid:443",
		[]string{"-dial-timeout", "1ns"}, 504,
		map[string]string{"dns_timeout": dnsTimeoutErrBody})
}

func checkRouteUnroutable(ctx context.Context, cc *CaseContext, method string) error {
	const target = "255.255.255.255:443"
	// Confirm that this host has no route to the test address and fails the
	// dial immediately, so a timeout or another network error cannot pose as
	// an unroutable destination.
	c, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
	if err == nil {
		_ = c.Close()
		return notMeasured("the host has a route to the unroutable test address %s", target)
	}
	if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) {
		return notMeasured("dialing the unroutable test address %s gives %v, not a no-route error", target, err)
	}
	return runDirectFailure(ctx, cc, method, target, nil, 502,
		map[string]string{"destination_ip_unroutable": unroutableErrBody})
}

func init() {
	for _, row := range []struct {
		id, cat, token string
		check          func(context.Context, *CaseContext, string) error
	}{
		{"dns-error", "FEAT-RULE-37", "dns_error", checkDNSError},
		{"dns-timeout", "FEAT-RULE-38", "dns_timeout", checkDNSTimeout},
		{"route-unroutable", "FEAT-RULE-39", "destination_ip_unroutable", checkRouteUnroutable},
	} {
		for _, test := range []struct{ method, prefix, cat string }{
			{"CONNECT", "rule-tunnel-6-", row.cat},
			{"GET", "noproxy-7-get-", "FEAT-NOPROXY-7"},
		} {
			registerCoded(CodedCase{
				ID: test.prefix + row.id, Catalogue: test.cat, Parallel: true,
				Catches: "wrong " + row.token + " status, type or body on a direct " + test.method,
				Run:     func(ctx context.Context, cc *CaseContext) error { return row.check(ctx, cc, test.method) },
			})
		}
	}
}
