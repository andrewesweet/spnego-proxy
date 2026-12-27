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

func runTunnel6DirectCONNECT(ctx context.Context, cc *CaseContext, target string, flags []string, wantStatus int, bodies map[string]string) error {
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
	m, err := sendRequestAndRead(p.Addr, directConnectRequest(target))
	if err != nil {
		return fmt.Errorf("read response: %w (proxy stderr: %s)", err, tailLines(string(p.Stderr()), 8))
	}
	return expectProxyErrorAllowed(m, wantStatus, bodies)
}

func runTunnel6DNSError(ctx context.Context, cc *CaseContext) error {
	return runTunnel6DirectCONNECT(ctx, cc, "does-not-resolve.invalid:443", nil, 502,
		map[string]string{"dns_error": dnsErrBody})
}

func runTunnel6DNSTimeout(ctx context.Context, cc *CaseContext) error {
	// A one nanosecond dial limit expires before the resolver can answer, so
	// the failure is reported during the name lookup rather than as a TCP
	// connection timeout.
	return runTunnel6DirectCONNECT(ctx, cc, "does-not-resolve.invalid:443",
		[]string{"-dial-timeout", "1ns"}, 504,
		map[string]string{"dns_timeout": dnsTimeoutErrBody})
}

func runTunnel6RouteUnroutable(ctx context.Context, cc *CaseContext) error {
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
	return runTunnel6DirectCONNECT(ctx, cc, target, nil, 502,
		map[string]string{"destination_ip_unroutable": unroutableErrBody})
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-dns-error", Catalogue: "FEAT-RULE-37", Parallel: true,
		Catches: "maps a CONNECT whose target name does not resolve to connection_refused or another error, or returns the wrong body/headers",
		Run:     runTunnel6DNSError,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-dns-timeout", Catalogue: "FEAT-RULE-38", Parallel: true,
		Catches: "maps a CONNECT whose name lookup exceeds -dial-timeout to connection_timeout or another error, or returns the wrong body/headers",
		Run:     runTunnel6DNSTimeout,
	})
	registerCoded(CodedCase{
		ID: "rule-tunnel-6-route-unroutable", Catalogue: "FEAT-RULE-39", Parallel: true,
		Catches: "maps a CONNECT whose far side has no route to connection_refused or another error, or returns the wrong body/headers",
		Run:     runTunnel6RouteUnroutable,
	})
}
