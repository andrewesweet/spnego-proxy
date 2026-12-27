// Package main implements a local TCP proxy that injects SPNEGO authentication
// headers into HTTP requests forwarded to an upstream proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/internal/proxy"
)

func init() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: proxy.LogLevel,
	})))
}

func main() {
	c, fs, err := parseFlags(os.Args[1:])
	if err != nil {
		// Mirror the historical flag.ExitOnError exit codes: -h/-help
		// exits 0, any other parse error exits 2. fs.Parse has already
		// written the error and usage to stderr.
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}

	if c.ShowVersion {
		fmt.Println(versionString())
		return
	}

	if c.Debug {
		proxy.LogLevel.Set(slog.LevelDebug)
	}

	if c.Addr == "" || c.Proxy == "" {
		slog.Error("-addr and -proxy are required")
		fs.Usage()
		os.Exit(1)
	}

	if err := validateFlags(c); err != nil {
		slog.Error("invalid flag value", "error", err)
		fs.Usage()
		os.Exit(1)
	}

	provider, err := buildProvider(c)
	if err != nil {
		// codeql[go/clear-text-logging]
		slog.Error("failed to create token provider", "error", err)
		os.Exit(1)
	}

	// Watch for signals before anyone can see the listener. Until then a signal
	// ends the process at once, without a drain.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	l, err := listen(c.Addr)
	if err != nil {
		slog.Error("failed to listen", "error", err, "addr", c.Addr)
		os.Exit(1)
	}
	defer stop()

	pseudonym := proxy.GenerateViaPseudonym()
	cfg := buildConfig(c, provider, pseudonym)

	warnUnrestrictedListener(l, cfg.AllowedIPs)

	logArgs := []any{"addr", c.Addr, "proxy", c.Proxy, "via_pseudonym", pseudonym}
	if c.MaxConns > 0 {
		logArgs = append(logArgs, "max_conns", c.MaxConns)
	}
	slog.Info("listening", logArgs...)

	serve(ctx, l, cfg, c.DrainTimeout)
}

// listen opens the client-facing socket. The proxy has no use for Multipath TCP,
// which Go asks for by default: a kernel without it looks for a module first,
// and one with it does more work for each connection.
func listen(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// listenerNeedsRestrictionWarning reports whether the listener serves on a
// non-loopback bound address while -allowed-ips is empty. The bound address is
// used so a -addr host name is classified by the address it resolved to, and
// wildcard binds count as non-loopback.
func listenerNeedsRestrictionWarning(l net.Listener, allowedIPs []*net.IPNet) bool {
	if len(allowedIPs) > 0 {
		return false
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	return ok && !addr.IP.IsLoopback()
}

// warnUnrestrictedListener logs one startup warning when the proxy listens on
// a non-loopback address without an allowlist and then lets serving continue.
func warnUnrestrictedListener(l net.Listener, allowedIPs []*net.IPNet) {
	if !listenerNeedsRestrictionWarning(l, allowedIPs) {
		return
	}
	slog.Warn("unrestricted listener: -allowed-ips is empty, so any client IP may use the proxy", "addr", l.Addr().String())
}

// serve runs the proxy until ctx is done and then closes the token provider.
func serve(ctx context.Context, l net.Listener, cfg proxy.Config, drainTimeout time.Duration) {
	proxy.Serve(ctx, l, cfg, drainTimeout)
	if err := cfg.Provider.Close(); err != nil {
		slog.Error("failed to close token provider", "error", err)
	}
}
