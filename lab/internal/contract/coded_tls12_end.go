package contract

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// The end that a TLS 1.2 upstream proxy sends is the end of its tunnel. What is
// left is the final drain of the client connection. The client of these cases
// keeps that open and says nothing more, so only F and D end it.

// startTLS12Rig starts a proxy whose upstream proxy speaks TLS 1.2.
func startTLS12Rig(ctx context.Context, cc *CaseContext, flags ...string) (*tunnelRig, func(), error) {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return nil, nil, err
	}
	fx, err := newTLSFixtures()
	if err != nil {
		_ = k.Stop()
		return nil, nil, err
	}
	rig, err := newTLSTunnelRig(&tls.Config{
		Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	})
	if err != nil {
		_ = k.Stop()
		return nil, nil, err
	}
	stop := func() {
		rig.close()
		_ = k.Stop()
	}
	flags = append([]string{"-upstream-tls", "-upstream-ca", fx.caFile, "-connect-ports", "443"}, flags...)
	if rig.p, err = cc.startProxy(ctx, k, rig.srv.Addr(), nil, flags...); err != nil {
		stop()
		return nil, nil, err
	}
	return rig, stop, nil
}

const tls12Banner = "UPSTREAM-BANNER-BEFORE-END"

// farEnds sends a banner and the upstream's end, and waits until both have come
// to the client.
func farEnds(t *tunnel) error {
	if _, err := io.WriteString(t.far.conn, tls12Banner); err != nil {
		return notMeasured("write the banner: %w", err)
	}
	if err := t.far.closeWrite(); err != nil {
		return notMeasured("send the upstream's end: %w", err)
	}
	_ = t.client.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(t.client.br)
	if err != nil || string(got) != tls12Banner {
		return fmt.Errorf("after the upstream's end the client read %s and %v, want %q and an ordinary end", rawSnippet(got, 128), err, tls12Banner)
	}
	return nil
}

// runPtRuleTunnel17TLS12End sends the signal to stop during the final drain of
// many tunnels. D is earlier than F. The last words of each client cross the
// upstream's end, because a proxy may be busy with them when it has to begin the
// drain. A single tunnel that misses its end holds up the process.
func runPtRuleTunnel17TLS12End(ctx context.Context, cc *CaseContext) error {
	const D, count = 2 * time.Second, 100
	rig, stop, err := startTLS12Rig(ctx, cc, "-drain-timeout", D.String())
	if err != nil {
		return err
	}
	defer stop()
	tunnels, err := rig.openMany(ctx, count)
	if err != nil {
		return err
	}
	errs := make([]error, count)
	var ending sync.WaitGroup
	for i, t := range tunnels {
		defer t.client.conn.Close()
		ending.Go(func() { _, _ = io.WriteString(t.client.conn, "last words") })
		ending.Go(func() { errs[i] = farEnds(t) })
	}
	ending.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := endsAt(rig.p, D, ptTol); err != nil {
		return fmt.Errorf("after the end of %d TLS 1.2 upstreams, with silent clients: %w", count, err)
	}
	return rig.srv.verdict()
}

func init() {
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-17-tls12-end", Catalogue: "FEAT-RULE-42", Parallel: true,
		Catches: "forgets D in the final drain after the end of a TLS 1.2 upstream, so a silent client holds up the end of the process",
		Run:     runPtRuleTunnel17TLS12End,
	})
}
