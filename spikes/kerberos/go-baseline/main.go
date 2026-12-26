// Go baseline for the port-comparison Kerberos spike. It uses this repo's own
// Gokrb5TokenProvider (pure-Go gokrb5) and prints tokens for the MIT GSSAPI
// verifier, or benchmarks token creation with a cached TGT.
package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/internal/proxy"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func provider() (*proxy.Gokrb5TokenProvider, error) {
	user := env("KRB5_USER", "alice")
	realm := env("KRB5_REALM", "TEST.LOCAL")
	cfg := os.Getenv("KRB5_CONFIG")
	pwFile := os.Getenv("KRB5_PASSWORD_FILE")
	spn := env("KRB5_SPN", "HTTP/localhost")
	if cfg == "" || pwFile == "" {
		return nil, errors.New("KRB5_CONFIG and KRB5_PASSWORD_FILE are required")
	}
	// proxy address is unused when an explicit SPN is supplied.
	return proxy.NewGokrb5TokenProvider(user, realm, cfg, pwFile, "localhost:3128", spn, false)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go-baseline token|wrong|bench [n] [rounds]|threads [goroutines]")
		os.Exit(2)
	}
	p, err := provider()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = p.Close() }()

	switch os.Args[1] {
	case "token":
		tok, err := p.GetToken()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(tok)
	case "wrong":
		// Two refused calls against a wrong password: the first sends the
		// login (and triggers the lockout guard), the second must not.
		for i := 1; i <= 2; i++ {
			tok, err := p.GetToken()
			fmt.Printf("call %d: len=%d err=%v\n", i, len(tok), err)
			if err != nil {
				fmt.Printf("call %d: mentions_preauth_failed=%v\n", i,
					contains(err.Error(), "KDC_ERR_PREAUTH_FAILED"))
			}
		}
	case "bench":
		n := 1000
		if len(os.Args) > 2 {
			n, _ = strconv.Atoi(os.Args[2])
		}
		rounds := 5
		if len(os.Args) > 3 {
			rounds, _ = strconv.Atoi(os.Args[3])
		}
		if _, err := p.GetToken(); err != nil {
			fmt.Fprintln(os.Stderr, "warmup:", err)
			os.Exit(1)
		}
		results := make([]float64, 0, rounds)
		for r := 0; r < rounds; r++ {
			start := time.Now()
			for i := 0; i < n; i++ {
				tok, err := p.GetToken()
				if err != nil {
					fmt.Fprintln(os.Stderr, "bench:", err)
					os.Exit(1)
				}
				if len(tok) < 100 {
					fmt.Fprintln(os.Stderr, "bench: short token")
					os.Exit(1)
				}
			}
			el := time.Since(start)
			ns := float64(el.Nanoseconds()) / float64(n)
			results = append(results, ns)
			fmt.Printf("round %d: %d tokens in %s = %.0f ns/token\n", r+1, n, el, ns)
		}
		sort.Float64s(results)
		fmt.Printf("median_ns_per_token=%.0f n=%d rounds=%d\n", results[rounds/2], n, rounds)
	case "threads":
		g := 8
		if len(os.Args) > 2 {
			g, _ = strconv.Atoi(os.Args[2])
		}
		if _, err := p.GetToken(); err != nil {
			fmt.Fprintln(os.Stderr, "warmup:", err)
			os.Exit(1)
		}
		var wg sync.WaitGroup
		errs := make(chan error, g*100)
		start := time.Now()
		for i := 0; i < g; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					tok, err := p.GetToken()
					if err != nil {
						errs <- err
						return
					}
					if len(tok) < 100 {
						errs <- errors.New("short token")
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		count := 0
		for e := range errs {
			count++
			fmt.Fprintln(os.Stderr, "thread error:", e)
		}
		if count > 0 {
			os.Exit(1)
		}
		fmt.Printf("threads=%d tokens=%d elapsed=%s ok=true\n", g, g*100, time.Since(start))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
