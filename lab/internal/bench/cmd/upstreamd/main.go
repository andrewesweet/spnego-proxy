// Command upstreamd runs the fake upstream proxy in its own process (so the
// runner can pin it to vCPUs 4-7 and read its CPU share) and exposes its
// counters on a small admin listener.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

type statsResponse struct {
	Addr        string         `json:"addr"`
	Stats       upstream.Stats `json:"stats"`
	CPUSeconds  float64        `json:"cpu_seconds"`
	Threads     int            `json:"threads"`
	CPUsAllowed int            `json:"cpus_allowed"`
	CPUList     string         `json:"cpu_list"`
	VMRSSBytes  int64          `json:"vm_rss_bytes"`
}

func processCPUSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}

func procStatusValue(key string) string {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func countList(s string) int {
	total := 0
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			if errA == nil && errB == nil && b >= a {
				total += b - a + 1
			}
		} else if _, err := strconv.Atoi(part); err == nil {
			total++
		}
	}
	return total
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "upstream listen address")
	admin := flag.String("admin", "127.0.0.1:0", "admin listen address")
	flag.Parse()

	srv, err := upstream.Start(*addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "upstreamd:", err)
		os.Exit(1)
	}
	defer func() { _ = srv.Close() }()

	ln, err := net.Listen("tcp", *admin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "upstreamd admin:", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		threads, _ := strconv.Atoi(procStatusValue("Threads"))
		resp := statsResponse{
			Addr:        srv.Addr,
			Stats:       srv.Stats(),
			CPUSeconds:  processCPUSeconds(),
			Threads:     threads,
			CPUsAllowed: countList(procStatusValue("Cpus_allowed_list")),
			CPUList:     procStatusValue("Cpus_allowed_list"),
		}
		if fields := strings.Fields(procStatusValue("VmRSS")); len(fields) > 0 {
			if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
				resp.VMRSSBytes = kb * 1024
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	adminSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = adminSrv.Serve(ln) }()

	startup := map[string]any{
		"addr":     srv.Addr,
		"admin":    "http://" + ln.Addr().String(),
		"pid":      os.Getpid(),
		"runtime":  runtime.Version(),
		"start_ns": time.Now().UnixNano(),
	}
	b, _ := json.Marshal(startup)
	fmt.Println(string(b))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutdownCtx)
	_ = ln.Close()
	_ = srv.Close()
}
