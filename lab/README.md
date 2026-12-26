# Lab: judges the Go, Rust and Blood versions of spnego-proxy

Design and reasons: `docs/plans/port-comparison/lab-design.md`.

```sh
cd lab
go run ./cmd/lab check    -c go            # the gate for every change: pinned toolchain, format, lint, tests
go run ./cmd/lab conform  -c go            # contract check, exit 1 on a failed P0
go run ./cmd/lab conform  -c rust -slice b # only the required rules due by build slice b
go run ./cmd/lab native   -c go            # each language's own tests for rules not seen on the wire
go run ./cmd/lab bench    -c go,rust,blood -scenarios S1,S1max,S2 -blocks 6
go run ./cmd/lab bench    -c go -scenarios S3,S6,S7 -blocks 2 -quick
go run ./cmd/lab build    -c go,rust,blood
go run ./cmd/lab mutants                   # broken Go builds the contract must catch
go run ./cmd/lab selftest [-quick]         # proves the measurements
```

Every command but `build` and `upstream` runs in a private network namespace, because this laptop's
`127.0.0.1` crosses a Hyper-V adapter. Builds inside it cannot download anything: run
`cargo fetch` or `blood pkg lock` first. `bench -rtt 500us` emulates a LAN inside the namespace. `LAB_NET=host` measures over the host's network instead,
for comparison only. `LAB_NO_LOCK=1` lets `lab conform`, and nothing else, share the machine. A lab command
started inside `flock /tmp/spnego-proxy-lab.lock` sees that its caller holds the lock and does not wait.

`lab check -c go` wants the linter and the Go version that CI lints with, fetched once:

```sh
GOBIN=$HOME/.cache/spnego-lab/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.9.0
GOTOOLCHAIN=go1.26.0 go version
```

A contestant is one file, `contestants/<name>.json`. Every contestant accepts the flags of the
Go binary. Contestants never import lab code, and the lab never imports theirs.

## Load scenarios

The first set is chosen by default. S3, S6 and S7 are off by default and selected with
`-scenarios S3,S6,S7`.

- S5 opens idle tunnels at 32 unanswered dials at a time, reads proxy memory while every tunnel is open and idle for 1 s, then after every tunnel echoes 16 KiB and all echoes are checked and the tunnels stay open for 1 s; any listen overflow or TCP timeout invalidates the row. S5burst dials 500 tunnels at once on a fresh proxy and reports last open, p99 open and listen overflows as data.
- S3 runs closed-loop 1 MiB bodies over 16 keep-alive connections. Download and upload are
  separate fresh-proxy runs. Every body byte is verified by SHA-256. The headline metrics are
  proxy CPU seconds per GiB for download and upload; GiB/s is reported beside them. A direction
  whose generator or upstream is 70 % busy is marked helper-limited and its metrics are dropped.
- S6 runs S1's fixed-rate load beside 64 slow readers. Each reader requests a large streamed body
  and reads it at 32 KiB/s. A slow reader that finishes early, errors, or is not held back
  invalidates the row. Holding back is proved by blocked writes counted at the upstream. The
  headline is p99 of the fast clients; proxy peak memory is reported too.
- Build rows use an empty build cache for the clean phase and the same warm cache for no-op and
  one-line phases (Go GOCACHE, Cargo target dir, Blood BLOOD_CACHE_DIR); `cache_state` records it.
- Capacity search accepts a maximum only between a confirmed rate and a rate at most 10 % higher
  that failed twice; after a failed confirmation it steps down, then searches up again once a
  lower rate is confirmed. No untried rate is reported as a limit. `capacity.jsonl` keeps every
  error class beside totals.
- S1 and S2 record gaps over 100 ms without a completed request, and S4 records gaps over 100 ms without any byte moved; every row carries `stalls_over_100ms`.
- S7 steps open-loop S1 load through 0.5x, 1x, 1.5x and 2x the slowest contestant's S1
  capacity, then back to 0.5x. Arrivals use up to 512 connections; one that finds no free
  connection within 50 ms is counted as not_offered and dropped by the generator. Each step
  reports correct answers per second, refused, failed and not offered. Body hashes and the
  upstream count are checked and a mismatch invalidates the row. A separate probe client on its
  own connection sends 50 requests per second through the whole run. Recovery is the time from
  the end of the overload until 10 probes in a row are below twice the p99 before it, at 20 ms
  resolution. A proxy that never recovers scores the whole phase and is counted under
  `never_recovered`. Overload errors and late requests are data, not invalid reasons. A generator
  or upstream above 70 % busy invalidates the row. `-rate-s1 R` freezes the load: the capacity is
  then taken as 2R.

`-workload FILE` reshapes the scenarios: connections, body sizes, tunnels and extra request headers,
as in `internal/bench/workload.go`. The orchestrator keeps variants outside the repository for the
final race, so that no contestant can be tuned to them. The report names the variant.

## Windows host sampler

On WSL 2 the guest cannot see load on the Windows host. When
`/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe` exists, `bench` starts one
long-lived PowerShell process for the run. It prints one line a second with CPU ticks for all
Windows processes except `vmmem` or `vmmemWSL` and the sampler itself, plus free physical
memory. Summing the other processes one by one avoids the misleading machine-total subtraction.
The sampler also reports its own CPU cost. It starts and works inside the private network
namespace, so no bridge to the outer process is needed.

Windows CPU outside the VM counts as other work and uses the same 1.0 core discard rule as Linux
other processes. Free physical memory below 500 MiB is a report warning only, not a discard. The
lab changes no Windows setting and stops the PowerShell process when the run ends. If
`powershell.exe` is absent, the lab runs as before and the report says Windows was not watched.

## Package interfaces

Standard library only, plus the C verifier built with gcc. Each package has one owner.

```go
// internal/env: KDC, processes, resource limits.
type Contestant struct {
	Name, Dir  string            // Dir is relative to the repository root
	Build      map[string]string // "release", "dev": shell command run in Dir, $OUT is the binary
	Env        map[string]string // added to the process environment
	EditFile, EditFrom, EditTo string // the real one-line change for build timing
	Check  []Step // named shell commands: format, lint, test
	Native map[string]NativeCheck // catalogue id -> command, and the lines proving its tests ran
}
func LoadContestant(name string) (Contestant, error)
func (c Contestant) BuildTo(ctx context.Context, profile, out string) error

type KDC struct{ Dir, Realm, User, Password, PasswordFile, Krb5Conf, Keytab, SPN string }
func StartKDC(ctx context.Context) (*KDC, error)
func (k *KDC) ASReqs() (int, error)       // password exchanges seen so far, from the log
func (k *KDC) TGSReqs() (int, error)
func (k *KDC) SetPassword(p string) error // changes it in the KDC, not in PasswordFile
func (k *KDC) Stop() error

type Limits struct { CPUs string; MemoryMax string; TasksMax, Workers int } // CPUs "" = no pin
type Proxy struct { Addr string; PID int /* plus unexported state */ }
// StartProxy runs bin in its own cgroup scope on a free port with the login flags filled in,
// NO_PROXY and no_proxy cleared, and waits until it accepts connections.
func StartProxy(ctx context.Context, bin string, k *KDC, upstream string, l Limits, extra ...string) (*Proxy, error)
func (p *Proxy) Stderr() []byte                  // everything logged so far
func (p *Proxy) Usage() (Usage, error)           // whole process tree
func (p *Proxy) Signal(os.Signal) error
func (p *Proxy) Wait(time.Duration) (exitCode int, err error)
func (p *Proxy) Stop() error                     // idempotent, kills the scope
type Usage struct { CPU time.Duration; CgroupBytes, CgroupPeak, RSS, PSS int64; Threads, FDs int }

func Lock() (unlock func(), err error)           // machine-wide flock, one lab run at a time
func VerifyToken(k *KDC, b64 string) (principal string, err error) // MIT GSSAPI, not gokrb5

// internal/upstream: the fake upstream proxy used under load.
type Server struct{ Addr string /* plus unexported state */ }
func Start(addr string) (*Server, error)         // also runnable as `lab upstream -addr`
func (s *Server) Stats() Stats
type Stats struct { Conns, Requests, Connects, BytesIn, BytesOut, BlockedWrites, BlockedBodies, DistinctTokens int64
	Violations map[string]int64; TokenSample []string }
// GET http://any/bytes/N?seed=S returns N bytes generated from S with their hash in
// X-Body-SHA256. POST to /hash returns the hash of what arrived.
// GET http://any/stream/N?seed=S streams N bytes in pieces from the same seed space, so
// slow readers can verify bytes cheaply and the upstream can count blocked writes.
// CONNECT echo:443, sink:443, source:443 select the tunnel behaviour.

// internal/load: open-loop generator. internal/stats: block statistics.
// internal/contract: catalogue and conformance cases. cmd/lab: the command line.
```
