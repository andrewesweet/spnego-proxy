# Lab design: judging three spnego-proxy implementations

Status: version 4. Version 3 corrected the network path, the contention check and several metrics
after the first self-tests. Version 4 follows a second review by GPT-6.3 Astra: every applicable MUST
is required, native evidence is run and not only named, and tokens are checked per row. Evidence: `docs/research/port-comparison/`.

## What the lab must decide

1. Does an implementation meet the contract (RFCs and our own feature specifications)?
2. Which implementation is better on a named metric, by how much, and is that real?
3. What does each language's own tooling catch that the others miss?

The lab treats each contestant as a process with the same command-line flags. It never
links to contestant code. Contestant threads may not edit `lab/`.

## Host and its limits

Laptop, WSL2, i5-13420H, 12 vCPU shown as 6 SMT pairs. No hardware counters. The guest
cannot tell P-cores from E-cores.

Bravo is the second host: bare metal, i5-3570K, 4 cores, no AVX2, so every contestant is built for
x86-64-v2 there. `LAB_NET=host`, `LAB_GENERATOR_CPUS=3`, `LAB_UPSTREAM_CPUS=1` and `LAB_KDB_MODULE_DIR`
(the KDC's database module, when the KDC is unpacked and not installed) make the lab run on it. One
generator core is too few for capacity, and latencies of 0.69 ms repeat across all three proxies, so
they are the generator's. Bravo reports CPU and start-up only.

**Network.** WSL's mirrored networking routes `127.0.0.1` through `loopback0`, a Hyper-V adapter.
A bulk relay job took 8.3 s there and 2.6 s on a real loopback, splicing showed almost no gain,
and receive work ran on vCPUs outside the pins without being charged to the proxy. Every lab
command that sends proxy traffic therefore runs in its own user and network namespace
(`lab/cmd/lab/isolate.go`). The namespace has no route out, so builds must work offline. It gives
the same conformance verdicts as the host path. Research numbers taken before this change, in
notes 02, 05 and 06, describe the adapter as much as the code.

**Noise.** Three copies of one Go binary, 10 blocks: medians differ by up to 7 % on CPU per
request, 3 % on saturated throughput and 15 % on p99, while single pairs differ by up to 27 % on
CPU. Significance alone would give false winners, hence the margins below.

**Emulated LAN.** `lab bench -rtt 500us` delays every packet on the private loopback by half of that,
so client, proxy and upstream seem to sit on different machines. The delay timers run on the same
vCPUs and cost CPU, so compare contestants within the profile and never across profiles.
Keep S2 at 650 tunnels a second there: none of some 140,000 failed at that rate. At 1,500 and 3,000 a
second the kernel resets about one new connection in 5,000 to 25,000, for every proxy. A packet capture
shows the finished handshake and the first data in the same microsecond, and then a reset from a
kernel that does not find the connection. The proxy rightly reports a lost upstream connection.

Budgets are counted in guest vCPUs. WSL does not promise that a vCPU stays on one physical
core, so no result here is a statement about cores.

| Budget | Proxy mask A | Proxy mask B | Upstream | Generator |
|---|---|---|---|---|
| 1 vCPU | 0 | 2 | 4-7 | 8-11 |
| 2 vCPU | 0, 2 | 1, 3 | 4-7 | 8-11 |

S4 is the exception. Its upstream has 4-5 and its generator 6-11. A machine with fewer CPUs gets
shorter lists, see [the README](../../../lab/README.md#cpus).

Half the blocks use mask A, half mask B. A 4-vCPU budget would make the generator and the
proxy share vCPUs, so it is not measured. Official runs need mains power, a fixed Windows
power mode, a warm-up run and no other agents working. Conclusions hold for this guest. A
close result should be confirmed on homogeneous bare metal.
Straight to the upstream, our generator reaches 536k req/s and oha 498k with 64 connections. The
Go proxy saturates at about 18k on one vCPU, so neither helper limits it.

Every contestant runs in its own cgroup scope with `AllowedCPUs`, `TasksMax=4096` and
`MemoryMax`. A machine-wide `flock` allows one lab run at a time.

## Topology

generator -> proxy under test -> fake upstream proxy. A disposable MIT KDC issues real
tickets. The shipped Linux binary cannot take the upstream route without a password login,
so there is no mock-token mode: every run uses a real login.

- Fake upstream (Go): absolute-form requests answered from memory with `/bytes/N`;
  CONNECT answered 200 then echo, sink or source inside the process, no outbound dial.
  It remembers state per socket, because the proxy authenticates once per connection: the
  first request on a socket must carry a token never seen before, later requests on it must
  carry none, and a CONNECT must arrive on a fresh socket. Counts connections, requests,
  body bytes, distinct tokens and violations of those rules.
- Bodies are unpredictable per request and hashed end to end.
- The runner clears NO_PROXY and no_proxy, which this shell exports and the proxy reads.
- Token validity is checked by an independent MIT GSSAPI verifier: in conformance runs, and on a
  fresh token from every benchmark row.

## Part 1: conformance

Source of truth: `lab/contract/catalogue.json`, made from the research catalogue. Each entry
has `gate`: `wire` (checked by the lab), `native` (needs internal access, so each language proves
it with its own tests) or `open` (a product decision
the operator has not made; reported, never scored). The expected result follows the RFC or our
written contract, never Go's behaviour. Rulings on the places where Go deviates:

| Subject | Contract | Go today |
|---|---|---|
| Via, Forwarded, X-Forwarded-For duplicates | every line kept, in order | keeps the first only |
| Loop marker on any Via line | 502 | only the first line is read |
| Response hop-by-hop fields | removed (RFC 9110 7.6.1) | relayed |
| Space before colon, request | 400 (RFC 9112 5.1) | field dropped silently |
| Space before colon, response | space removed, forwarded | 502 |
| CONNECT without a port | 400 (RFC 9110 9.3.6) | port 443 assumed |
| Request with both TE and CL | CL removed or 400, then connection closed | to be measured |
| Malformed final response on the noproxy route | 502, as on the upstream route | closed, no 502 |
| Absent User-Agent | stays absent (P2) | Go-http-client/1.1 added |
| Forwarded: `for` and `proto` only | accepted; RFC 7239 does not require more | same |
| Header order across names, header case | not judged; RFC 9110 5.3 allows either | sorted, recased |
| Upstream 407 | 502 with a reason; RFC forbids a 407 without a challenge | relayed without it |
| Upstream that never answers | 504 after `-response-timeout`, 5 min by default | waits for ever |

- Declarative cases (JSON): client byte steps, scripted upstream byte steps, expected bytes
  or header predicates on both sides. For framing, headers, errors, interim responses.
- Coded cases (Go, keyed by catalogue id): breaker, lockout counts from the KDC log, drain,
  idle timeout, max-conns, keep-alive rebinding, TLS.
- Imported vectors: aws/http-desync-guardian, httpwg/structured-field-tests.
- Output per id: PASS, FAIL, NOT-COVERED. `lab conform` prints coverage against the catalogue.
- Required to compete: priority P0, 106 rules. It holds every MUST that applies to
  an HTTP/1.1 proxy, and the parts of our own specification that clients rely on.
- Native rules state behaviour, not Go's way of getting it. `contestants/<name>.json` names a command
  for each and the lines that prove its tests ran; `lab native` runs them.
- `slices.json` gives each required rule to the build slice where its last dependency appears.

Native-tool comparison: 12 defects, each breaking one catalogue rule, spread over parser, lifecycle,
concurrency and resource limits. The orchestrator plants each one in every finished implementation.
The frozen native suites run first, then a fresh agent investigates without knowing that anything
is planted. Same time budget per language, several seeds, clean controls. Counted separately:
stopped by the compiler, violated in a model, caught in running code, false alarms.

## Part 2: performance

| Id | Scenario | Headline metric |
|---|---|---|
| S1 | keep-alive GET, 1 KiB, 64 connections, fixed rate | CPU s per 1k req; p50; p99 |
| S1max | the same, each connection sending as fast as it is answered | req/s |
| S1wrk | S1max driven by a four-thread wrk | req/s |
| S2 | new CONNECT + 64 B echo, open loop | setup-to-first-byte p50, p99; CPU per tunnel (whole stack, token included) |
| S2max | S2, each of 64 clients opening the next tunnel when the last one is closed | tunnels/s |
| S1light, S1mid, S1high, S2light, S2mid, S2high | S1 and S2 at three fixed rates | p50, p99, p99.9 and p99 minus p50, from the time a request was due |
| S3 | 1 MiB bodies, 16 connections, each way | CPU s per GiB, one figure per direction |
| S3down, S3up, S3both | 1 MiB bodies, 16 connections, as fast as they go for 5 s; in S3both 8 download and 8 upload | GiB/s |
| S4down, S4up, S4both | 16 tunnels, as fast as they go for 5 s; each MiB has a checked tag | GiB/s |
| S1bulk | S1light beside 4 downloading tunnels at full speed | p50, p99, p99.9 and p99 minus p50 of the small requests |
| S4 | bulk tunnels, 16, bidirectional | CPU s per GiB relayed, both directions counted; GiB/s; on two cores the time for the fixed bytes instead |
| S5 | 0, 100, 500 idle tunnels, then 1,000 with -max-conns 0 | MiB in use when idle after open+1s and active after a 16 KiB echo+1s (PSS, cgroup); memory per tunnel, threads and echo latency reported only |
| S5burst | 500 CONNECT tunnels dialled at once on a fresh proxy | time to last open; p99 open time; listen overflows |
| S6 | 64 slow readers beside S1 load | p99 of the fast clients |
| S7 | overload: 0.5x to 2x the proxy's own saturation rate, then back | throughput at 2x over that of the best step; probe recovery time (correct answers, refused, failed, not offered per step) |
| S8 | start to first 200, median of five starts, login included | ms; time from SIGTERM to exit reported only |
| B1 | build: clean, no-op, one-line change, dev and release | s, peak MiB, binary bytes |

- S3, S6 and S7 run when named; the rest run by default.
- On this machine every `bind()` takes about 5 ms (median of 40, TCP, netlink and Unix sockets alike),
  in the lab's private network too. WSL puts a seccomp filter on process 1, so nothing here escapes it;
  that the filter is the cause is inferred. S8 therefore holds about 5 ms per bind that ordinary Linux
  would not charge. The final report gives each proxy's binds per start beside its S8 time.
  One traced start with a login: Go 3 binds taking 19 ms, Rust 4 taking 10.5 ms, Blood 4 taking 10.3 ms.
  Single calls took 0.6 to 10 ms, so the count alone does not correct S8. The S8 medians of the baseline
  race lie within about 5 ms of each other, so the start-up ranking is taken from Bravo and named after it: it takes 0.01 ms per bind.
- Windows' own load is sampled once a second beside every run and counts towards the discard rule.
  Free Windows memory under 500 MiB is a warning in the report.
- Capacity: highest offered rate held with p99 < 10 ms, zero errors, no missed arrivals and no
  unfinished requests. Found by step search, then confirmed by separate 30 s runs. A maximum
  counts only between a confirmed rate and a rate at most 10 % higher that failed twice. After a
  failed confirmation the search steps down and searches up again once a lower rate is confirmed;
  no untried rate is reported as a limit and capacity.jsonl keeps every error class. It sets the
  fixed rate and is reported; it is found once, so it has no interval and wins nothing. S1max does.
  A capacity step disturbed by other processes is repeated once the host is quiet again. After six
  disturbed attempts the search stops with an error, because interference says nothing about a proxy.
  `-rate-s1` and `-rate-s2` freeze the rates, so that every session of one race offers the same load.
  Fixed-rate comparisons use one absolute rate for all: half the slowest capacity. S7 is the
  exception. A trial run on 26 December measured Rust and Blood at about six times Go's capacity, so
  twice the slowest capacity overloads only Go. S7 takes the median of three closed-loop runs of each
  proxy in every session. The capacity above has a latency limit, and in the first race one slow
  second set it for Rust at 61,280 req/s when the closed loop reached 138,000.
- Socket buffers are limited to 1 MiB each way. With Linux's 6 and 4 MiB, bulk runs of the first race
  reached the kernel's limit on TCP memory 10 times, for 35 s in all. The kernel then dropped segments,
  and a proxy waited 200 ms or more for each retransmission. A run in which TCP reaches that limit is
  discarded. Every row also records retransmission timeouts and refused connections (listener queue full).
- Generator: one small Go program, open loop, latency from the intended start, HDR-style
  buckets, body bytes verified, errors by class. Requests carry the
  ordinary client headers. Cross-checked against oha in closed loop, because at a fixed rate oha
  releases requests in bunches on its 1 ms timer.
- Client threads cost the proxy CPU: with four polling threads, wrk and oha make a proxy spend about
  6 us more per request than with one, since each response wakes another vCPU. Our generator polls
  like one thread. The cost is the same for every contestant but narrows ratios between fast ones,
  so S1wrk repeats S1max that way in both races.
- Kerberos: Go uses gokrb5, both ports use MIT libkrb5 with an in-memory ticket cache and the
  same encryption types. Cold login, warm token and established forwarding are measured
  separately. S2 is a result about the whole stack, not the language. If S2 decides anything,
  a lab-only Go build on MIT libkrb5 is added to separate the two.

### Equal conditions

- CPU target x86-64-v3 for all: `GOAMD64=v3`, `-C target-cpu=x86-64-v3`, Blood's default.
  Each language's plain default build is recorded beside it.
- Worker threads equal the vCPU budget: `GOMAXPROCS`, tokio workers, Blood event loops.
- Go's default GC at baseline. Tuning is allowed later under the same `MemoryMax`.
- Release safety checks stay at each language's default. Blood traps overflow, Rust release
  wraps; every overflow a client can trigger must be rejected in all three.
- Scheduling, allocation, GC and code generation are language properties and stay in.

## Statistics and claims

- Fresh process and port for every run. A block runs each contestant once. The orders form Williams
  squares, shuffled by a seed that the report names: each entry stands equally often in each place and
  after each other entry, and each order runs on both CPU masks. 24 blocks over at least two sessions
  for a claim, 6 for a quick look.
- Paired log-ratios within a block, their median, and an interval from a bootstrap over whole blocks. The
  p-value comes from the exact Wilcoxon signed-rank test, with Holm's correction over every metric and
  every pair compared. The final race names its pairs in advance (`-pairs`): each language against its own
  baseline, and the optimised versions against each other.
- A pair with a missing block is shown as not measured. A zero is a value and loses.
- Margin: 10 %, and 25 % for p99. Interval wholly beyond the margin: a win. Wholly inside:
  equivalent. Anything else: inconclusive. The margin is symmetric on the log scale, so the order in
  which two contestants are named cannot change a verdict. The A/A/A pilot may raise the margin, never lower it.
- Load on neighbouring vCPUs is not neutral: keeping four otherwise idle vCPUs busy raised the
  proxy's CPU per request from about 50 to 75 us, and eight raised it to 93.
- Discard rule, fixed in advance and blind to the result: other processes used more than 1.0
  core, or something emptied or reclaimed the page cache. The laptop has a timer that takes back
  what is above 2 GB, once a minute. All 14 valid S1 and S2 rows of round one with a p99 above
  100 ms contain such a moment, out of 34 rows that do. None of the 396 rows without one is that
  slow. The lab saw only a full emptying until 27 December 2026, so earlier p99 figures may
  carry these pauses.
  Other processes are added up one by one. Subtracting our own processes from the machine total
  blamed 2.4 cores of our network traffic on others when the true figure was 0.34. One disturbed
  run repeats its whole block, up to five times. Stalls over 100 ms are kept and reported on
  their own.
- A hit run of S1, S2 or S6 is repeated by itself. A hit is 0.5 or more CPU seconds of other processes in
  the guest. In round five a job of the laptop took 0.9 s every 31 s, so it hit 43 of 48 blocks of S2, and a
  hit run had 1.7 times the p99 of a clean one. The repeat follows at once, at most twice, and the hit row
  stays in the file as discarded. After the second repeat the last run counts and its row says so. Only the
  load of others decides, never a result. The report counts the repeats of each program.
- A throughput row is void when the generator or the upstream is 70 % busy or more, because then it
  measures the helper.
- Each result carries: errors, upstream count against generator count, generator CPU share,
  proxy CPU share, system CPU for the whole guest and unassigned CPU (guest minus the known
  processes), generator and upstream flagged `helper_limited` above 85 % of their CPUs, git
  revision, build command, tool versions. Proxy, generator, upstream and guest CPU are read
  together at the same two moments and the read duration is recorded.

### What the final report must not claim

- That a language is faster or leaner. It compares three proxies: one mature Go product and two new ports,
  with different HTTP, TLS and Kerberos code, tuned by agents under the budgets of `optimise.md`. A claim
  about languages would need several independent implementations of each.
- That one start-up ranking holds everywhere. It holds for the machine it was measured on.
- That CPU of the proxy is the cost of the system. Both are reported, because network work can land outside
  the proxy: on two cores Blood's S4 took 0.41 s of proxy CPU per GiB against Go's 0.48, while the whole
  guest took 1.85 against 1.65.

## Verifying the lab itself (`lab selftest`)

1. A/A/A: the same Go binary as three contestants gives no win on any headline metric,
   and every expected comparison is present with all its blocks.
2. Known handicaps: Go builds that burn 25 % and 60 % extra CPU per request are detected, and the
   estimates fall within 10 points. The burn is sized from the A/A/A baseline and a separate
   timing of the loop, so the lab cannot confirm its own error.
3. Conformance mutants: 18 patched Go builds, each breaking one rule, each caught by an expected
   id and no unrelated one ([results](../../../lab/mutants/RESULTS.md)).
4. Generator headroom: at the highest measured capacity the generator and upstream each use
   under 70 % of their cores.
5. Work happened: upstream counts equal generator counts, hashes match, tokens are distinct
   and valid, no per-socket rule is broken.
6. Agreement: S1max throughput and p50 within 10 % of a one-thread oha, whose only errors may be the
   requests cut off at the deadline.

## Competition rules

- Baseline first: idiomatic code, documented default release build, every required rule passing. Tagged.
- Then optimise freely. A change stays only if conformance still passes. No weaker
  validation, no detection of the benchmark, no fewer log events at the default level.
- `unsafe`, FFI and C lines are allowed, counted and reported.
- Profile-guided builds may train only on the published scenarios. The orchestrator keeps
  held-out variants (other body sizes, connection counts, header sets) for the final.
- Threads' own numbers are practice. Only orchestrator runs on a quiet host count.
- CPU and memory cover the whole process tree. No helper outside the budget.
- S5 probes every idle tunnel at the end, and memory is read again after churn and load, so
  dropped tunnels, deferred GC and leaks show.
- Build timings copy only what git tracks or would track, use an empty build cache for the clean
  build and the same warm cache for the no-op and one-line builds, keep downloaded dependencies
  available, and include C shims. Go's GOCACHE, Cargo's target dir, Blood's BLOOD_CACHE_DIR
  and Goose's GOOSE_HOME store outside the source copy; each row records the cache state. A different contestant goes
  first in each repetition. PGO preparation time is listed separately.
- Report: winner, value, interval and any regression per scenario. No combined score: it would
  count capacity and CPU twice and hide a bad tail.
