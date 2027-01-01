# Plan: port spnego-proxy to Rust and Blood, then race all three

Status: approved by the operator on 26 December 2026.
Lab: [lab-design.md](lab-design.md). Evidence: [research](../../research/port-comparison/).

## What changes

Two new implementations of the proxy, `ports/rust` and `ports/blood`, take the same command line as
the Go one and are judged by the same black-box lab. Go stays the shipped product. It also has to
pass the contract, and at the start it did not. Of the first 99 required rules, 91 are checked on the wire and Go
fails 15 of them; the other 8 need each language's own tests, and Go passes all 8.

The answer comes in three parts, never one score:

1. **Conformance.** Which rules each port meets, and what it took.
2. **Performance.** For each metric a winner, a tie or no verdict, with an interval.
3. **Assurance.** Which planted defects each language's own tools caught, and how fast.

## What the research settled

| Question | Answer | Basis |
|---|---|---|
| Is a Blood port feasible? | Yes. Epoll event loops, our own HTTP/1.1 framing, a C shim to MIT Kerberos and OpenSSL. | measured spikes |
| What does Blood lack? | Socket options and `splice` (both filled by FFI), an HTTP package that keeps the wire format, coverage reports. | measured |
| Rust HTTP layer? | `httparse` and our own strict framing on tokio. hyper accepts TE with CL, bare LF and a missing Host. | measured |
| Where is bulk-tunnel CPU won? | In the kernel path. Go with `splice` uses 0.10 CPU s per GiB relayed and the best copy loop 0.32. | measured, table below |
| How far is Go from its limit? | Far. It writes each response header field with its own system call, 18 per request. Buffering that one write took it from about 17,000 to 34,000 req/s on one vCPU. | measured on a throwaway build |
| Whose tools prove most? | Blood explored all 9,255 states of the breaker model natively. Rust has loom, shuttle and Miri. Go has fuzzing and fake time but no exhaustive scheduler. | measured on two planted bugs; U7 widens this |
| Where to measure? | The laptop, in a private network namespace. Bravo decides start-up and gives a second opinion on CPU. | measured |

Minimal relays, one vCPU, 3 GiB relayed per run, five rotated rounds, every byte accounted for
(`spikes/relay-rematch/run.sh`):

| Relay | CPU s per GiB, median (range) | GiB/s |
|---|---|---|
| Go, splice | 0.097 (0.093-0.117) | 9.8 |
| Rust threads, splice | 0.117 (0.100-0.127) | 8.4 |
| Rust tokio, 16 KiB copy | 0.317 (0.290-0.330) | 3.1 |
| Go, 64 KiB copy | 0.373 (0.370-0.413) | 2.7 |
| Rust compio (io_uring), splice | 0.377 (0.353-0.380) | 2.6 |
| Rust threads, copy | 0.393 (0.380-0.443) | 2.5 |
| Rust epoll, copy | 0.433 (0.407-0.450) | 2.3 |
| Blood epoll, 64 KiB copy | 0.463 (0.453-0.473) | 2.1 |
| Rust compio, copy | 0.787 (0.760-0.807) | 1.3 |

The rows use different buffer sizes and were written by different hands, so they rank starting
points and not languages. The shipped Go proxy copies: its idle-timeout wrapper hides the socket
from `splice`.

This replaces two findings in the research notes, both taken over WSL's Hyper-V adapter: that Rust
runtimes cannot be told apart, and that Go beats Blood at relaying. That Go relay was splicing.

## The lab is ready

Checked on 26 December 2026, with the short 10 to 12 block self-test. U1 repeats it at 24 blocks.

| Check | Result |
|---|---|
| Three copies of one binary | no winner in 42 comparisons |
| Builds slowed by a known 60 % and 25 % | measured as 60.7 % and 25.2 % |
| Second load generator (oha) | throughput within 1.4 %, median latency within 5.2 % |
| Load generator at the highest capacity | 40 % busy, limit 70 % |
| 16 Go builds, each breaking one rule | all 16 caught by an expected rule |

## Decisions

Taken by the operator on 26 December 2026.

| # | Question | Decision |
|---|---|---|
| D1 | What does a client see when the upstream proxy answers 407? | 502 with a reason (`STD-B3.2`) |
| D2 | Is an upstream that never answers cut off? | Yes, now, with a flag and a default (`FEAT-LIMITS-4`) |
| D3 | Is the `-max-conns` half-close bug fixed first? | Yes, and every other conformance failure as part of this work |
| D4 | Are the Go fixes released as they land? | Yes, one `fix:` PR each. One that breaks a documented default waits for the operator |
| D5 | May the ports be pushed? | Yes, to `lab/port-comparison`, never to master |

**The timeout is `-response-timeout`, 5 minutes by default, 0 to disable.** It limits the wait for the
next bytes, not the whole response, as most of these proxies do:

| Proxy | Default | Kind |
|---|---|---|
| [Squid](https://www.squid-cache.org/Doc/config/read_timeout/) | 15 min | forward |
| [tinyproxy](https://github.com/tinyproxy/tinyproxy/blob/master/etc/tinyproxy.conf.in) (sample file) | 10 min | forward |
| [Privoxy](https://www.privoxy.org/user-manual/config.html) | 5 min | forward |
| [nginx](https://nginx.org/en/docs/http/ngx_http_proxy_module.html), [Apache httpd](https://httpd.apache.org/docs/2.4/mod/core.html) | 60 s | mostly reverse |
| [Traffic Server](https://docs.trafficserver.apache.org/en/latest/admin-guide/files/records.yaml.en.html) | 30 s | both |
| [Envoy](https://www.envoyproxy.io/docs/envoy/latest/faq/configuration/timeouts) | 15 s, whole response | mostly reverse |

A reverse proxy knows its servers and can be strict. A forward proxy does not, and a short limit would
break slow reports and long polls that work today. Five minutes is the strictest of the forward
proxies and equals our own `-idle-timeout`. The client gets a 504.

## Agents

| Role | Runs as | Effort |
|---|---|---|
| Lead of each language thread, and this orchestrator | Claude Code, `claude-opus-5-6` | medium |
| Adviser: reviews of the contract, each baseline and each final | Codex, `gpt-6.3-astra` | medium |
| Helper: tests, vectors, log reading, repetitive code, fuzz triage | OpenCode, `opencode-go/deepseek-v4.1-flash` (build 1214) | high |

- All run with full access, which is T3's name for bypassed permissions. They may use every skill,
  search the web and install tools for their own user.
- Checked on 26 December: the adviser and the helper each loaded a skill, searched, fetched an RFC,
  wrote and deleted files and opened a network namespace without one approval prompt.
- Full access removes the prompts, so these rules replace them. A thread pushes only to its own
  `compete/` branch. Only the Go thread opens PRs to master, and it merges one only when CI and review
  pass. Nobody restarts WSL, touches Bravo's other services or changes system files.
- Versions are frozen: Go 1.27.5, Rust 1.101.0, Blood 0.0.25 up to the race of 30 December 2026 and 0.0.28 after it (0.0.30 from January 2027 for the search for its ceiling), and the three models
  above. `lab check` fails on any other compiler. A forced change is recorded, and the comparison it affects is rerun.

## Where things run

**The laptop runs the race**, in a private network namespace. Bravo does not generate the load or
host the KDC in it:

| Idea | Finding |
|---|---|
| Bravo generates load | A bulk tunnel moves 1.4 to 2.8 GiB/s here, and a 1 Gbit link carries 0.12. A ping to Bravo takes 1.0 ms on average and varies by 0.4 ms, while the Go proxy's median latency is 0.24 ms. The link would hide the proxy. It would also bring back the Hyper-V adapter that spoilt the first measurements. |
| Bravo hosts the KDC | A run logs in once, fetches one ticket and reuses it, so only start-up time could notice. The conformance cases restart the KDC, change its password and read its log, which is simpler on one machine. |
| A realistic network matters | True, and the lab can emulate it: `lab bench -rtt 500us`. Go's median latency went from 0.3 to 1.3 ms, and a new tunnel from 0.8 to 4.2 ms, because a tunnel needs several round trips. A port that saves a round trip wins there and nowhere else. |

Those are single short runs, two at each setting. The LAN profile joins both races for S1, S2 and S8.

**Bravo does three other jobs**, none of which the race waits for:

1. Long fuzzing and sanitizer runs for Go and Rust, so that the laptop stays quiet. It has 14 GB of
   disk free, so caches are capped.
2. The start-up ranking, and a second opinion on CPU, for all three. It is bare metal with four equal
   cores, and a `bind()` takes 0.01 ms there against 5 ms on the laptop. It has no AVX2, so all three
   are built for x86-64-v2: `GOAMD64=v2`, `-C target-cpu=x86-64-v2` and `BLOOD_CPU=x86-64-v2`. An
   earlier version of this plan said that Blood could not run there; that was wrong. The lab runs from
   a scratch folder on the host's own loopback, with the KDC unpacked beside it. Throughput, overload
   and two-core results stay on the laptop, because the generator would need Bravo's other cores.
3. One run over the real switch after the final race, reported apart, to catch anything that
   emulation misses.

Job 3 needs changes that only the operator can make; jobs 1 and 2 need none.

## Before the first thread starts

| Problem | Seen on 26 December | Fix | Who |
|---|---|---|---|
| A stuck `wslhost.exe` uses 94 % of one core | 10 hours of kernel time; Linux cannot see it | done: `wsl --shutdown`, then the heal script; the process is gone | orchestrator, through a thread on the Windows host |
| Windows has about 220 MB of memory free | 4.7 GB held compressed, 450 pages read in per second | agents' builds are capped at 5 GB together. Windows Terminal held 5.4 GB and is closed since. Free memory is checked again before U1's long runs, U6 and U9 | done |
| Power plan is Balanced | the clock may drop between runs | on 26 December the operator chose High performance whenever the laptop is on mains | orchestrator |
| The lab cannot see Windows' load | the "other CPU" check covers Linux only | sample Windows' CPU and free memory around each block, discard on the same rule | U1 |
| `master` had no branch protection | a merge publishes a release, and agents have full access | done: a ruleset requires a PR and green checks; only the release app may bypass it | U0 |
| Missing tools on the laptop | no `cargo-nextest` or `cargo-llvm-cov` | install for the user only | U3 |

## Order of work

```
U0 commit lab ─┬─ U1 finish lab ── U5 freeze contract ─┐
               ├─ U2 Go meets the contract ────────────┤
               ├─ U3 Rust baseline (slices a to e) ────┼─ tag baselines ─ U6 baseline race ─┬─ U7 defect hunt ─┐
               └─ U4 Blood baseline (slices a to e) ───┘                                    └─ U8 optimise ────┴─ U9 final race
```

U1 to U4 run side by side. U5 also waits for Go's fixes, because Go passing is the proof that every
case can be passed. No baseline is tagged before that, so all three are judged by the same rules.
Benchmarks take the machine lock, so agents elsewhere pause while U6 and U9 run.

| Unit | Owner | May edit |
|---|---|---|
| U0, U1, U5, U6, U7, U9 | this orchestrating thread | `lab/`, `docs/`, `spikes/` |
| U2, and U8 for Go | Go thread | root `*.go`, `internal/`, `formal/`, `docs/` for the changed behaviour, `lab/contestants/go.json` |
| U3, and U8 for Rust | Rust thread | `ports/rust/`, `lab/contestants/rust.json` |
| U4, and U8 for Blood | Blood thread | `ports/blood/`, `lab/contestants/blood.json` |

A thread that thinks the contract is wrong opens a dispute with the RFC text or our own
documentation as evidence. The orchestrator rules, and the ruling binds all three.

**Fair hands.** All three threads get the same agents, listed above, and the same brief but for the
language. A better agent would otherwise look like a better language.

**Branches.** All three languages, Go included, work the same way. `lab/port-comparison` is the
integration branch, cut from master. Each thread has its own worktree and branch, `compete/go`,
`compete/rust` or `compete/blood`, and merges into the integration branch through a PR.

| | Go | Rust | Blood |
|---|---|---|---|
| Source | repository root | `ports/rust` | `ports/blood` |
| Gate for every PR | `lab check`, `lab conform`, `lab native` | same | same |
| Toolchain | pinned in `lab/toolchains.json` | same | same |
| Review at each slice or fix group | orchestrator; Astra at the baseline and final | same | same |
| Releases | fixes copied to master | never | never |

- Go stays in the repository root. A copy under `ports/go` would drift from the shipped code with
  every fix.
- `compete/go` keeps the race apart from the product. A contract fix lands there first, passes the
  common gate, and is then cherry-picked into its own PR to master. That PR also passes the
  repository's CI and CodeRabbit, and its merge publishes a release.
- Optimisations stay on `compete/go` until the final race. The operator then chooses which ones to
  release, so no experiment ships by accident.
- After each release, master is merged back into the integration branch.
- Nothing from `ports/` or `lab/` reaches master.

---

## U0. Commit the lab

- [x] Depends on: the operator's go and the fixes listed above.
- [x] Files: `lab/`, `docs/research/`, `docs/plans/port-comparison/`, `spikes/`, `.gitignore`.
- [x] Change: one commit per part on `lab/port-comparison`, build outputs and results ignored.
- [x] Unit: `go vet ./... && go test ./...` in `lab/` and at the root.
- [x] Live: a fresh clone runs `lab conform -c go` and gets the recorded verdicts.
- [x] Perf: none.

## U1. Finish the lab

- [x] Depends on: U0.
- [x] Change: add S3 (1 MiB bodies), S6 (slow readers beside fast clients) and S7 (overload and
      recovery); import the `http-desync-guardian` and `structured-field-tests` vectors; write the
      held-out workloads outside the repository; sample Windows' load around each block; write cases
      for the 20 wire rules that are not required and have none.
- [x] Unit: the new scenarios have tests against a scripted upstream.
- [x] Live: `lab mutants` catches every mutant by its expected id.
- [x] Perf: `lab selftest` (24 blocks) passes: no win among three copies of one binary, handicaps of
      25 % and 60 % measured within 10 points, generator under 70 % busy.

## U5. Freeze the contract

- [x] Depends on: U1, and Go passing every required case, which proves that each case can be passed.
      The `STD-B3.2` and `FEAT-LIMITS-4` cases have only been seen to fail so far.
- [x] Change: tag `contract/v1`. A later change needs a ruling and a rerun for all three.
- [x] Live: Astra tries to find a P0 rule with no check, or a check that contradicts its source.
      Three rounds. The last one named seven points; all are settled in
      [`CONTRADICTIONS.md`](../../../lab/contract/CONTRADICTIONS.md).

Frozen on 26 December 2026. The 24-block self-test of U1 was still open: it tests the measurements,
not the rules.

## U2. Go meets the contract

One fix per behaviour on `compete/go`, then one PR to master for it, in this order. Each starts with a failing test.

- [x] U2a half-close behind `-max-conns` (`STD-D2`, `FEAT-TUNNEL-4`).
- [x] U2b response hop-by-hop fields are removed (`STD-B1.2`).
- [x] U2c every `Via` line is kept and read for loops (`STD-A1`, `STD-A1.2`, `STD-A2`).
- [x] U2d a CONNECT without a port gets 400 (`STD-D1`, `STD-D4`, `FEAT-NOPROXY-4`).
- [x] U2e malformed responses: a space before the colon is removed, and the direct route answers 502
      (`STD-C6`, `STD-E2`, `STD-E6`).
- [x] U2f a request with both TE and CL closes the connection (`STD-E1`).
- [x] U2g an upstream 407 becomes a 502 with a reason (`STD-B3.2`).
- [x] U2h `-response-timeout` (`FEAT-LIMITS-4`). A `feat:`, so a minor release.
- [x] U2i the failures outside the required set: `FEAT-ERRORS-9`, `FEAT-LOG-3`, `FEAT-NOPROXY-6`,
      `FEAT-FORWARDED-5`, `FEAT-FORWARDED-6`, and whatever the new U1 cases find.
- [ ] Unit: `lab check -c go`; the TLA+ models still pass where a
      modelled behaviour changes.
- [x] Live: the named ids turn from FAIL to PASS and no other id changes.
- [ ] Perf: `lab bench -scenarios S1,S2,S4 -blocks 6` against the previous release shows no loss
      beyond the margin.
- [ ] Release: the PRs to master are open and wait for GitHub's macOS runners.
- [x] Result: tag `baseline/go` on the integration branch with no failing rule of any priority against `contract/v1`.

## U3 and U4. The Rust and Blood baselines

Both follow the same five slices. Each ends with a working binary that the lab can run. Idiomatic
code, the documented default release build and no tuning, so that the baseline race says what each
language gives before anyone tries hard.

The rules are assigned one by one in [`slices.json`](../../../lab/contract/slices.json), because a
rule belongs where its last dependency is built: `STD-E2` is about framing but also needs the direct
route. `lab conform -c rust -slice c` checks everything due by slice c.

| Slice | Builds | Required rules |
|---|---|---|
| a | flags, exit codes, JSON logs, password login, one token per upstream connection, CONNECT | 17 wire |
| b | HTTP/1.1 framing, keep-alive, reuse of the upstream connection | 25 wire |
| c | forwarding: `Via`, hop-by-hop fields, interim responses, `Max-Forwards` | 29 wire |
| d | direct route, client allowlist | 13 wire, 3 native |
| e | circuit breaker, rejected-password latch, upstream TLS, idle and response timeouts | 14 wire, 5 native |

After slice e each thread adds the rules that are not required (connection limit, drain, remaining
logs), its own proofs and its optimisation shortlist.

| | Rust (U3) | Blood (U4) |
|---|---|---|
| Runtime | tokio multi-thread, one worker per vCPU | one `std.sys.Poll` loop per vCPU |
| HTTP | `httparse` and own framing | own parser and framing |
| Kerberos | MIT libkrb5 through FFI, tickets in memory | same library through a C shim, on its own thread |
| TLS to upstream | rustls with the operator's CA | OpenSSL through FFI |
| Parser proof | proptest, cargo-fuzz | `verify.property`, `blood test --fuzz` |
| Concurrency proof | loom on the breaker, shuttle on the relay, Miri on `unsafe` | `verify.Model` on the breaker, relay and drain; linearizability on the running code was planned and not done (`ports/blood/LOG.md`) |
| Main risk | FFI to libkrb5 needs `unsafe` | pre-1.0 compiler; a blocking call stalls every connection on its loop |

Boxes for every slice, in each port:

- [x] Depends on: U0 and the slice before it.
- [x] Unit: `lab check -c <port>` passes, with the proof above for any state machine in the slice.
- [x] Live: `lab conform -c <port> -slice <x>` and `lab native -c <port> -slice <x>` exit 0.
- [x] Perf: from slice c, `lab bench -blocks 6` is recorded. Nothing is tuned to it. Replaced by U6's
      12 blocks on the finished baselines.

The baseline is done when all 106 required rules pass against `contract/v1`, Astra has reviewed the
port, and the orchestrator has tagged `baseline/rust` or `baseline/blood`.

**First step for Blood.** A walking skeleton before slice a: one process that logs in through the C
shim on its own thread while the event loop carries a CONNECT tunnel. The spikes proved the two
halves apart, never together. If it fails, the operator hears before more work goes in.

**Stop rule for Blood.** If a compiler or runtime fault blocks a P0 id and has no workaround, the
thread files a minimal reproduction, and the report says Blood did not finish. The race does not wait.

## U6. Baseline race

- [x] Depends on: U2 (its behaviour; the boxes for TLA+, Perf and Release were open), U3, U4, U5.
- [x] Change: none to code. 12 blocks at 1 vCPU, at 2 vCPU and with the LAN profile (S1, S2, S8 with
      `-rtt 500us`), then B1 builds. On 26 December the operator agreed to drop the second session:
      these figures guide the optimisation, and U9 races the baselines again beside the final versions.
- [ ] Live: every row has matching upstream and generator counts, verified body hashes and valid tokens.
      Open: `wrk` checks no bodies and leaves 45 to 64 requests a run unfinished at the deadline, and S5
      and S8 do not check tokens.
- [x] Perf: one table per scenario with winner or tie, interval, and any regression. Discard share reported:
      39 of 867 rows (4.5 %), each rerun with its whole block.
- [x] The operator reads this before U8 starts. Done from the 1 vCPU session; the rest follows.
- A later review found faults in the lab. With the exact signed-rank test in place of the bootstrap
  p-value, one of the 135 verdicts changes: Blood no longer wins S2's p99 against Go on two cores.
  "Loaded" memory in S5 was read after the last CONNECT and before any payload, and the simultaneous
  dials overflowed only Rust's listen queue, so the S5 figures are not used. S7's recovery time also holds
  the generator's own backlog. On two cores the helpers were over 70 % busy in most S3 and S4 rows, so
  their CPU wins there are open. The final race measures all of this again with the repaired lab.

B1 builds, median of 5 in seconds, 12 logical cores. Dependencies are already
downloaded but not compiled, and that includes the standard library of Go:

| Release build | Go | Rust | Blood |
|---|---:|---:|---:|
| Clean | 5.94 | 23.80 | 2.99 |
| One line changed | 0.40 | 2.25 | 0.52 |
| Nothing changed | 0.06 | 0.08 | 0.36 |
| Binary, MB | 7.5 | 6.3 | 1.1 |

Blood's and Rust's binaries load libkrb5 from the system, and Blood's also loads OpenSSL.
Go and Rust started from an empty cache of compiled code. Blood keeps a store outside the build folder
that was not emptied, so its clean build may be too fast. The final race repeats it from an empty store.

Bravo, the same source built for x86-64-v2, 12 blocks, one core, medians; ratios with a bootstrap 95 % interval:

| Metric | Go | Rust | Blood | Rust/Go | Blood/Go | Blood/Rust |
|---|---:|---:|---:|---|---|---|
| Start to first 200, ms | 19.8 | 60.2 | 16.5 | 3.04 [3.01, 3.07] | 0.84 [0.82, 0.85] | 0.27 [0.27, 0.28] |
| CPU s per 1k requests (S1, 1,500 req/s) | 0.292 | 0.079 | 0.081 | 0.27 [0.26, 0.27] | 0.28 [0.27, 0.29] | 1.04 [1.02, 1.04] |
| CPU ms per tunnel (S2, 400/s) | 0.62 | 0.44 | 0.53 | 0.73 [0.69, 0.74] | 0.85 [0.76, 0.94] | 1.23 [1.12, 1.30] |
| CPU s per GiB of tunnel (S4, 1 GiB) | 1.04 | 1.11 | 0.82 | 1.07 [1.05, 1.11] | 0.78 [0.78, 0.79] | 0.73 [0.71, 0.75] |

One session, and the build of the lab was not a clean commit (`8d98310+dirty`), so the final race repeats
these rows. The generator had one core and was 99 to 100 % busy in S1 and S4 and 78 % in S2: read the CPU
figures as support for the laptop, never alone. S4 at 8 GiB each way was killed by a 60 s limit six times;
the rows above come from runs with 1 GiB each way.
A profile of Rust's start is led by the `jent_*` functions, with which its TLS library, aws-lc, gathers
timing-jitter entropy. How much of the 60 ms they cause has not been tested by removing them. On the laptop the start-up medians were 39, 44 and 42 ms.
Rust and Blood change places in S1 and S2 between the two machines, so neither leads on CPU there.

## A fourth language: Goose

- [ ] Depends on: the end of round five of U8. The final race and U7 wait for it. The plan is in [goose.md](goose.md).

## U7. What each language's tools catch

- [ ] Depends on: U6.
- [ ] Change: the orchestrator plants the same 12 behavioural defects in each baseline, on throwaway
      branches: parser, lifecycle, concurrency and resource limits. Each breaks one named catalogue
      rule, from a standard or from our own features. The threads never see the list.
- [ ] Live, first: the frozen native suites run as they stand. This shows what the suites already hold.
- [ ] Live, second: a fresh agent per language gets the same time per defect, native tools only and
      no hint that a defect exists, with several seeds and unmodified controls.
- [ ] Result, four separate counts: stopped by the compiler, violated in a model, caught in running
      code, and false alarms on the controls. Each with time to find and size of the counterexample,
      split by standard and feature rules.

## U8. Optimise

- [ ] Depends on: U6.
- [ ] Change: the rules are in [optimise.md](optimise.md). Each thread works from its own profiles. One idea per commit, kept only if conformance
      still passes and a paired 6-block run shows the gain.
- [ ] Budget: eight measured ideas per round and the same agent effort for every thread. A thread stops
      when a round brings no worthwhile gain, after two rounds at least and six at most. Ideas, not code,
      are shared between rounds. The operator chose both rules on 26 December, because the exercise
      compares languages and not threads.
- [ ] Limits: no weaker validation, no fewer log lines at the default level, no detection of the lab.
      `unsafe`, FFI and C lines are allowed, counted and reported.

First places to look, from the spikes:

| Contestant | Try first | Should move |
|---|---|---|
| Go | buffer the response write; let `splice` through the idle-timeout wrapper; the 40 ms start-up login; cheaper Kerberos tokens | S1, S4, S8, S2 |
| Rust | nonblocking `splice` on tokio; buffers allocated on first byte; the pure-Rust `krb5` crate as a separate entry | S4, S5, S2 |
| Blood | nonblocking `splice` through FFI; larger buffers; fewer `epoll_ctl` calls | S4, S1 |

## U9. Final race and report

- [ ] Depends on: U7 and U8.
- [ ] Live: full conformance, every rule of any priority, and native checks again on the exact source and binaries raced.
- [ ] Perf: baseline and optimised version of each language in the same blocks, 24 over two sessions, in
      the three profiles of U6, and once more with the held-out workloads. A gain that vanishes there is reported
      as tuned to the benchmark.
- [ ] Result: a published report: baseline against optimised for each language, winner for each
      metric, lines of code and `unsafe`, build times, defects caught, what was hard.

## What this plan cannot show

- Results hold for one laptop's virtual machine. It has no hardware counters, and Windows decides
  which physical cores run the work. A close result needs a bare-metal rerun.
- Traffic stays on loopback, so network-card and TLS-to-client costs are absent.
- Go uses a pure-Go Kerberos library and the ports use MIT's C library. S2 compares whole stacks. If
  S2 decides anything, a lab-only Go build on MIT Kerberos separates the two.
- macOS single sign-on is out of scope for both ports. The lab has no Mac.
- One agent per language is a sample of one for "how hard was it".
