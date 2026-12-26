# Conformance tooling: Go, Rust and Blood

**Answer:** Blood gives the strongest single-language proof of the concurrency feature spec: an exact
`pkg/verify` model of `formal/m2-token-breaker/Breaker.tla` is proved over 9,255 states and the
sabotage configs yield 11- and 15-step counterexamples. Rust has the strongest native safety and
schedule-exploration stack (proptest, libFuzzer, loom, shuttle, Miri), Go has the easiest built-in
fuzz + fake-clock workflow (`testing.F`, `testing/synctest`, `-race`) but no shrinking property
library or exhaustive scheduler, and Blood's contracts are runtime traps, not proofs. For shared
conformance, adopt one language-neutral JSON corpus of byte-level cases (starting from
`httpwg/structured-field-tests` and `aws/http-desync-guardian` vectors) consumed by data-driven
tests and native fuzz seed corpora; keep property generation, schedule exploration, shrinking,
model checking and contracts in each language's own tools. All commands below are reproduced by
[`spikes/verify/run.sh`](../../../spikes/verify/run.sh); evidence is in `spikes/verify/logs/`.
MEASURED: the full script exits 0 with all expectations met (logs retained).

## 1. P1 and P2 run results

### P1 — RFC 9112 §6 request framing, planted bug: accept differing duplicate `Content-Length`

| Tool / language | Good | Bug found | Counterexample |
|---|---|---|---|
| Go `testing/quick` (2,000 samples, seed 1) | MEASURED pass; `go test -run TestPropertyQuick` | MEASURED sample #40, 0.00 s test; **no shrinking** (returns first failing sample; source read: `testing/quick.Check` has no shrink) | `cl="5\n7\n0\n5\n5" te=""` |
| Go `go test -fuzz` (clean fuzz cache, 12 workers) | MEASURED pass; seeds pass | MEASURED 3.2 s (`FAIL ... 3.251s`), `cl="0,01"`, shrunk to 5 bytes, saved `testdata/fuzz/FuzzFraming/e32e758e8acc7392` | `cl="0,01" te=""` |
| Rust `proptest` 1.12 (512 cases) | MEASURED pass | MEASURED 0.01 s test, minimal failing input after shrink | `cl="1\n0" te=""` |
| Rust `cargo-fuzz`/libFuzzer (nightly 1.103, ASan) | MEASURED pass | MEASURED first clean run at ~exec 930 (`cl="5\n55"`); 26.4 s first release build, fuzz itself <1 s; 1,403 coverage counters; later corpus replay found `cl="555\n5"` | `cl="5\n55" te=""` (4-byte artifact) |
| Blood `verify.property` (seed 7, 400 trials) | MEASURED pass | MEASURED trial 164/400, **29 shrink replays**, 3 draws, replay token `bt1_8_property_6349205013704881233_1_5_0` | draws `[1,5,0]` → `cl="5,7" te=""` |
| Blood `blood test --fuzz 2000 --engine vm` on `(seed, tape)` | MEASURED 8 seeds pass | MEASURED fresh store: `fail cases=14 seed=0 corpus=12 edges=336 milestones=0`, shrink 32/192 probes, replay token `bt1_24_verify_spike.p1 fuzz bug_0_3_0_0_1_0` | shrunk tape; `cl="5,7"`-class input |

P1 logs: `go-p1-property-bug`, `go-p1-fuzz-clean`, `rust-p1-proptest-bug`, `rust-p1-fuzz-bug`,
`blood-p1-property-bug`, `blood-p1-fuzz-bug-fresh` (all under `spikes/verify/logs/`).

### P2 — circuit breaker concurrency, sabotage configs from `formal/m2-token-breaker/`

| Tool / language | Good | Planted bug detection | What it explores exhaustively / samples |
|---|---|---|---|
| Go `testing/synctest` + `-race` (`TestBreakerGood` / `TestBreakerBug`) | MEASURED pass: K=4, Calls=2, threshold=3 → `badLogins=4 probes=1 peakHalf=1 startedOpen=false`; `go test -race` pass | MEASURED `unserialised`: `badLogins=7 probes=1` → `KDCFailuresBounded`; `max2`: `badLogins=8 probes=2 peakHalf=2` → `KDCFailuresBounded, SingleProbe`. `-race` reports **no `DATA RACE`** for either (logical interleaving, not a data race) | RAN one deterministic virtual-time interleaving (synctest fake clock); `-race` checks only executed schedules. Finding: `sync.Mutex` waiters are not durably blocking in synctest (bubble hung), so the serialisation gate is a channel (durably blocking) |
| Rust `loom` 0.7.3 (`--features loom`, K=2, threshold=1, 2 phases) | MEASURED pass 0.30 s | MEASURED fail 0.00 s, `KDCFailuresBounded` (`bad_logins=3 probes=1`), ablation schedule printed | Exhaustive permutation model checking of loom primitives within loom bounds (`max_threads=8`, default branches); bounded K=2 model |
| Rust `shuttle` 0.9.12 (`--features shuttle`, K=4, Calls=2, 2,000 iterations) | MEASURED pass 1.13 s | MEASURED fail 0.00 s; `unserialised`: `KDCFailuresBounded, NoLoginWhileOpen` (`bad_logins=5`, `started_open=true`), failing schedule + seed printed; `max2`: adds `SingleProbe` (`probes=2 peak_half=2`) | Random schedule sampling (DOCUMENTED not sound: passing does not prove) |
| Blood `verify.Model.try_explore` of exact TLA+ config (K=4, Calls=2, threshold=3, MaxRequests=1) | MEASURED `Proved`: **9,255 states, 11,954 edges, depth 38** | MEASURED `unserialised` → `Violated KDCFailuresBounded after 11 steps`: `admit 0, login 0, return 0, admit 1, login 1, return 1, admit 2, login 2, return 2, admit 3, login 3`; `max2` (SingleProbe cfg) → `Violated SingleProbe after 15 steps`: `admit 0, login 0, return 0, after 0, ..., timeout, admit 1, admit 2` | Exhaustive BFS of the finite abstract state model (proves the model, not the implementation code) |
| Blood deterministic VM scheduler + `try_linearizable` (actual `BRt` runtime, 4 fibers × 2 calls, virtual 10 ms logins, 1 s timeout) | MEASURED pass: bounds hold and `linearizable Proved` for 12 calls | MEASURED `unserialised` run: bounds broken **and** `linearizable Violated` (both assertions pass in test) | Deterministic fibre schedule + virtual clock (one schedule); `try_linearizable` searches linearizations exhaustively up to budget (12 calls) |

Also MEASURED: Blood `verify.breaks` mutation gate accepts the good proof as `Survived { Proved }`,
and catches both sabotage proofs (`unserialised`, `max2` with `op=breaker`,
`kind=SingleProbe`); log `blood-p2-mutation-gate.log`.

## 2. Native tools per language (RAN / READ / NOT RUN)

| Capability | Go | Rust | Blood |
|---|---|---|---|
| Unit | **RAN** `go test -v ./...` pass | **RAN** `cargo test --test p1_proptest` pass | **RAN** `blood check`; `blood test` table/fuzz/model/VM pass |
| Property with shrinking | **RAN** `testing/quick` samples 2,000, no shrinking (READ stdlib source); shrinking only in fuzz | **RAN** `proptest` 1.12, 512 cases, shrinks (mini `1\n0`) | **RAN** `verify.property` shrinks (29 replays, replay token) |
| Coverage-guided fuzzing | **RAN** `testing.F` + `go test -fuzz`: coverage baseline, 12 workers, shrinks, corpus file | **RAN** `cargo-fuzz` 0.13.2/libFuzzer: 1,403 counters, corpus, minimize (`tmin`), artifact; needs nightly | **RAN** `blood test --fuzz N\|Ns` on `(seed, tape)`: VM search reports `corpus/edges/milestones`, shrinks, replay token; DOCUMENTED help calls it candidate/timed search; `coverage.blood` string in binary (INFERRED edge coverage) |
| Deterministic concurrency exploration | **RAN** `testing/synctest` fake clock one bubble (deadlock gotcha with `sync.Mutex`); **RAN** `-race` dynamic detector | **RAN** loom exhaustive within bounds; **RAN** shuttle 2,000 random iterations; READ both docs (loom bounded, shuttle unsound) | **RAN** `verify.Model.try_explore` exhaustive 9,255 states; **RAN** `Tasks.Deterministic` + `SimClock` fibers (single deterministic schedule) |
| Model checking / proof | **NOT RUN** none native (READ: no Kani-class checker; TLA+ models are external) | **NOT RUN** READ only: Kani, Creusot, Verus not installed (`which` empty) | **RAN** `pkg/verify` Model explore (explicit-state model proof, 9,255 states); **RAN** `requires`/`ensures`: **runtime** traps, not compile-time proof |
| UB / sanitizer checks | **RAN** `-race`; **READ** `go help build` documents `-msan/-asan/-checkptr` (not run); no memory UB in safe Go | **RAN** Miri (`cargo +nightly miri test ... p1_table_good`: pass 0.60 s); **NOT RUN** ASan/TSan flags; `cargo-mutants` 27.1.0 installed but not run | **RAN** `blood test --release --guard` pass; **RAN** `--release --tsan` pass (linker warnings); **READ** `--ubsan` only C/ObjC, Blood traps own arithmetic/bounds; `--asan` not run |
| Simulated time and network | **RAN** synctest virtual 30 s timeout/10 ms sleeps; **READ** no stdlib network simulator (net.Pipe only) | **NOT RUN** no Tokio/turmoil in spike; only loom/shuttle thread scheduling (**RAN**) | **RAN** `SimClock` + deterministic tasks virtual 10 ms/1 s; **READ** `blood guide testing`: `std.sim.NetEnv` in-memory sockets (not run) |
| Contracts | **READ/NOT RUN** none native (no `requires`/`ensures`) | **READ/NOT RUN** no std contracts; ecosystem `contracts`/Verus/Creusot/Prusti not run | **RAN** `half(3)` trap `requires_violation`, `broken_ensures(1)` trap `ensures_violation` while `blood check` accepts; **READ** trivial literal violations may be rejected statically, bounds prover only local facts |
| Mutation testing | **NOT RUN** no native tool; READ external `go-mutesting`/gremlins | **NOT RUN** `cargo-mutants --version` 27.1.0; not run on shared checkout | **RAN** `verify.breaks` / `assert_all_break` gate: good Survived, two mutants Caught |
| Coverage | **RAN** `go test -cover`: 90.7% statements | **NOT RUN** `cargo-llvm-cov`/`cargo-tarpaulin` not installed; no coverage run | **RAN/MEASURED absence**: `blood test -h` and `--help-all` have no coverage flag/report |
| Benchmarking with regression gates | **NOT RUN** `testing.B` (READ); no built-in gate; benchstat external (READ) | **NOT RUN** no benchmark in spike; READ: criterion/divan external, nightly `#[bench]` | **RAN** `blood bench -k bench_decide`: 32.50 ns/iter; **RAN** `--save` then `--compare`: exit 0; DOCUMENTED `blood guide perf`: exits 2 on instruction/alloc/copy regression |

## 3. External black-box suites for HTTP/1.1 intermediaries

Repos cloned (shallow) on 2026-12-26; dates are `git log -1 --format=%cI` of the cloned HEAD;
licences read from the repo. Effort is INFERRED from source/docs.

| Suite | What it tests | Licence; last commit | Forward-proxy fit | Effort / result |
|---|---|---|---|---|
| [narfindustries/http-garden](https://github.com/narfindustries/http-garden) | MEASURED clone/README: differential parser/smuggling testing over Docker-compose origins and proxy transducers with echo servers | GPL-3.0; 2026-05-27 `b417e80` | DOCUMENTED: has proxy transducers; custom proxy needs Docker service/target wiring and auth | High (container build + auth/KDC); **NOT RUN** |
| [http-tests/cache-tests](https://github.com/http-tests/cache-tests) | MEASURED README/package: RFC 9111 cache-behaviour tests (475 tests; `tests/*.mjs`) | BSD-3-Clause; 2026-12-08 `9cb2113` | DOCUMENTED forward-proxy mode via `HTTP_PROXY`; Node 26 needs `NODE_USE_ENV_PROXY=1` | Low (~21 s `npm install`); **RAN**: 152 pass, 323 fail (236 Assertion, 78 Setup, 9 TypeError) through direct `NO_PROXY` bypass; expected no-cache behaviour; README says not a conformance suite. Log `external-cache-tests-go-summary.txt` |
| [mnot/redbot](https://github.com/mnot/redbot) | MEASURED README: HTTP resource semantic/cacheability linter (checks origin response) | MIT; 2026-10-28 `76e3e76` | Weak: origin-form resource fetcher, no forward-proxy test mode (`grep proxy redbot/*.py` empty) | High to turn into proxy conformance; **NOT RUN** |
| [dropseed/h1spec](https://github.com/dropseed/h1spec) | MEASURED clone: 32 default (33 with strict) raw-TCP RFC 9112/9110 request/header/body/connection/hardening checks | MIT; 2026-03-05 `d8f6918` | Proxy-unaware (README limitations: no forwarding/hop-by-hop/smuggling); can point at proxy listener | Low (~seconds via `uv run`); **RAN** non-strict: 21/32 pass, 11 fail (9 expected 400/100/200 got 502 auth; HEAD body, keep-alive). Log `external-h1spec-go.log` |
| [aws/http-desync-guardian](https://github.com/aws/http-desync-guardian) | MEASURED tests: 162 YAML cases classifying requests Compliant/Acceptable/Ambiguous/Severe; Rust library | Apache-2.0; 2026-12-08 `e161487` | Not a driver; strongest as an oracle/corpus for framing/hop-by-hop cases; needs a request-observation adapter | Medium; **NOT RUN** |
| [nodejs/llhttp](https://github.com/nodejs/llhttp) | MEASURED `test/request/sample.md` etc.: parser event fixtures, lenient/strict modes | MIT; 2026-12-21 `485eb19` | Not a proxy driver; fixtures can become golden vectors | Medium; **NOT RUN** |
| [h2o/picohttpparser](https://github.com/h2o/picohttpparser) | MEASURED repo: C parser unit/edge fixtures | MIT or Perl; 2026-10-27 `dd573d8` | Not a proxy driver; small fixture set | Medium; **NOT RUN** |
| [httpwg/structured-field-tests](https://github.com/httpwg/structured-field-tests) | MEASURED README/JSON: 20 JSON files of RFC 9651 item/list/dictionary parse/fail vectors | BSD-3-Clause (IETF); 2026-12-01 `d263143` | Directly applicable to `Proxy-Status` (RFC 9209 references RFC 8941) and `Forwarded` header values emitted/parsed by the proxy; not proxy-driving | Low (JSON-driven unit tests in each language); **NOT RUN** |
| RFC 9209 Proxy-Status | MEASURED RFC/index: field is a Structured Fields list of identifiers + parameters; no dedicated official conformance corpus found | — | Add RFC §2 examples + each proxy error token as cases next to sf-tests; spnego-proxy already emits `Proxy-Status` (observed in live 400/502 responses) | Low; **NOT RUN** |

Screening result: **adopt** `httpwg/structured-field-tests` + `aws/http-desync-guardian`
YAML corpus (convert to one JSON catalogue) and `dropseed/h1spec` (with a test-only
no-auth/direct upstream mode or a local KDC); use `cache-tests` only as a qualitative
cache-behaviour check and `http-garden` later if differential smuggling coverage is funded.
`redbot`, `llhttp` and `picohttpparser` are corpus/parser sources rather than proxy suites.

## 4. Sharing one specification between three languages

- **JSON catalogue of byte-level cases (recommended):** one schema with raw request bytes or
  framing inputs, expected verdict/response/headers (including `Proxy-Status`), plus optional
  tags. It is executable unchanged by Go `testing`, Rust `cargo test`, Blood `blood test`;
  native fuzzers read the same files as seed corpora, and new failures can be appended once.
  It directly fits the RFC/parse layer and standard cross-language suites above. Cost: a small
  per-language loader and shared schema validation; no concurrency coverage.
- **TLA+ trace validation (second layer, not primary):** existing `formal/` models already give
  the state-machine truth for the breaker, relay, tunnel, shutdown, direct loop and renewal.
  Structured logs with action names/state snapshots can be checked against TLA+ traces, which
  would validate real Go/Rust/Blood runs against the feature specs, not just abstractions.
  Cost: instrument three runtimes, stabilise an event schema, add a trace checker; the current
  `formal/run-model.sh` only checks models, not traces. Keep TLA+ authoritative for feature
  concurrency, but do not block the first port on trace tooling.
- **Generated tests:** generating Go/Rust/Blood source from one schema avoids runtime loaders
  but multiplies generators and drift; regenerate-on-edit is brittle for Blood's store-backed
  pre-alpha toolchain. Not recommended as the primary contract.

**What stays language-native:** property generators and shrinking (Go fuzz / Rust proptest /
Blood `verify.property`), coverage-guided fuzzing, scheduler/model exploration (`testing/synctest`
+ race, loom/shuttle, `pkg/verify` Model/linearizable/VM scheduler), contracts and sanitizers,
benchmarks/regression gates, and runtime contracts. The shared artifact should hold concrete
cases and invariants at the wire boundary, never replace the native checkers.

## 5. Who is strongest at what, with evidence

- **Go:** best turnkey fuzz + fake-clock workflow: clean `go test -fuzz` found and shrank the
  planted duplicate-CL bug in 3.2 s (5-byte `0,01`); `testing/synctest` reproduced both breaker
  sabotages deterministically without real sleeps. Weak: `testing/quick` does not shrink; no
  exhaustive scheduler or model checker; `-race` did **not** flag either logical concurrency
  bug (0 `DATA RACE` lines), only the invariant assertions did.
- **Rust:** strongest safety/schedule stack: proptest shrank to `1\n0`; libFuzzer found the bug
  at ~exec 930 with coverage counters; loom gave exhaustive bounded schedules for the small
  model and shuttle found both sabotage configurations in 0.00 s while the good breaker passed
  2,000 iterations; Miri passed the table case. Cost: all these are ecosystem components, and
  no static prover (Kani/Creusot/Verus) was installed or run.
- **Blood:** strongest feature-spec concurrency evidence in one built-in package: `verify.Model`
  exhaustively proved the exact TLA+ breaker config (9,255 states) and produced the two
  shortest sabotage traces (11/15 steps); VM scheduler + `try_linearizable` validated the
  actual runtime history and caught the unserialised bug; `verify.breaks` gates mutants;
  `verify.property`/`--fuzz` found and shrank the parser bug. Limits: `requires`/`ensures` are
  runtime traps (demonstrated, not proved), `--fuzz`/VM scheduler are not exhaustive over code
  schedules, and no coverage report exists.
