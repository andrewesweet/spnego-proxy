# Contract cases and runner

`catalogue.json` is the corrected language-neutral catalogue (source of truth
for `lab conform`). `CONTRADICTIONS.md` lists the contradictions found in the
research catalogue and their resolutions. `FINDINGS.md` records Go results that
are not explained by a ruling-table row.

The 266 demands split into 245 wire and 21 native checks. There are 117 P0,
124 P1 and 25 P2 demands. See [v2.3.13](V2313.md), [v2.3.12](V2312.md), [v2.3.11](V2311.md), [v2.3.10](V2310.md), [v2.3.9](V239.md), [v2.3.8](V238.md), [v2.3.7](V237.md), [v2.3.6](V236.md), [v2.3.5 coverage](V235.md),
[v2.3.4 coverage](COVERAGE.md)
and the [v2.3.3 cases and results](AGREEMENTS.md).

A native entry can list a reason under `not_applicable` for a port that
lacks the feature. The runner reports NOT-APPLICABLE for that port.
The only exemptions are Rust, Blood and Goose for the replaceable platform
cache in FEAT-RULE-67. A missing test for an applicable rule still
counts as missing coverage or a failed proof.

The [round-two controls](../mutants/round2/README.md) exercise the
request, forwarding, response and startup changes. The wildcard listener cases need the
private lab network. On the host network they report NOT-MEASURED.
The head memory check needs Linux and access to the child process's
`smaps_rollup`.

## Declarative cases (`cases/*.json`)

One JSON object per case:

- `id`, `catalogue`, `description`, `flags` (extra proxy flags), `env`
  (environment overrides), `timeout_ms`, `parallel` (default true), `catches`
  (required for P0 cases: which misbehaviour this case catches);
- `upstream`: array of scripts, one per accepted connection to the `-proxy`
  upstream. An empty array asserts zero upstream connections;
- `target`: optional array of scripts for the direct `-noproxy` origin; empty
  or absent means no direct target server is started;
- `client`: ordered steps on one client TCP connection.

Client steps: `send` (`text` or `base64`), `expect` (status, status_line,
header assertions, exact body, trailers, `connect` for a 2xx CONNECT with no
HTTP body), `expect_raw` (`until`/`n`/`eof` + exact `text`/`base64`; `until` alone only checks that the marker arrives),
`read_exact`, `read_until_eof`, `half_close`, `close`, `wait`, `expect_closed`,
`expect_no_data`.

For a silent first connection, set `min_elapsed_ms` on `expect_closed`
to require the socket to last at least that long from the start of the
client dial. The step fails on any answer byte or an early end.

On an `expect` step, `"probe_reuse": true` checks that a local error
did not announce closure, then sends OPTIONS with Max-Forwards zero
and a close option on the same connection. It requires the local
OPTIONS answer. A following `expect_closed` checks the end of that
second answer. The coded HTTP-14 cases also cover a pipelined GET,
upload boundaries, idle timeouts and admission.

Scripted upstream/target steps: `read_request`, `read_request_head`,
`read_exact`, `read_until`, `read_eof`, `send`, `wait`, `half_close`, `close`,
`expect_no_data`, `expect_closed`. Request steps accept method/target/proto,
ordered header assertions and exact body/trailers. For CONNECT the runner
compares the host without regard to case and the port as a number
(TUNNEL-4). Other methods still compare the target exactly.

On an upstream request `fresh_token: true` verifies
the lab token and checks that its authenticator time differs from every
other marked request in the case, across connections.

Header assertions: `absent`, `present`, `value` (combined field value, standard
comma joining), `values` (exact ordered field-line values), `count`,
`value_contains`, `value_prefix`, `value_suffix`, `value_regex`. Header names
are case-insensitive and header-name order/case across names is not judged.

Placeholders: `{{pseudonym}}` (from the startup `listening` log line),
`{{upstream_port}}`, `{{target_port}}`, `{{proxy_addr}}`, `{{proxy_port}}`, and
`{{token}}` in expected header values (matches any base64 token).

## Coded cases

Temporal and process behaviour lives in `lab/internal/contract/coded_*.go` and
is registered in `CodedCases`. Coded cases use the same black-box process
interface through `lab/internal/env`; no contestant code is imported.

Cases derived directly from `lab/spec/rules/tunnel.md` and
`lab/spec/rules/breaker.md` use the marked catalogue ids from `FEAT-RULE-1` to
`FEAT-RULE-49` (the `FEAT-RULE-` prefix is reserved for this set).
`FEAT-RULE-24` to `FEAT-RULE-29` test the TLS failures of TUNNEL-6 and
`FEAT-RULE-37` to `FEAT-RULE-39` its DNS and route failures; all nine are P1
wire. List them and their case ids with one command:

```sh
jq -r '.[] | select(.id | startswith("FEAT-RULE-")) | "\(.id) \(.source)"' lab/contract/catalogue.json
```

`FEAT-RULE-9`, `FEAT-TUNNEL-2` and `FEAT-TLS-3` apply TUNNEL-14.
On TLS 1.2 the upstream sends its end first. On TLS 1.3 the proxy
passes on the client's end before the reverse reply in these cases.
`FEAT-RULE-10` to `FEAT-RULE-15` are the BREAKER rule
cases and `FEAT-RULE-16` to `FEAT-RULE-23` are the second batch of BREAKER
and TUNNEL rule cases; `FEAT-RULE-10` is the case that replaced FEAT-BREAKER-1's
sentence about refusals counting, and FEAT-BREAKER-1 now states that a refusal
leaves the count alone. `FEAT-RULE-15` and `FEAT-RULE-31` also carry the
BREAKER-13 status and `Retry-After` checks.

`FEAT-RULE-30` to `FEAT-RULE-36` test the adopted BREAKER promises. They drive
the flags `-password-tries` and `-password-pause` and put a scripted relay
(`lab/internal/env/kdc_script.go`) in front of the KDC. The round-one versions
of all three ports fail each of them except `FEAT-RULE-33`, because the
promises start with round two.

`FEAT-RULE-40` to `FEAT-RULE-48` test the adopted TUNNEL promises. The
round-one versions pass only `FEAT-RULE-44` and `FEAT-RULE-46`.

`FEAT-RULE-49` is the P1 native demand for BREAKER-17. Each port supplies its own
scripted resolver check. The order of servers of equal priority is outside the verdict.

## Running

```sh
cd lab
go run ./cmd/lab conform -c go
go run ./cmd/lab conform -c go -id STD-A1,STD-D2 -json report.json
go run ./cmd/lab conform -c go -bin /path/to/binary
```

Each catalogue id gets one verdict line: `PASS`, `FAIL` with a readable diff,
`NOT-MEASURED` with a reason, or `NOT-COVERED`. Exit status is 3 if a P0 wire
id has no case, 1 if any id fails, of whatever priority, 4 if none does but any id was not
measured, and 0 otherwise. `LAB_NO_LOCK=1` skips the machine-wide flock
for local development only.

`slices.json` gives every required rule to one build slice, `a` to `e`. `-slice c` checks the rules
of slices `a`, `b` and `c`, for both `conform` and `native`.

## A verdict is about the proxy

A coded case returns `notMeasured(...)` when it cannot say anything about the
proxy: the stimulus could not be delivered, the evidence is not enough, or the
rule calls the result Undecided. The runner then runs the case again, at most
three times in all. Failures after 90 s are unmeasured. After a stall
over 0.1 s a failure needs confirmation. Two failures or two subsequent
passes decide. A failure after a stall over 0.4 s does not count towards
a failure verdict, but a pass still needs confirmation. Without agreement
the result is `NOT-MEASURED`.

A case may mark forbidden bytes with `wireFailure` when no timing could
explain them. A 403 in place of a credential refusal, for example, fails
even during a stall. Wrapping an error in `notMeasured` discards its evidence.
Other failures still follow the timing rule, so an intermittent timing fault
can escape if it occurs only once during a stall.

`lab referee` checks the cases themselves. It lets them judge a reference proxy
that keeps the rules, and the same proxy with planted faults.
[`referee.json`](referee.json) says which case has to find which fault. See
[the lab's README](../README.md#the-referee-of-the-contract-cases).
