# Lab: judges the Go, Rust, Blood and Goose versions of spnego-proxy

Design and reasons: `docs/plans/port-comparison/lab-design.md`.

```sh
cd lab
go run ./cmd/lab check    -c go            # the gate for every change: pinned toolchain, format, lint, tests
go run ./cmd/lab conform  -c go            # contract check, exit 1 on any failed rule
go run ./cmd/lab conform  -c rust -slice b # only the required rules due by build slice b
go run ./cmd/lab conform  -c go -workers 1 # one worker thread, as in the races on one core; the default is 2
go run ./cmd/lab native   -c go            # each language's own tests for rules not seen on the wire
go run -buildvcs=true ./cmd/lab bench -c go,rust,blood -scenarios S1,S1max,S2 -blocks 6
go run -buildvcs=true ./cmd/lab bench -c go -scenarios S3,S6,S7 -blocks 2 -quick
go run ./cmd/lab build    -c go,rust,blood
go run ./cmd/lab mutants                   # broken Go builds the contract must catch
go run ./cmd/lab referee                   # judges the contract cases by a reference proxy
go run ./cmd/lab selftest [-quick]         # proves the measurements
go run ./cmd/lab trace    -c go [-area breaker] [-seed N] # generated scenarios against the formal rules
```

Every command but `build` and `upstream` runs in a private network namespace, because this laptop's
`127.0.0.1` crosses a Hyper-V adapter. Builds inside it cannot download anything: run
`cargo fetch` or `blood pkg lock` first. `bench -rtt 500us` emulates a LAN inside the namespace. `LAB_NET=host` measures over the host's network instead,
for comparison only. `LAB_NO_LOCK=1` lets `lab conform`, `lab referee` and `lab trace` share the machine, and `lab bench`
for [counts](#counts-without-the-lock). A lab command started inside `flock /tmp/spnego-proxy-lab.lock` sees that its caller holds the lock and does not wait.

`lab check -c go` wants the linter and the Go version that CI lints with, fetched once:

```sh
GOBIN=$HOME/.cache/spnego-lab/bin go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.9.0
GOTOOLCHAIN=go1.26.0 go version
```

A contestant is one file, `contestants/<name>.json`. Every contestant accepts the flags of the
Go binary. Contestants never import lab code, and the lab never imports theirs.

`lab/toolchains.json` pins the compilers. It may have several versions for one name. The contestant's file picks one with
`"toolchain": "0.0.30"`, and `name@version` picks another for one command, wherever a contestant is named. The lab has an entry
for each of Blood 0.0.25, 0.0.28 and 0.0.30:

```sh
lab check -c blood@0.0.28
lab bench -bins blood-old=blood@0.0.28:/path/a,blood-new=blood@0.0.30:/path/b
```

The lab sets the `env` of the entry for every build, check and native test, and so `BLOOD_TOOLCHAIN` for Blood. That beats the pin in
`package.blood`, which Blood 0.0.28 refuses if it is older than 0.0.26, and 0.0.30 if it is older than 0.0.30.
It does not beat `package.lock`: the lock names the release of `verify`, so a tree with the lock of one version does not build with another.
Install a version with `blood toolchain install 0.0.30`.
A race of ready binaries records what each named compiler says of itself. It cannot tell which one made a binary.

`lab binaries` builds the programs of a race from their own commits, each in a checkout of its own that it removes again:

```sh
lab binaries -out /path/final go=go:cf11a86c rust=rust:b71e1fae goose=goose:0ea03336 blood=blood:d9168012 ceiling=blood:REVISION
```

The contestant's file of that commit names the compiler and the build command. This lab's `toolchains.json` has to have that compiler, and it has to
be installed: for the line above both Blood 0.0.28 and 0.0.30. The command writes a `SHA256` beside the binaries and prints the `-bins` argument for
`lab bench`, such as `blood=blood@0.0.28:...,ceiling=blood@0.0.30:...`.
The bytes of Rust and Goose also depend on the machine or the place of the checkout. To race the very programs of an earlier race, keep its binaries.

Blood takes the clang that `BLOOD_CC` names, or else the newest `clang-NN` on PATH. So every lab command that
builds or checks Blood refuses to if that clang has another major version than `lab/toolchains.json` names.
A clang in `BLOOD_CC` needs a file name that begins with `clang`. With another name and `--pgo` Blood 0.0.25 to 0.0.30 stop with an
error, and 0.0.23 ignored the profile without a word. The lab cannot tell which clang made a finished binary (`-bin`, `-bins`) or took a profile. Take the profile again when the clang changes.

A compiler that gets its clang by `--cc` has the path as `cc` in its entry of `lab/toolchains.json`, beside `clang`. The
lab then asks that file for its version, and refuses a build that names another one. `lab build` gives Goose an empty
`GOOSE_HOME` for each clean build, because Goose keeps its compiled runtime there. An empty one has no fetched packages
either, so a port names its packages by path.

## Counts without the lock

`LAB_NO_LOCK=1 lab bench` is for counts, such as system calls or CPU time per request, while others
use the machine. It takes S1, S2 and S6 at a fixed rate (`-rate-s1`, `-rate-s2`), S5 and S8, and refuses
the rest. A row whose proxy, generator and upstream together use more than one core is invalid. All rows carry
`"unlocked": true`, the report has no comparison, and `lab report` refuses them. Give ready binaries with
`-bins`, because a build uses every core.

A profiler in front of the proxy writes its file only if the proxy ends in an orderly way. With
`-sigterm` the bench sends each proxy SIGTERM and waits up to 40 s for its end. By default it kills it. A wrapper
script has to `exec` the proxy or the profiler, so that the signal gets there.

## CPUs

With `-budget 1` the proxy has the CPU 0, or 2 in the other half of the blocks. With `-budget 2` it has 0 and 2, or
1 and 3. The generator and the upstream share the
CPUs from 4 to 11 that exist: 8-11 and 4-7 on 12 CPUs or more, 6-7 and 4-5 on 8. With fewer than two of them
the bench refuses to start. `LAB_GENERATOR_CPUS` and `LAB_UPSTREAM_CPUS` name other lists. On 4 CPUs
that can be 3 and 1 with `-budget 1`.

## Checking the CPU handicap

`lab selftest -only compare` sizes the extra work for +25% and +60% from the baseline.
Before comparing the builds, it sends four S1 GETs on one connection through each patched proxy.
Each GET must produce the expected result of the CPU loop. If the loop only runs on the first
request, the check reports `handicap count 1 for 4 S1 requests on one connection` and stops the
comparison. A missing loop, an extra result or a wrong result also fails the check.
Only this check enables `LAB_CHECK_HANDICAP`. The timed runs turn it off.

## Load scenarios

The first set is chosen by default. S3, S6 and S7 are off by default and selected with
`-scenarios S3,S6,S7`.

- S5 opens idle tunnels at 32 unanswered dials at a time, reads proxy memory while every tunnel is open and idle for 1 s, then after every tunnel echoes 16 KiB and all echoes are checked and the tunnels stay open for 1 s; any listen overflow or TCP timeout invalidates the row. The control group judges its memory (`idle_cgroup_mib`, `active_cgroup_mib`). PSS and `echo_p50_ms` have paired ratios and no winner: PSS also falls when pages of the program file move to the page cache, and that frees nothing. S5burst dials 500 tunnels at once on a fresh proxy and reports last open, p99 open and listen overflows as data.
- S3 runs closed-loop 1 MiB bodies over 16 keep-alive connections. Download and upload are
  separate fresh-proxy runs. The headline metrics are
  proxy CPU seconds per GiB for download and upload. If the generator or upstream uses at least
  70 % of its allotted CPU in a direction, S3 omits GiB/s for that direction and keeps CPU per GiB.
- S4 counts both directions of a bulk tunnel. If the generator or upstream uses at least 70 %
  of its allotted CPU, it may limit throughput. S4 then omits `gib_per_s` and keeps
  `cpu_sec_per_gib`. Look for `metrics.helper_limited` set to 1 in `rows.jsonl`. The separate
  top-level `helper_limited` flag is true only above 85 %. If each block lacks throughput for
  at least one contestant, `lab report` shows `0 of 12` for `S4/gib_per_s` even when all 12 pairs
  of rows are present.
- `transfer_s` is the time S4 takes for its fixed bytes. With `-budget 2` it is the only judged metric of S4, and
  `cpu_sec_per_gib` has paired ratios without a winner, as the price. With `-budget 1` it is the other way round, and
  `gib_per_s` is judged too. A busy helper never removes the time. It is then an upper bound for the time of the proxy, and
  the report says for each pair what that leaves of a gain or a tie. It shows the ratio of such a pair, but calls it
  `not ranked` and names no winner. For older rows the time comes from `wall_seconds`.
- **S4 with `-budget 2` does not rank fast proxies on the 12-CPU laptop.** The generator uses 81 to 84 % of its CPUs there
  and the upstream 74 to 79 %, and the limit is 70 %. It only checks that nothing got much worse. Do not name it as a
  headline metric. S4 is ranked with `-budget 1`. Larger writes of the generator were tried and saved it 3 to 5 % (#438),
  which is too little.
- S4 sends 32 GiB each way, about 5 s for the fastest proxy, so that the start of the tunnels
  hardly counts. Its generator does more work than the upstream, so it gets the CPUs 6-11 and the
  upstream 4-5 (5-7 and 4 on 8 CPUs). In all other scenarios they have 8-11 and 4-7. `LAB_GENERATOR_CPUS` or
  `LAB_UPSTREAM_CPUS` turns this split off. `generator_cpus` and `upstream_cpus` in a row are what
  the kernel let each helper use, and the shares are of these.
- S3 and S4 compare every byte that arrives with the one that was sent. The bytes are made
  before the run, so no checksum is needed and none can miss a change. Each 64 KiB carries its
  stream and offset, so lost, repeated and reordered pieces fail too. A test plants 200 faults.
  Three things stay unseen. The S4 upstream returns bytes without a look at them, so a change on
  the way up that is undone on the way down passes. All bytes behind the tags come from one pool of
  128 KiB, so equal runs occur in many places. A proxy that puts one in the place of another
  changes nothing, and is not noticed. Bytes that come more than 2 ms after the last one of a
  tunnel or of an S3 connection are not read.
- S3 and S4 are at version 2, in the `version` field of their rows. Version 1 hashed the bytes,
  used `/bytes/`, `/hash` and `echo:443`, and echoed at most 32 KiB at a time. `lab report`
  refuses to mix versions. It shows how busy proxy, generator and upstream were, and the busiest
  250 ms of each helper. That peak is shown for judgement and drops no metric.
- `lab selftest` names a metric NOT MEASURED if a busy helper explains every value that is
  missing. This is a limit of the machine and does not fail the selftest.
- S6 runs S1's fixed-rate load beside 64 slow readers. Each reader requests a large streamed body
  and reads it at 32 KiB/s. A slow reader that finishes early, errors, or is not held back
  invalidates the row. Holding back is proved by blocked writes counted at the upstream. The
  headline is p99 of the fast clients; proxy peak memory is reported too.
- Build rows use an empty build cache for the clean phase and the same warm cache for no-op and
  one-line phases (Go GOCACHE, Cargo target dir, Blood BLOOD_CACHE_DIR, Goose GOOSE_HOME); `cache_state` records it.
- Capacity search accepts a maximum only between a confirmed rate and a rate at most 10 % higher
  that failed twice; after a failed confirmation it steps down, then searches up again once a
  lower rate is confirmed. No untried rate is reported as a limit. `capacity.jsonl` keeps every
  error class beside totals.
- S2 is at version 2. Its generator completes each handshake with the first data (`TCP_QUICKACK` 0) and not
  with an ACK of its own. A failed tunnel counts with the time limit in p50 and p99. Rows of version 1 cannot
  be pooled with it.
- With `-rtt`, S2 can excuse a [reset by the kernel](#resets-by-the-kernel).
- S1 and S2 record gaps over 100 ms without a completed request, and S4 records gaps over 100 ms without any byte moved; every row carries `stalls_over_100ms`.
- S7 steps open-loop S1 load through 0.5x, 1x, 1.5x and 2x the rate at which the
  contestant itself saturates, then back to 0.5x. `-rate-s1` does not change that rate. Arrivals use up to
  512 connections. While none is free they wait in one queue, and the oldest goes first. An arrival that is
  still there 50 ms after its scheduled time is dropped and counted as `not_offered` in its own step. Each step
  reports correct answers per second, refused, failed and not offered. Body hashes and the
  upstream count are checked and a mismatch invalidates the row. A separate probe client on its
  own connection sends 50 requests per second through the whole run. Recovery is the time from
  the end of the overload until 10 probes in a row are below twice the p99 before it, at 20 ms
  resolution. A proxy that never recovers scores the whole phase and is counted under
  `never_recovered`. Overload errors and late requests are data, not invalid reasons. A generator
  or upstream above 70 % busy over the whole run invalidates the row.
- S7 is at version 3. It records the CPU of proxy, generator and upstream in each step. A step in which the
  generator used more than 70 % of its CPUs is NOT MEASURED, and so is one whose counters could not be read.
  The row then has no figures of that step. It has `goodput_2x_share` only if every step was measured.
  Recovery stays, because the probe client measures it. The generator's scheduler spins on one core at more
  than about 500 requests per second. With two CPUs for the generator that is 50 % before any work. Until
  version 2 each arrival that waited had a goroutine and a timer, which could leave the proxy idle in the
  overload. The proxy runs with `-max-conns 1024`. The default of 512 left no place for one of the 513
  connections, and it was refused every 3 s. Rows of versions 1 and 2 cannot be pooled with it.
- `at_end` of an S7 step says where its arrivals are at that moment: sent and unanswered, answered but not yet
  read by the generator, not yet sent, or waiting for a connection. The report shows it for the 2x step of each row.

### What users get: tunnels at saturation and latency against load

```sh
lab bench -bins old=blood:/path/a,new=blood:/path/b -direct -pairs new/old -blocks 16 \
  -scenarios S1max,S2max,S1light,S1mid,S1high,S2light,S2mid,S2high \
  -loads-s1 16000,80000,130000 -loads-s2 2000,4000,6000
```

- **S2max** is S2 with 64 clients that each open the next tunnel as soon as the last one is closed. It judges `tunnels_per_s`.
  It drops the figure if generator or upstream use 70 % of their CPUs or more while the proxy still has time to spare.
  In its own network namespace the lab gives S2max, S2light, S2mid and S2high 64,000 ports instead of 28,000. Linux waits a second before it
  uses the port of a closed connection again, and it looks through one half of the ports first. So with 28,000 each new connection
  becomes expensive from 14,000 tunnels/s on, and with 64,000 from 32,000. The generator sends from four addresses, each with its own
  64,000 ports, so `direct` is not held up by that. A proxy has one address, and beyond 32,000 tunnels/s S2max measures its search for ports
  too. With `LAB_NET=host` all of them have one address and 28,000 ports.
  Another address costs the generator a `bind()` for each tunnel, and WSL makes each of them about 10 ms long. So the lab times ten of them
  first. Above 0.5 ms the generator keeps to one address, and the report and `generator_sources` of each row say so.
- **S1light, S1mid, S1high** and **S2light, S2mid, S2high** offer S1 and S2 at three fixed rates, the same for every program.
  `-loads-s1` and `-loads-s2` name them. About 10, 50 and 80 % of what the slowest program reaches in S1max and S2max are a good start.
  They judge p50, p99, p99.9 and p99 minus p50, and report p90 and the largest.
- **Time counts from the moment at which a request was due**, not from the one at which it was sent. If a proxy stands still for
  200 ms, each request that was due in that time counts with the rest of it. The queue of the generator holds a second of
  requests, so they count as slow and not as missed. S2 has up to 256 tunnels at once here.
- **p99.9 needs many requests.** A run judges its own only with 10,000 requests or more, so that ten lie above it. With 5 s that
  is a rate of 2,000/s. S2light never does. For every load the report also puts the requests of all runs together, says how many lie
  above the p99.9, and gives the ratio with an interval from a bootstrap over whole blocks, without a winner.
- **One pause decides the p99 of a run.** A pause of 60 ms in 5 s makes more than 1 % of the answers slow. On the laptop a third of the
  runs at 3,000 tunnels/s have one and most runs at 4,800, with every proxy and never without one. So two equal programs differed by a factor of up to twelve, and the p99
  of whole runs would need 1,000 to 2,000 blocks to show a difference of 20 %.
- **Compare the tail with `steady_p99_ms`.** The lab takes the percentiles of each 250 ms of a run and then their median, so a pause does not
  move them. The report gives the ratio of each pair with an interval, without a winner. S2light has only 150 tunnels in each piece,
  so the p99 of a piece is about its second slowest answer.
- **The pauses have a table of their own.** It counts the pieces with an answer slower than 20 ms, and in how many of them a clock stood still
  too. For that a thread on each CPU of the proxy and of the lab sleeps for 2 ms again and again and notes when it wakes 5 ms or more
  too late. A busy proxy alone delays the clock on its CPU by up to 10 ms, so the table counts only 10 ms and more, and it also counts the
  pieces without a slow answer. Clocks that are late much more often in the slow pieces mean that the machine stood still. If not, look at the
  proxy. Each row has the pieces in `latency_windows` and the clocks in `clock_gaps`.
- **`-direct` adds the same exchange without a proxy,** as an entry called `direct` that runs in every block. The generator then sends the
  token itself. The report subtracts its percentiles from those of each program and calls the rest the part of the proxy.
  That is a difference of two percentiles, and not the percentile of a difference. For S1max and S2max it shows
  how near each program comes to what generator and upstream reach alone. `direct` takes no part in
  the comparisons, unless `-pairs` names it, and it does not run in the other scenarios.
- One run takes about 7 s with its start, so 8 blocks take about one minute for each program and scenario.

### What users get: data at saturation, and small requests beside it

```sh
lab bench -bins old=blood:/path/a,new=blood:/path/b -direct -pairs new/old -blocks 8 -budget 2 \
  -scenarios S1max,S3down,S3up,S3both,S4down,S4up,S4both,S1light,S1bulk -loads-s1 16000,80000,130000
```

- **S3down, S3up, S3both** move bodies of 1 MiB over 16 connections for 5 s, as fast as the proxy takes them. In S3both 8 connections
  download and 8 upload. Both sides check each byte, as in S3.
- **S4down, S4up, S4both** do the same with 16 tunnels. In S4both each tunnel carries data both ways at once. Every MiB starts with
  a tag that names its flow and its place, and a last tag gives the length. The receiver checks the tags, and the kernel drops the bytes
  between them without a copy. So a lost, repeated or moved byte is found, and a changed one between two tags is not. The plain S4 has
  tags too, and there the receiver checks each byte.
  The clock stops when the last tag has arrived, so data in buffers does not count as moved.
- All six judge `gib_per_s`, both directions together, on one core and on two. S3both and S4both also show each direction.
- **S1bulk** is S1light with 4 tunnels beside it that download as fast as they can. It judges the latency of the small requests and
  shows the data rate of the tunnels with an interval, because a proxy can buy the one with the other. On one core both share one loop.
  Race it together with S1light, which has the same rate without the tunnels. It has no `direct`, because without a proxy the tunnels
  would have no limit but the lab. Instead it sends a quarter as many requests straight to the upstream at the same time. Their
  latency is the part of the lab under the same load: `lab_p50_ms`, `lab_p99_ms` and `lab_p999_ms`.
- **Sending costs the lab most.** On its own choice of CPUs the lab gives the sending side of S4up and S4down three quarters of them.
  A rate is dropped if a helper uses 70 % of its CPUs or more while the proxy still has time to spare.
- **Who was the limit?** For S1max, S2max and the six scenarios above the report shows how busy the proxy, the generator and the upstream were, and
  which share of the rate of `direct` the program reached. A proxy that uses 95 % or more of its CPUs is the limit itself. One that
  uses less waited, most often for the lab, and its rate is not its ceiling. That matters most with `-budget 2`. Then give the
  busier helper more CPUs with `LAB_GENERATOR_CPUS` and `LAB_UPSTREAM_CPUS`. More generator processes do not help: two with one
  thread each need no less CPU for a request than one with two.

`-workload FILE` reshapes the scenarios: connections, body sizes, tunnels and extra request headers,
as in `internal/bench/workload.go`. The orchestrator keeps variants outside the repository for the
final race, so that no contestant can be tuned to them. The report names the variant.

`"changing": 50` in such a file adds a `traceparent` field to every request of S1, S1max, S6 and S7. Here half of the
requests carry a new value and the other half one that they share. All values have the same length. With 100 each
request has its own, and with 0 all have the same, which shows what the longer header costs. Left out, no request has
the field, and all is as in older results. The value follows from the seed in the path, so the upstream checks it in
every request. A value that is changed, sent twice, missing or taken from another request invalidates the row. The
slow readers of S6 do not send the field, and S1wrk takes no workload file.

## Resets by the kernel

Linux can reset a new connection by itself if the last ACK of the handshake and the first data arrive together
and two CPUs handle them. No program did anything wrong then. S2 with `-rtt` meets it between the proxy and the
upstream, some 1 in 300,000 connections on a kernel 6.8. One such failure used to cost the proxy the row.

The lab now excuses it, but only with proof from its own records. It takes the time of each failed tunnel from the
generator, and it records each packet with SYN, FIN or RST between the proxy and the upstream. A failure is
excused if all of this holds:

1. The generator got a 502 with `connection_terminated`.
2. While that tunnel ran, the first end of a connection to the upstream was a bare RST from the upstream's
   side. A program cannot send one: a close gives FIN, or RST with ACK.
3. The proxy's side sent no FIN and no RST with ACK on that connection afterwards. If it did, its socket was still alive, and
   the reset came too late to do harm.
4. No other failure uses the same reset.
5. The packet record is complete.

The proxy's log plays no part. If the lab cannot tell who reset a connection, the row is invalid. All failures of a
row are excused or none.

| Limit | Excused failures |
|---|---:|
| One row | 1 |
| One contestant, fewer than 6 blocks | 1 |
| 6 to 11 blocks | 2 |
| 12 to 23 blocks | 3 |
| 24 blocks or more, and at most 3 of them in the first 12 | 4 |

The limits are constants in `internal/bench/resets.go`. A contestant above the limit of its race has no S2 result.
The report prints the limits beside the failed tunnels of every contestant, excused or not, and the number of
resets by the kernel that it saw.

## Reporting an optimisation round

`lab report` reads saved results. It starts no measurements. With no
`-metrics` it compares the pairs that the sessions named with `bench -pairs`,
or else all pairs. Holm's correction covers all headline metrics of these pairs,
with the ordinary race margins.

For [round acceptance](../docs/plans/port-comparison/optimise.md#accepting-a-round),
record the planned improvements and their directions before taking data.
Pass the exact headline keys to `-metrics`. The report takes the direction
from the scenario. For example, CPU per request must fall and throughput
must rise. Diagnostic, duplicate and unknown keys are errors.

```sh
lab report -metrics S1/cpu_per_1k,S2/p99_ms results/first
lab report -metrics one/S1max/throughput_rps,lan/S2/p99_ms \
  one=results/single two=results/dual lan=results/delayed
```

The default pair is `new/old`. Use `-pair candidate/baseline` for other
names. Each profile has its own sessions, rates and blocks. Repeat a
profile label to pool extra sessions in chronological order. Give all profiles in one command
so the correction covers every planned improvement together. Use
`-scenarios` only for a partial report. The table covers the selected
headlines and never certifies the whole round or its conformance checks.

- The median paired ratio and its 95% interval use the candidate divided
  by the baseline. A gain requires a change of at least 5% in the right
  direction (12.5% for p99), an interval excluding parity and a Holm
  p-value below 0.05. Unplanned improvements show only the raw p-value.
- Every headline must rule out a loss of 10% (25% for p99). An interval
  straddling the limit at 12 blocks calls for 12 more once. A loss still
  possible at 24 blocks needs explanation. The extra 12 can cover just
  the affected scenarios. Test gain once on the first 12 blocks. Use all
  24 only to settle no harm. A race of eight programs has 16 blocks and 16 more
  in the same way. Other block counts are exploratory.
- A pair needs a valid value on both sides in the same session, scenario,
  block, attempt and mask. Zero counts. A whole discarded attempt may be
  replaced. Two retained rows for one slot are an error. A missing pair,
  even in the extra 12 blocks, withholds both verdicts for that metric
  and contestant pair alone. Still judge metrics with complete pairs.
  An unmeasured named metric stays in Holm at p = 1. The report
  lists missing sides by pooled block and keeps valid partners in the
  descriptive medians and row table.
- Each new session writes `plan.json` before the first row. It records
  scenarios, contestants, named pairs, planned blocks, order seed, delay, quick mode
  and hashes of the workload, the binaries, the generator and the upstream.
- `git_revision` in a row is the revision that the lab program was built from, not the one of the checkout beside it.
  A build with local changes adds `+dirty` and the start of the program's SHA-256. A build without a revision, such as
  `go run` without `-buildvcs=true`, has only the SHA-256. The generator and the upstream are built from the checkout at each run, so
  sessions of one lab program can be pooled only if these two files are equal too. Older sessions did not record them.
- `lab bench` refuses to start if that checkout is at another revision than the lab program, or has changes under `lab/`, and names both.
  `-other-tree` allows it for development. `git_revision` of every row then names the checkout too, and such a session cannot be pooled
  with an ordinary one. A lab program that was itself built with local changes still starts at the same revision. Its rows say `+dirty`.
- Sessions within a profile must agree on revision, budget, binaries, mode, delay, workload and offered
  rates (within 1%, except S7). Separate profiles can use different budgets,
  workloads, delays and rates. For older results
  give `-blocks N` per session to detect a missing final block. Otherwise
  the report infers the count from the largest block number. Entirely
  absent scenarios or contestants cannot be inferred from old rows.

## Generated scenarios against the formal rules

`lab trace -c NAME | -bin PATH [-area tunnel|breaker] [-seed N] [-count N] [-replay FILE]` drives a
proxy as a black box and records its sockets: client, upstream proxy, target, every message to the KDC,
and the `tunnel closed` lines on stderr. The scenarios come from the seed and hold only what an
environment can do. A normal run has 314 scenarios for `tunnel` (`spec/rules/tunnel.md`) and 116 for
`breaker` (`spec/rules/breaker.md`). After the first 300 or 100 random draws it adds cut refusals,
a full listener, three TLS failures, proofs across a password change and challenged CONNECTs that
need a held ticket. Longer runs resume the random draws. Allow several minutes on a shared machine,
plus time to shorten what it rejects
(`-no-shrink` leaves that out). It needs `TLA2TOOLS`, the path of tla2tools.jar 1.7.4, and `java` on the
path or in `JAVA`.

Two layers judge each record:

- **order**: TLC looks for a behaviour of `Tunnel.tla` or `Breaker.tla` that explains the record, with
  the hidden steps of the proxy between the visible ones (`spec/model/TunnelTrace.tla`,
  `BreakerTrace.tla`). For the breaker the first pass checks order alone. The second checks the
  applicable status and remaining wait. A 502 in place of a 500 or 503 cannot hide an extra login.
  Each batch carries a record that must be explained and one that must not.
- **limits**: Go code checks times and what has to happen in the end, so that a proxy that does nothing
  fails. Bytes that sit in the kernel are counted from outside with `tcp_info`.

| Exit | Meaning |
| --- | --- |
| 0 | all accepted |
| 1 | a scenario is rejected, with the rule, the event and the shortest scenario that still shows it |
| 2 | the tool failed. TLC ending in any other way than a finished search is such a failure |
| 3 | more than 5 % undecided: the time lies in the margin that the rule leaves, or the lab stalled |

What must happen at once is accepted within 1 s, the tolerance of the rules, and rejected after 1.2 s.
Between them a run is undecided. Most limits may end up to 1 s early or late. A full proxy has
to wait at least W (3 s) and may be up to 1 s late. The other limits are R 2.5 s, T 3 s, C 2 s, D 3 s, S 4 s, and 2 s for the breaker. The report counts how many scenarios reached each interesting state. A
zero there means that the run says nothing about it.

### Known differences

What today's proxies cannot do yet has a name. A record is judged strictly first. Only one that fails is
judged again with the differences that touch it, and the report names a smallest set of them that explains
it. All but `short-ticket` are on by default. `-known none` makes them faults again, and `-known ID,ID`
keeps only those. `-known all,short-ticket` has them all.

| ID | Rule | What today's proxies do |
| --- | --- | --- |
| `tls12-client-end` | TUNNEL-14 | over TLS 1.2 the client's end of sending is passed on to the upstream proxy, after its last byte |
| `final-drain` | TUNNEL-8 | after a refusal the client's connection is drained for less than F = 5 s, but for 0.9 s at least |
| `cut-fin` | TUNNEL-15, 16, 17 | a tunnel that is cut ends with FIN. Bytes that are lost with it stay a fault |
| `second-connect` | TUNNEL-7, BREAKER-16 | a 407 to a CONNECT is answered with a refusal and not with a second CONNECT. A 407 to another request still has to cause a refresh |
| `received-status` | TUNNEL-9 | a refusal that is passed on has no `spnego-proxy; received-status=` |
| `tunnel-log` | TUNNEL-20 | no line `tunnel closed` is written |
| `setup-limit` | TUNNEL-6 | nothing limits the set-up of a tunnel as a whole (no flag `-tunnel-setup-timeout`) |
| `breaker-counts-refusals` | BREAKER-8 | a refusal after a rejected password counts as a failure and can open the breaker |
| `burst-attempts` | BREAKER-2 | after a failed attempt the requests that waited for it make another one. The request that made the first does not |
| `early-refresh` | BREAKER-6 | an old TGT is replaced in the path of a request or not at all |
| `short-ticket` | BREAKER-6 | with a TGT that lives for less than 30 s more, a library sends another AS request without a proof. A fault of one port, so it is off by default |
| `proof-limit` | BREAKER-15 | nothing limits the number of proofs (no flag `-password-tries`) |

`TestSwitchesOfTheTunnel`, `TestSwitchesOfTheBreaker` and `TestSwitchesInTheLimits` have a neighbouring
fault for each switch that it must not excuse.

A flag that the proxy does not have is never passed to it. The report then says that nothing here tests
what the flag limits. With the difference switched off, the missing flag is a fault.

`-final-drain` sets F, which is 5 s.

### One scenario

```sh
lab trace -bin P -seed 1 -only 41 -count 5 -v  # number 41 of seed 1, five times, with the records
lab trace -bin P -seed 1 -out DIR              # writes the record of each rejected run and its short form
lab trace -bin P -replay DIR/tunnel-1-41.json  # runs the same steps again
```

The seed fixes what the lab does, and not how the machine schedules it. A race may need several repeats.

`cmd/traceref` is a small proxy that keeps all the rules, or breaks one of them with `-fault`. With
`-variant` it keeps them in another way: it waits for F, for example, because it cannot ask its TCP for
acknowledgements. The tool must accept each variant without any known difference. A change of the judge
needs both: a fault that it finds, and all variants accepted. The contract cases are judged by the same
proxy, with [`lab referee`](#the-referee-of-the-contract-cases).
[`mutants/trace/RESULTS.md`](mutants/trace/RESULTS.md) says which planted faults the tool found, and
[`mutants/trace/PORTS.md`](mutants/trace/PORTS.md) lists the faults of the three ports with a seed and a
scenario for each.

### What it assumes, and what it does not see

- BREAKER-3 lets a proxy give up on a silent KDC after a time that it chooses. So an attempt that ends too
  soon is rejected only if the same run shows the proxy waiting for such an answer 0.5 s longer than the
  whole attempt took. With `-only` there is nothing to compare, and the fault does not show.
- A second proof in an attempt is a fault (BREAKER-4). After a burst it can also belong to an attempt of
  another request, so only a life with one request at a time shows it.
- An attempt that waits for no answer sends its next message at once, or ends (BREAKER-3). The lab allows
  1 s for the first message too. While no KDC can be reached there is no limit but `L`.
- An answer that the proxy had not read when it gave the exchange up has no effect. The lab takes it as
  unread if the proxy had closed the connection before the KDC answered.
- A request that was sent up to 1 s before an attempt ends, or before the password file changes, may count
  as one after it. The breaker itself has 0.1 s for a request near its closing (BREAKER-9).
- TUNNEL-13 leaves the bound of the buffer free. Clearly more than 16 MiB, the product's own limit in
  [`spec/DIFFERENCES.md`](spec/DIFFERENCES.md), is a breach of that promise. The lab fails a proxy that
  holds more than 28 MiB itself. What the kernel holds is counted apart, because `tcp_rmem` decides it.
- A byte is late only if the proxy, or its TCP, had it. A send that the lab cannot follow proves nothing.
- The line `tunnel closed` has no time of its own (TUNNEL-20). The lab ends every process with a signal and
  reads its last lines before it says that one is missing.
- Tickets live for 12 or 15 s in the lives that let them grow old. A sixth of that is 2 to 2.5 s, which is
  also how early BREAKER-10 lets a proxy drop its service ticket. So only a life whose service ticket is
  much younger than its TGT shows that a refresh runs beside the traffic.
- `Z` is 5 s by `-password-pause`. The 17 minutes of the product are not waited for.
- Bytes that are missing after a cut prove nothing if the receiver's own TCP may have thrown them away.
  Such a run is undecided. It is a fault if the proxy's TCP had never sent them, or if it reset the
  connection while it still held them.
- An agreement counts as read by the proxy when its socket had nothing left before the abort.
- Not seen: held bytes over TLS, where the kernel's counters include the records; cache mode and steps of
  the clock, which need root; more than one KDC.

## The referee of the contract cases

`lab referee` tests the cases and not a proxy. Each case about a tunnel, a login, the breaker or the octets of a target judges
`cmd/traceref`, which is correct, or correct in another way (`-variant`), or has one planted fault
(`-fault`). A correct proxy must pass every case. A fault must fail the cases that
[`contract/referee.json`](contract/referee.json) names for it, and the other cases need not judge it.

```sh
lab referee                                  # the whole table
lab referee -only no-drain,udp-copy -v       # these faults and variants, and the right verdicts too
lab referee -case 'rule-breaker-*' -json F   # these cases, every verdict as JSON
```

It prints each wrong verdict and a line with the counts.

| Exit | Meaning |
| --- | --- |
| 0 | every verdict is right |
| 1 | a case passed a fault that it has to fail, or failed a correct proxy |
| 2 | the tool failed, or the table does not match the faults and variants of `traceref` |
| 4 | no wrong verdict, but at least one case lacked enough evidence |

The table has 5,908 verdicts on 234 proxies. The reference proxy and its 24 variants each face
214 cases, less four that do not apply to `target-upper`. Another 562 pairs check how the cases judge planted faults. See the
[review of the verdicts](contract/REFEREE.md) for the runs, the limits of the evidence and the
cost of adding more cases.

A new or changed case needs a planted fault that it fails. For a case in this table, add the fault
to `cmd/traceref` and the table first, and see `lab referee` call the old verdict wrong. A freedom that a rule gives becomes a variant.
`TestRefereeTable` holds that every fault has a case or a reason under `not_judged`, and that every case has
a fault.

The table can name any wire case that `lab conform` can run. It includes both JSON
cases for STD-B3.2 and both paced TLS half-close cases. It also has the coded cases for `FEAT-RULE-*` and the older ones for the login, the breaker and their
error bodies. It also checks the certificate name, refusal of TLS 1.1, direct GET failures for DNS
and routing, reuse after a credential refusal and rejection of a negative drain timeout. The [round-two controls](mutants/round2/README.md)
cover changes to declarative cases, forwarding, limits and startup outside the table. For example,
`tunnel-4-fresh-connect-connection` demands a `Via` header that `traceref` does not supply.

## Windows host sampler

On WSL 2 the guest cannot see load on the Windows host. When
`/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe` exists, `bench` starts one
long-lived PowerShell process for the run. It prints one line a second with CPU ticks for all
Windows processes except `vmmem` or `vmmemWSL` and the sampler itself, plus free physical
memory. Summing the other processes one by one avoids the misleading machine-total subtraction.
The sampler also reports its own CPU cost. It starts and works inside the private network
namespace, so no bridge to the outer process is needed.

Windows CPU outside the VM counts as other work and uses the same 1.0 core discard rule as Linux
other processes. A smaller load in the guest, from 0.5 CPU seconds in one run of S1, S2 or S6, repeats that run
alone. `python3 tools/other-load.py` watches for two minutes and names what would do that. Run it before an
acceptance race. Free physical memory below 500 MiB is a report warning only, not a discard. The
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
	Port        string            // the name without @version
	Toolchain   string            // the version of the entry in toolchains.json, if that has several
	CompilerEnv map[string]string // from toolchains.json: for every command that runs the compiler
	Clang  int    // from toolchains.json: the major version of the clang that the port must take, 0 for none
	CC     string // from toolchains.json: its path, if the build names it with --cc
	Check  []Step // named shell commands: format, lint, test
	Native map[string]NativeCheck // catalogue id -> command, and the lines proving its tests ran
}
func LoadContestant(name string) (Contestant, error) // name or name@version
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
// X-Body-SHA256.
// GET http://any/block/N?seed=S returns N bytes of a prepared stream, see internal/bulk. POST to
// /bulk compares the body with such a stream.
// GET http://any/stream/N?seed=S streams N bytes in pieces from the same seed space, so
// slow readers can verify bytes cheaply and the upstream can count blocked writes.
// CONNECT echo:443, bulk:443, sink:443, source:443 select the tunnel behaviour.

// internal/load: open-loop generator. internal/stats: block statistics.
// internal/contract: catalogue and conformance cases. cmd/lab: the command line.
```
