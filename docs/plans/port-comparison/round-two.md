# Round two: meet contract version 2, then optimise

The same text goes to all three language threads. It has two parts. Part A starts now. Part B starts when
the orchestrator says so, for all three at once, because the machine for the races is being chosen.

## Part A: meet contract version 2

Tag `contract/v2` holds the rules, the cases and the tools. Merge the head of `lab/port-comparison` into
your `compete/*` branch first. It holds that tag and this text.
Contract version 1 no longer counts where the two differ.

### What to read

| File | What it gives |
| --- | --- |
| [lab/spec/rules/tunnel.md](../../../lab/spec/rules/tunnel.md), [breaker.md](../../../lab/spec/rules/breaker.md), [http.md](../../../lab/spec/rules/http.md) | The rules. They decide wherever another text says something else |
| [lab/spec/DIFFERENCES.md](../../../lab/spec/DIFFERENCES.md) | What changed from version 1, with the catalogue ids |
| [lab/spec/DECISIONS.md](../../../lab/spec/DECISIONS.md) | The decisions of the product owner, the new flags and their defaults |
| [lab/mutants/trace/PORTS.md](../../../lab/mutants/trace/PORTS.md) | The known faults of your port, each with a case or a scenario that shows it |

The list of faults is a start and not the target. The target is every rule. Several faults have one cause,
so look for the design that satisfies the rules together before you repair them one by one.

### How to check

```sh
cd lab
go run ./cmd/lab conform -c <language>                      # the whole catalogue
go run ./cmd/lab native  -c <language>                      # demands that need tests inside the port
go run ./cmd/lab trace   -c <language> -known none -seed N              # generated tunnel scenarios
go run ./cmd/lab trace   -c <language> -known none -area breaker -seed N
```

`lab trace` records a run and checks it against the rules. `-only K -v` repeats one scenario. Its known
differences excuse faults of version 1. They are not freedoms, so the end result has to pass
with `-known none`.

### When part A is done

1. `lab conform` passes every wire demand, P1 and P2 included, and `lab native` passes every native one. A
   verdict NOT-MEASURED is repeated, and explained if it stays.
2. `lab trace` with no known difference accepts both areas on seeds 1, 2 and 3, and on two seeds of your own.
   The orchestrator checks with seeds that you have not seen.
3. The documentation of your port gives the flags, defaults and limits that the rules ask a README to name.
4. The port has tests of its own for the new behaviour. They do not call the lab.
5. No fewer log lines at the default level, no weaker validation, and no detection of the lab.

Open one pull request into `lab/port-comparison`. Opus reviews it once before that. The description says
what each group of rules cost in changed lines and time, any `unsafe`, FFI or C that you added, and what the
language or its libraries made easy or hard. Record the same in `LOG.md`.

### If a rule or a case is wrong

You may be right against the lab. Stop on that demand, write down the text of the rule, what you observed
and why the two do not fit, and tell the orchestrator. Do not bend the port to a case that contradicts its
rule. A correction gets a new contract version and goes to all three threads.

### What part A is not

- No new performance idea, and no race. A change that a rule forces may cost speed. That is no fault.
- Choose the design with speed in mind all the same. Where two designs meet the rules, `LOG.md` says why you
  took yours.
- BREAKER-13 row 2 on macOS waits for a trial there. Row 6 is right until then.

The binary at the end of part A is the reference for part B, so the cost of the new rules is measured by
itself and does not hide a gain or a loss of an idea.

## Part B: optimise

The rules of [optimise.md](optimise.md) hold: eight measured ideas, one pull request, a gate and a race.
The shared list is [ideas-round-one.md](ideas-round-one.md). Only the way of measuring is new, because
timing on the VPS is not steady enough: identical binaries differed by 11 to 19 % in S1max there, against
1 to 2 % between runs on the laptop.

1. **Profile and choose, on the VPS.** Counts are steady there: instructions, system calls, allocations,
   memory with open tunnels. Use them to choose ideas and to reject bad ones for free. A time from the VPS
   is no evidence.
2. **Prepare one batch.** One commit per idea, each on top of the reference commit. An idea that needs
   another one stands on top of it. Every idea passes the port's own tests and `lab conform`.
3. **Hand over the batch.** Push every idea as a branch `compete/<language>-r2-<name>`, and end your turn
   with a table: name, commit, what it is compared with, the technique, the metric it should move and by how
   much, and the counts that suggest it. Shared ideas that you want to measure go in the same table, marked as
   shared. The orchestrator builds the reference and every idea on the laptop from these commits, with one
   toolchain and the settings of the contestant file. A binary from the VPS may need other system libraries.
4. **The orchestrator races the batch on the laptop.** Six paired blocks of S1, S1max, S2, S3, S4 and S5 on
   one core, and other scenarios if the table names them. You get every comparison back, unedited. A started
   batch uses up one of the eight for each idea of your own. Fewer than eight may stay for a second and last
   batch.
5. **Combine the ideas that pass** rule 3 of optimise.md, run every check again and open the pull request with the
   table of all ideas and your answer to every shared idea. The combination has not been timed until then.
   The race for the round judges it.

### State at the start, 28 December 2026

All three proxies meet contract v2.3.6. The references are Go `2c84a63`, Rust `2701969` and Blood `3df07db`.
Merge the head of `lab/port-comparison` first: it holds all three, the newest lab and this text.

- **S3 and S4 are at version 2.** The old load generator worked at 88 to 97 % of its CPUs and hid differences
  between proxies. The new one stays at or below 68 %, and the proxy uses 98 to 99 % of its
  core. S3 and S4 figures from round one cannot be compared with new ones.
- **First figures of the references** on the laptop, one core, medians of three runs, not a race. Go is
  `aaf3116` here, before its last repair of the breaker:

  | Metric | Go | Rust | Blood |
  | --- | ---: | ---: | ---: |
  | S3 CPU, s/GiB, download | 0.090 to 0.094 | 0.129 to 0.130 | 0.129 to 0.130 |
  | S3 CPU, s/GiB, upload | 0.093 | 0.132 to 0.133 | 0.134 to 0.142 |
  | S4 CPU, s/GiB | 0.081 | 0.117 | 0.110 |
  | S4 throughput, GiB/s | 12.05 | 8.46 | 8.98 |
  | S1max, requests/s | 103,000 | 103,000 | 125,000 |

- **What the rules of part A cost.** The references against the end of round one, six paired blocks on the laptop,
  one core, new over old with the 95 % interval. Six rows were repeated because something else ran:

  | Metric | Go | Rust | Blood |
  | --- | --- | --- | --- |
  | Memory with 1,600 tunnels | 1.311 [1.281, 1.343] | 1.414 [1.403, 1.422] | 1.025 [1.008, 1.032] |
  | The same in MiB | 23.1 to 30.2 | 8.1 to 11.5 | 4.3 to 4.4 |
  | S2 CPU for each tunnel | 1.216 [1.154, 1.291] | 1.103 [1.064, 1.149] | 1.100 [1.040, 1.112] |
  | S1max requests/s | 0.974 [0.960, 1.007] | 0.954 [0.952, 0.968] | 0.975 [0.954, 1.003] |
  | S3 CPU, download | 1.050 [1.012, 1.145] | 1.005 [0.997, 1.019] | 1.043 [1.033, 1.064] |
  | S3 CPU, upload | 1.011 [0.962, 1.077] | 1.014 [1.001, 1.028] | 1.009 [0.965, 1.022] |
  | S4 CPU | 1.005 [0.971, 1.056] | 1.009 [1.004, 1.012] | 0.995 [0.950, 1.038] |

  No p99 comparison of S1 or S2 was conclusive. Six blocks are too few for one.

- **Compiler versions stay frozen**, as the plan says: Go 1.27.5, Rust 1.101.0, Blood 0.0.23. Blood 0.0.25 is now the
  default on the VPS and refuses a package that names 0.0.23. `~/.local/share/spnego-lab/env` sets
  `BLOOD_TOOLCHAIN=0.0.23` there, so load that file before any Blood command.
- **Blood measures B4 and B7 again**, the two ideas of round one that failed on a p99 that may have been noise:
  the event loop with the fewest connections, and the token made in the event loop. They count as shared ideas
  and need no profile.

The reference is the merged commit that passes the newest contract. Name the headline metrics of the round
in the pull request, before the race.

## Who does the work

The lead model changed twice, each time in all three threads together and because of account usage, not
the quality of the work.

| Work | Lead | Review |
| --- | --- | --- |
| Baselines and round one | Claude Opus 5.6 | GPT-6.3 Astra |
| Part A, up to contract v2.3.4 | GPT-6.3 Astra | Claude Opus 5.6 |
| Contract v2.3.5 and part B | Claude Opus 5.6 | GPT-6.3 Astra |

- Opus leads each thread at high effort.
- DeepSeek V4.1 Flash does the legwork: reading logs, tests from a list, repetitive edits. The lead checks
  what it returns.
- Astra gives one review, at high effort, before the pull request. It gets no other task.
- At most two helpers run at the same time.

The published report has to say that the results come from a mix of models, and which model led which part.

## Machines

- Build and test on the VPS. The laptop is for timing runs only.
- `lab conform`, `lab native` and `lab trace` mostly wait: one run keeps less than one of the eight cores busy. So each
  thread may run one of them at a time on the VPS without the lock, with `LAB_NO_LOCK=1`. A pass counts. A failure or a verdict
  NOT-MEASURED does not count until the same case has failed again alone, under the lock.
- Builds, `lab check`, fuzzing, load and profiles take the lock, because they use many cores and spoil the runs
  of others. Instruction and system call counts at a fixed load of one core or less need no lock.
- `lab trace` and the cases judge time. If a run fails only when the machine is busy, repeat it alone
  before you change the port, and report the case.
- Do not read the other threads' branches, pull requests or logs.
