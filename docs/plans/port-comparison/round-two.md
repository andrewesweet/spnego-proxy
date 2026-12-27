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
3. **Hand over the batch.** Build the reference and every idea with the settings of the contestant file.
   Put them in one directory with `SHA256SUMS` and a table: name, commit, what it is compared with, the
   technique, the metric it should move and by how much, and the counts that suggest it. Shared ideas that you
   want to measure go in the same table, marked as shared. End your turn with the path.
4. **The orchestrator races the batch on the laptop.** Six paired blocks of S1, S1max, S2, S3, S4 and S5 on
   one core, and other scenarios if the table names them. You get every comparison back, unedited. A started
   batch uses up one of the eight for each idea of your own. Fewer than eight may stay for a second and last
   batch.
5. **Combine the ideas that pass** rule 3 of optimise.md, run every check again and open the pull request with the
   table of all ideas and your answer to every shared idea. The combination has not been timed until then.
   The race for the round judges it.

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

- Build and test on the VPS, under the lab's lock. `LAB_NO_LOCK=1` is for one short `lab conform` beside
  other work, not for a full run. The laptop is for timing runs only.
- `lab trace` and the cases judge time. If a run fails only when the machine is busy, repeat it alone
  before you change the port, and report the case.
- Do not read the other threads' branches, pull requests or logs.
