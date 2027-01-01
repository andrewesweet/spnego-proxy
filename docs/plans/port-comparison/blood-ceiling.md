# How fast can this proxy be in Blood?

The rounds before this one asked how far each design could be improved in small steps. This one asks for the best design, and for how well Blood can carry
it. The operator approved it on 1 January 2027. Blood goes first. If it finds a better design, the operator decides whether all four languages build it.
Until then its results stay apart from the [standings](results-closing-round.md), because only Blood had this chance.

## The task

Blood's proxy is not at its ceiling. Goose serves 8 % more small requests and 18 % more under overload, and Blood takes 10 to 15 % more CPU for a tunnel.
Nobody has shown that Goose is at the ceiling either. Find out how fast this proxy can be in Blood, and build it.

**The goal is less work in total for each request, tunnel and GiB.** Work is the CPU time of the whole machine that the proxy causes: in its own code, in
its system calls, and in kernel threads and interrupts that work for it. Moving work from the kernel into the program, or back, is no gain by itself. Neither is
a lower number of system calls or instructions. Earlier rounds halved some of these counts and the clock showed nothing.

Most of the work is in the kernel today: about 85 % of the instructions of a small request and 79 % of those of a tunnel, by the
[counts](counts-before-closing-round.md) and the [kernel counts](kernel-counts.md). So ask of each step why it is done at all, by whom, and how often.
Avoid it, join it with others, or do it where it costs least.

1. **Measure the floor.** Write the smallest relays in Blood that carry the same bytes, without checks, one for each promising way to use the kernel. Each
   load gets a floor: the best of these relays. Report how far the proxy is from it. No number, no theory.
2. **Explore rival designs.** Nothing in the present design is protected: the event loop, the memory layout, the handling of connections and the order of
   the work are all open. You may read the code and the logs of all four ports, and take designs from them. Let several designs compete, each in a
   worktree of its own.
3. **Build the best one to the end.** A redesign may be slower halfway. Judge it when it is complete.
4. **Test the bad conditions too:** slow clients, overload, connections that break at each step, many idle tunnels, and a network with delay.

## What stays fixed

- **What the rules protect.** Each demand of the contract has an objective: what an attacker, a fault or a slow peer must not be able to do. That
  objective holds without exception. The check that reaches it today is not protected. Another one may take its place, or a design in which the
  fault cannot happen. `LOG.md` then says what the objective is, why the new way reaches it, and which test failed when you broke it on purpose.
- **If a case of `conform` tests the mechanism and not the objective,** stop on that demand and report it. Do not bend the proxy or the case.
- The program at the end passes `conform` with one and with two workers, `native`, `live`, and its own tests. Experiments on the way need not.
- Our own code is in Blood only. An exception needs the operator.
- The proxy runs without root and without special rights. An idea that needs them goes into the log with its measured gain, and not into the program.
- Blood stays at 0.0.28. The race machine has Linux 6.6 under WSL.
- No detection of the lab, and nothing that only fits its loads. Workloads that no thread has seen are part of the last judgement.

## Limits for gain and harm

These replace all earlier thresholds for this work. They are wide on purpose.

**While exploring there are none.** Keep what teaches something, and drop what does not.

**First in rank:** throughput, work for each request, tunnel and GiB, and latency (p50 and p99).
**Second in rank:** memory, start-up, size of the program and build time.

| Question | Limit |
| --- | --- |
| How large must a gain be to stay? | Any size, if the 95 % interval excludes 1. Without a proven gain a change stays only if it makes the program simpler |
| How much may a first-rank metric lose? | Up to 10 % in the median, 25 % for a p99, if another one gains more than that. The sum has to be worth it, and `LOG.md` says why |
| How much may memory grow? | Up to 128 MiB at the peak of S6 and 32 MiB in S5, in exchange for a proven gain of the first rank. It must stay bounded for each connection, and must not grow with time or with the number of past connections |
| How much may start-up grow? | Up to 100 ms |
| And a trade beyond these limits? | Hand it in as a variant of its own, with what it gains and costs. The operator decides |

If two designs each win something, hand in both. Do not average them into a compromise.

## Measuring

- **Counts on the VPS** choose between ideas and reject bad ones. Times there are only good for large differences, because equal programs differ
  by 11 to 19 %.
- **Scouting race on the laptop,** 4 blocks: shows effects of about 5 % and more. Ask for one early, also for relays and for programs that do not pass `conform` yet.
- **Judging race on the laptop,** 16 blocks, against the program of the closing round (`d9168012`) and Goose's (`0ea03336`).
- The orchestrator runs the races, and on request the counters for cycles, cache misses and kernel instructions on Bravo. For a race, push the commits,
  name them with the exact build line and the question, and end your turn. You can go on with other work while it runs.

## Branches and records

No pull request for each gain. The work lives on `compete/blood-ceiling`, one commit for each change that stays, and rival designs on
`compete/blood-ceiling-<name>`. There is one pull request into `lab/port-comparison`, at the end. `ports/blood/CEILING.md` holds the current state:

- the floor of each load, and the distance to it
- a table of all ideas, by size of the gain and by risk (high, medium, low), with those that failed and why
- the design, in words that someone could build in another language

## Who does what

GPT-6.3 Astra (high) drives. Claude Opus 5.6 (high) is consultant and reviewer: ask it before choosing a design, and for a review of each design that you
hand in for judging. DeepSeek V4.1 Flash (high) does the legwork: searches, relays, prototypes, tests and counts, many at the same time where the
parts are independent. Eight shared cores set the limit for what runs at once, and counts need a quiet machine.

## The end

At each look the orchestrator sends the distance to the floor and the largest cost that is left. The work ends when every first-rank metric is within 5 % of
its floor, or when two judging races in a row show no proven gain of at least 2 %.
