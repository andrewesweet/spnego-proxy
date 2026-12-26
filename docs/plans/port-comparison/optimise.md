# Optimisation rounds (U8)

Each language thread makes its own proxy faster and leaner. There are three rounds. The rules are the
same for all three threads.

## Budget

- Eight measured ideas per round. An idea counts once its paired run has started, kept or not.
  Unused ideas do not carry over.
- Reading, profiling and design are free, within the round.
- The same helpers as in the baseline units. Opus and Astra now run at high effort in all three threads
  and in their helpers; the baselines were written at medium. Astra reviews once per round, before the
  pull request.

## Rules

1. Profile first. Every idea names the metric it should move and the profile or count that suggests it.
2. One idea per commit. The commit body gives the before, the after and the interval.
3. An idea stays when the target metric's 95 % interval excludes 1 in the right direction, the median
   gain is at least 3 %, and no other metric of the same run is worse by more than 3 % with an interval
   that excludes 1. Otherwise revert it and record it as tried.
4. `lab conform` and `lab native` pass before the round's pull request. The contract is frozen.
5. No weaker validation, no fewer log lines at the default level, and no detection of the lab.
6. `unsafe`, FFI and C are allowed. `LOG.md` counts them after each round.
7. Defaults of the command line stay as they are.
8. The final race also uses workloads that nobody in the threads has seen. A gain that vanishes there is
   reported as tuned to the benchmark.

A thread does not read the other threads' branches, pull requests or logs. The orchestrator publishes
one table of standings after each round.

## Sharing one machine

A build beside somebody's measurement spoils it, and the lab then repeats the block. So everything that
uses more than one core for more than a few seconds runs under the lab's lock:

    flock /tmp/spnego-proxy-lab.lock <build, test or profile command>

`lab bench` takes the lock itself. `lab conform` does too, so inside `flock` set `LAB_NO_LOCK=1`.
Hold the lock for one command at a time and never while thinking. Wait for the lock; do not work around it.

## Measuring an idea

Build the binary before and after the change, then race the two:

    lab bench -c <language> -bins old=/path/a,new=/path/b -blocks 6 \
        -scenarios S1,S1max,S2,S4,S5 -rate-s1 RATE1 -rate-s2 RATE2

- The rates freeze the offered load. The brief gives them.
- Add S3 for large bodies, S6 for slow readers, S7 for overload, S8 for start-up, `-budget 2` for a
  second core and `-rtt 500us` for a network. An idea that aims at one of these must run it.
- The report has the interval of every metric. With 6 blocks the corrected p-value cannot reach
  significance, so rule 3 uses the interval.
- Rows count `tcp_timeouts` and `listen_overflows`. Neither should appear in a healthy run except the
  timeouts of S6.

## At the end of a round

One pull request into `lab/port-comparison` with a table of all ideas, kept and rejected: metric, before,
after, interval. The orchestrator runs the gate, merges, measures all three and posts the standings.
