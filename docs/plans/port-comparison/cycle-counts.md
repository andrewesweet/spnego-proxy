# Why Goose leads in small requests: cycles and misses

In the [closing round](results-closing-round.md) Goose leads in S1max and S1, although it runs about as many instructions as Rust when the kernel
is counted too. In these builds it runs 0.3 % more in S1max and S2, and 2.2 % fewer in S1. One guess was that its instructions are cheaper,
because its memory is more compact. This page tests that guess. It is for the final report and **not part of the pool** of the closing round.

The heads are the final ones: Go `cf11a86c`, Rust `b71e1fae`, Blood `d9168012`, Goose `0ea03336`.

## What it shows

**Goose's own instructions take fewer cycles each. For S1max the counts do not support the guess that compact data is the reason.** The largest
difference we see is that Goose waits less often for its next instructions, and misses the L2 cache for code half as often.

| Goose minus Rust, cycles | S1max, a request | S1, a request | S2, a tunnel |
| --- | ---: | ---: | ---: |
| Program | -2,420 (-25.7 %) | -9,880 (-41.9 %) | -65,000 (-27.3 %) |
| Kernel | +1,520 (+2.2 %) | -1,930 (-1.3 %) | -21,600 (-2.6 %) |
| Together | -900 (-1.1 %) | -11,800 (-7.1 %) | -86,600 (-8.1 %) |
| Together, 95 % interval | -1,250 to -550 | -13,200 to -10,400 | -100,400 to -72,900 |

Each column compares 40 pairs of runs, which stood in the same round and the same group of counters.

| Cycles for one instruction, program | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| S1max | 1.72 | 1.33 | 1.32 | 1.11 |
| S1 | 3.07 | 2.77 | 2.35 | 2.08 |
| S2 | 3.77 | 3.51 | 2.40 | 2.32 |

- **The lead is in the program.** The kernel takes about 90 % of the cycles in S1max and costs nearly the same for all four. So a quarter fewer
  cycles in the program give only 1.1 % in total.
- **In S1max and S1 Goose runs fewer instructions in the program, and each takes fewer cycles.** At Rust's cycles for one instruction, the fewer instructions
  make up about two fifths of the gap in S1max and about half in S1. This is arithmetic, not two separate causes. In S2 Goose even runs 10 % more
  instructions in the program than Rust, and still needs 27 % fewer cycles.
- **S1max shows no sign of more compact data in the near caches.** Goose has as many L1 data misses as Rust (279 and 272) and as many data misses
  in L2 (99 and 100).
- **Goose waits less for code.** It misses L2 for code about half as often as Rust: 66 to 124 in S1max, 228 to 440 in S1, 2,650 to 4,960 in S2.
  It loses about 2,000, 9,500 and 71,000 fewer cycles because the processor has no instruction ready. That is as large as most of the gap in
  S1max and as the whole gap in S1 and S2.
- **In S1 and S2 Goose also misses less often for data.** In S1 it has 5 % fewer L1 data misses than Rust and 9 % fewer in L2. In S2 it has 37 %
  and 34 % fewer. How many cycles that saves, the counts do not say.

## What it does not show

- **It does not explain the whole lead on the laptop.** In S1max Goose needs 1.1 % fewer cycles than Rust here, but serves 5 % more requests in
  the race. In S1 the two agree better: 7 % here, 6 % less CPU time in the race.
- **Data is not ruled out in S1max.** Goose has 3.4 fewer last-level misses for a request, in all four runs. At an assumed 200 cycles each, that
  is up to 700 of the 2,420 cycles. The number is small and noisy.
- **No count measures how compact code or data is.** We see only how often the caches miss.
- **The reasons overlap.** The processor can wait for code and for data in the same cycle, and fewer instructions also need less code. So the
  parts do not add up to the gap. The wait for code also holds restarts after a wrong branch and slow decoding.
- **It is a comparison, not an experiment.** We changed nothing in a program to see whether its cycles follow its misses. The counters also do
  not say which code or data misses.

## All counts

"Spread" is the highest minus the lowest run, divided by the mean, for the program where that is largest. Cycles and instructions are means of 40
runs, context switches too, all others of four. A difference smaller than the spread means little.

| S1max, a request | Go | Rust | Blood | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cycles, program | 8,470 | 9,410 | 10,900 | 7,000 | 20 % |
| Instructions, program | 4,940 | 7,080 | 8,240 | 6,320 | 11 % |
| L1 data misses, program | 258 | 272 | 247 | 279 | 8 % |
| Last-level cache misses, program | 3.4 | 5.7 | 10 | 2.3 | 123 % |
| Branch misses, program | 32 | 17 | 29 | 24 | 29 % |
| Data TLB misses, loads, program | 4.1 | 8.3 | 5.9 | 6.0 | 68 % |
| Data TLB misses, stores, program | 1.2 | 0.8 | 0.4 | 1.6 | 57 % |
| Cycles, kernel | 71,300 | 69,400 | 70,700 | 70,900 | 10 % |
| Instructions, kernel | 45,500 | 43,600 | 44,700 | 44,500 | 3 % |
| L1 data misses, kernel | 1,180 | 1,120 | 1,150 | 1,150 | 2 % |
| Last-level cache misses, kernel | 33 | 25 | 32 | 28 | 91 % |
| Branch misses, kernel | 153 | 142 | 145 | 146 | 2 % |
| Data TLB misses, loads, kernel | 115 | 103 | 115 | 106 | 16 % |
| Data TLB misses, stores, kernel | 19 | 17 | 17 | 18 | 7 % |
| Context switches | 0.01 | 0.01 | 0.02 | 0.04 | 380 % |

| S1, a request | Go | Rust | Blood | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cycles, program | 30,100 | 23,500 | 27,400 | 13,700 | 11 % |
| Instructions, program | 9,810 | 8,490 | 11,700 | 6,580 | 10 % |
| L1 data misses, program | 602 | 461 | 523 | 436 | 7 % |
| Last-level cache misses, program | 19 | 42 | 48 | 40 | 54 % |
| Branch misses, program | 66 | 40 | 56 | 37 | 39 % |
| Data TLB misses, loads, program | 23 | 21 | 19 | 14 | 34 % |
| Data TLB misses, stores, program | 3.7 | 3.1 | 2.3 | 4.7 | 159 % |
| Cycles, kernel | 156,000 | 143,000 | 149,000 | 141,000 | 8 % |
| Instructions, kernel | 77,100 | 71,500 | 73,800 | 71,700 | 11 % |
| L1 data misses, kernel | 2,480 | 2,260 | 2,300 | 2,260 | 15 % |
| Last-level cache misses, kernel | 174 | 164 | 160 | 164 | 10 % |
| Branch misses, kernel | 244 | 224 | 227 | 225 | 14 % |
| Data TLB misses, loads, kernel | 245 | 196 | 222 | 179 | 15 % |
| Data TLB misses, stores, kernel | 38 | 29 | 30 | 25 | 9 % |
| Context switches | 1.9 | 1.9 | 1.9 | 2.0 | 23 % |

| S2, a tunnel | Go | Rust | Blood | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cycles, program | 281,000 | 238,000 | 233,000 | 173,000 | 37 % |
| Instructions, program | 74,500 | 67,900 | 97,000 | 74,700 | 2 % |
| L1 data misses, program | 2,800 | 3,120 | 2,310 | 1,980 | 4 % |
| Last-level cache misses, program | 1,100 | 1,100 | 740 | 690 | 11 % |
| Branch misses, program | 860 | 1,560 | 1,120 | 1,250 | 132 % |
| Data TLB misses, loads, program | 214 | 107 | 95 | 84 | 58 % |
| Data TLB misses, stores, program | 31 | 25 | 13 | 29 | 67 % |
| Cycles, kernel | 903,000 | 825,000 | 814,000 | 803,000 | 10 % |
| Instructions, kernel | 427,000 | 365,000 | 363,000 | 360,000 | 3 % |
| L1 data misses, kernel | 11,000 | 9,550 | 9,320 | 9,260 | 3 % |
| Last-level cache misses, kernel | 852 | 760 | 700 | 703 | 17 % |
| Branch misses, kernel | 2,380 | 3,090 | 2,550 | 2,730 | 103 % |
| Data TLB misses, loads, kernel | 1,290 | 1,110 | 1,110 | 996 | 21 % |
| Data TLB misses, stores, kernel | 217 | 181 | 178 | 157 | 11 % |
| Context switches | 9.5 | 5.9 | 6.0 | 6.0 | 8 % |

"L1 data misses" are the lines brought into the L1 data cache, so they include stores and what the processor fetches ahead. Rows with a spread
above 50 % give only the size. Among them are the last-level misses in S1max and the branch misses in S2.

## Where the cycles go

| Program only | Go | Rust | Blood | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, cycles without work | 5,270 | 4,990 | 6,100 | 3,240 | 11 % |
| S1max, of these, a load is open | 3,120 | 3,450 | 3,610 | 2,070 | 10 % |
| S1max, cycles lost waiting for code | 6,290 | 6,260 | 7,870 | 4,230 | 20 % |
| S1max, data misses in L2 | 84 | 100 | 92 | 99 | 15 % |
| S1max, code misses in L2 | 138 | 124 | 132 | 66 | 20 % |
| S1, cycles without work | 22,400 | 17,900 | 19,800 | 9,460 | 9 % |
| S1, of these, a load is open | 10,400 | 10,100 | 10,700 | 5,590 | 8 % |
| S1, cycles lost waiting for code | 25,400 | 19,400 | 22,800 | 9,960 | 7 % |
| S1, data misses in L2 | 284 | 195 | 255 | 177 | 17 % |
| S1, code misses in L2 | 726 | 440 | 623 | 228 | 11 % |
| S2, cycles without work | 229,000 | 188,000 | 178,000 | 128,000 | 19 % |
| S2, of these, a load is open | 95,300 | 71,400 | 64,000 | 45,100 | 17 % |
| S2, cycles lost waiting for code | 240,000 | 203,000 | 190,000 | 131,000 | 29 % |
| S2, data misses in L2 | 1,800 | 1,710 | 1,520 | 1,130 | 7 % |
| S2, code misses in L2 | 5,580 | 4,960 | 5,310 | 2,650 | 8 % |

| Kernel only | Go | Rust | Blood | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, cycles without work | 41,100 | 40,400 | 41,500 | 41,100 | 7 % |
| S1max, of these, a load is open | 20,100 | 19,500 | 19,900 | 19,800 | 5 % |
| S1max, cycles lost waiting for code | 48,100 | 48,200 | 49,200 | 48,400 | 10 % |
| S1max, data misses in L2 | 450 | 430 | 473 | 427 | 5 % |
| S1max, code misses in L2 | 622 | 599 | 569 | 586 | 23 % |
| S1, cycles without work | 106,000 | 98,100 | 102,000 | 96,400 | 8 % |
| S1, of these, a load is open | 53,900 | 50,300 | 51,800 | 49,300 | 7 % |
| S1, cycles lost waiting for code | 105,000 | 99,500 | 104,000 | 97,600 | 4 % |
| S1, data misses in L2 | 1,640 | 1,470 | 1,550 | 1,530 | 19 % |
| S1, code misses in L2 | 3,760 | 3,610 | 3,760 | 3,520 | 10 % |
| S2, cycles without work | 630,000 | 577,000 | 578,000 | 566,000 | 9 % |
| S2, of these, a load is open | 277,000 | 255,000 | 254,000 | 249,000 | 8 % |
| S2, cycles lost waiting for code | 638,000 | 607,000 | 593,000 | 587,000 | 11 % |
| S2, data misses in L2 | 7,570 | 6,990 | 6,990 | 6,780 | 5 % |
| S2, code misses in L2 | 22,600 | 23,500 | 22,600 | 22,300 | 10 % |

"Without work" are cycles in which no operation starts. "A load is open" are those of them during which a load waits for its data, from any
level. "Waiting for code" are the slots that the front of the processor left empty while the rest was ready, divided by the four slots of a
cycle. Besides missing code, they hold the restart after a wrong branch and slow decoding.

## How counted

`perf` counts the proxy between the end of the warm-up and the last answer, for program and kernel apart. We divide by the requests or tunnels
that the upstream saw, as in [the kernel counts](kernel-counts.md).

- **Machine:** Bravo, an i5-3570K with four cores and Linux 7.0.0-44. The proxy has one worker on one core, the load generator the other three.
- **Loads:** S1max with equal heads over 64 connections, S1 at 3,000 requests/s, S2 at 300 tunnels/s. Each ran for two seconds of warm-up and
  then four (S1max) or five seconds.
- **Runs:** four rounds with ten groups of counters on 1 January 2027, 480 measurements in all. The order of the programs rotated. No request
  failed.
- **No counter was multiplexed.** A group holds cycles, instructions and two more events, each for program and kernel. That fits into the
  processor, and every counter ran for the whole time.
- **Builds:** the release commands for x86-64-v2, because this processor has no AVX2. Go, Rust and Goose were built on Bravo. Blood 0.0.28 was
  built on the VPS, because its compiler needs AVX2. The SHA-256 was the same after the copy.

## Limits

- **Another processor than in the races.** It is older, and its caches and its front end differ. The builds differ too. So compare the programs
  with each other, not with the laptop.
- **The clock moved.** It ran at 3.6 GHz in S1max, 3.0 to 3.1 in S1 and 3.2 in S2. Within one load the programs differ by up to 2 %. Cycles still
  count, but a miss in memory costs fewer of them at a slower clock.
- **Blood's build may be a little slower than it could be.** Its compiler says that five functions no longer match the recorded profile.
- **S1max had 97 to 98 % of its core to do,** S1 15 to 18 % and S2 9 to 11 %.
- The network is the loopback of the machine, with its firewall rules, and other services ran on it. The limits of the kernel counts hold here
  too.
