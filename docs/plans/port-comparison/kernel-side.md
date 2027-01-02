# Where Blood's requests spend their time outside the program

The search for [Blood's ceiling](blood-ceiling.md) found that a third of the program's instructions can go and the laptop gains only some percent. A plain relay with
more instructions gains more, most of all with 512 connections. This page looks at the kernel's side of six programs, with the method of the
[cycle counts](cycle-counts.md), on Bravo.

A later count asks [how far a tunnel is from the kernel's minimum](#how-far-is-a-tunnel-from-the-kernels-minimum). It uses other programs.

| Program | What it is | Revision |
| --- | --- | --- |
| Blood | the final proxy of the closing round | `d9168012` |
| `hot` | a prototype with a short path for the common request | `195c7c34` |
| `whole` | `hot` and later steps, built with `--lto full` | `02594962` |
| `splice` | a plain relay in Blood without the checks of the proxy, built without a profile | `5f099f8b` |
| `trained` | `splice`, later, with `--lto full` and a profile | `2e041876` |
| Goose | the final proxy of the closing round | `0ea03336` |

## What makes Blood and `hot` dearer than `splice` with 512 connections?

**They enter the kernel a fifth time for each request, to check that the upstream connection is still open, and they miss the last-level cache more often.** The
check is the only system call that differs. It costs 1,600 to 2,300 kernel cycles for a request, which is over 40 % of the kernel's extra cost in both. Most of the rest is in
receiving, where `splice` makes the same calls. Blood's own program costs 5,500 cycles more on top.

**But this does not explain the gap on the laptop.** With 512 connections `splice` gains 30 % there and `hot` 8 %. On Bravo `splice` needs only 2.3 % fewer cycles than `hot`.

| Cycles for a request, compared with `splice` | Program | Kernel | Together, with 95 % interval |
| --- | ---: | ---: | ---: |
| Blood, 16 connections | +2,140 | +1,120 | +3,250 (2,360 to 4,150), +4.2 % |
| `hot`, 16 connections | -3,020 | +3,360 | +335 (-61 to 730), +0.4 % |
| Goose, 16 connections | -2,080 | +761 | -1,320 (-1,680 to -955), -1.7 % |
| Blood, 512 connections | +5,550 | +4,920 | +10,500 (10,100 to 10,900), +12.1 % |
| `hot`, 512 connections | -1,870 | +3,870 | +2,000 (1,570 to 2,430), +2.3 % |
| Goose, 512 connections | -72 | -557 | -630 (-891 to -368), -0.7 % |

Each row compares 28 pairs of runs of the same round and the same group of counters.

In the other loads, with 21 pairs each, compared with `splice`:

- **S1 at 3,000 requests/s:** Blood needs 7,720 cycles more for a request (+4.6 %) and Goose 13,900 fewer. For `hot` there is no proven difference.
- **S2max:** Blood needs 98,400 cycles more for a tunnel (+19.6 %) and `hot` 99,700. In Blood half of that is in the kernel. Goose needs 55,800 more.

This page is not part of the pool of the closing round.

## The system calls

S1max, calls for each request. `strace` saw one second of load. It slows the programs to about 5,000 requests/s, so only the counts are used from it, no times.

| | Blood | `hot`, `whole` | `splice`, `trained` | Goose |
| --- | ---: | ---: | ---: | ---: |
| Receive | 2 | 2 | 2 | 2 |
| Send | 2 | 2 | 2 | 2 |
| **Check of the upstream connection** | **1** | **1** | **0** | **0** |
| Wait for events, 16 connections | 0.13 | 0.13 | 0.13 | 0.13 |
| Wait for events, 512 connections | 0.004 | 0.005 | 0.005 | 0.016 |
| Most events from one wait | 512 | 512 | 512 | 128 |
| Median events from one wait, 16 and 512 connections | 16, 512 | 16, 512 | 16, 512 | 16, 128 |

One request on one connection, in order. C is the client's connection, U the one to the upstream:

| Step | Blood | `hot` | `splice` | Goose |
| --- | --- | --- | --- | --- |
| 1 | `recvfrom(C, 16384, MSG_DONTWAIT)` = 161 | `read(C, 16384)` = 161 | `recvfrom(C, 16384, MSG_DONTWAIT)` = 161 | `recvfrom(C, 16384, 0)` = 161 |
| 2 | **`recvfrom(U, 1, MSG_PEEK\|MSG_DONTWAIT)` = EAGAIN** | **`poll(U, POLLIN\|POLLPRI\|POLLRDHUP, 0)` = 0** | | |
| 3 | `sendto(U, 193, MSG_DONTWAIT\|MSG_NOSIGNAL)` | `sendto(U, 193, 0)` | `sendto(U, 193, 0)` | `sendto(U, 193, MSG_NOSIGNAL)` |
| 4 | `recvfrom(U, 16384, MSG_DONTWAIT)` = 1186 | `read(U, 16384)` = 1186 | `recvfrom(U, 16384, MSG_DONTWAIT)` = 1186 | `recvfrom(U, 16384, 0)` = 1186 |
| 5 | `sendto(C, 1255, MSG_DONTWAIT\|MSG_NOSIGNAL)` | `sendto(C, 1255, 0)` | `sendto(C, 1255, 0)` | `sendto(C, 1255, MSG_NOSIGNAL)` |

| Options | Blood, `hot`, `whole` | `splice`, `trained` | Goose |
| --- | --- | --- | --- |
| `TCP_NODELAY` | both sides | both sides | both sides |
| `SO_KEEPALIVE`, `TCP_KEEPIDLE` 30, `TCP_KEEPINTVL` 30 | both sides | **none** | both sides |
| `TCP_QUICKACK` 0 | before connecting to the upstream | the same | none |
| `epoll` events | `EPOLLIN`, `EPOLLRDHUP`. The upstream side starts with `EPOLLOUT` and is changed once | `EPOLLIN`, `EPOLLRDHUP` | `EPOLLIN`, `EPOLLOUT`, `EPOLLPRI`, `EPOLLRDHUP`, edge-triggered |

At 3,000 requests/s each request needs two waits, so Blood makes 7 calls, `hot` 6.7, `whole` 7, and the others 6. A tunnel in S2max takes 31.4 calls in Blood and `hot`, 31.2 in `whole`, 24.2 in
`splice` and 25.0 in Goose. The seven calls more than in `splice` are three `setsockopt`, two `epoll_ctl` and two `rt_sigprocmask`. One more writes the log, where
`splice` has one to leave `epoll`.

## Where the kernel spends it

`perf record` of kernel cycles, sorted by the system call that the program was in. Thousand cycles for a request, mean of two runs:

| S1max, 512 connections | Blood | `hot` | `whole` | `splice` | `trained` | Goose |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Send | 63.4 | 62.4 | 61.9 | 63.5 | 62.9 | 63.4 |
| Receive, with Blood's check | 17.2 | 15.4 | 15.3 | 10.5 | 9.6 | 9.8 |
| `poll` | 0 | 3.5 | 3.4 | 0 | 0 | 0 |
| Wait for events | 4.4 | 4.3 | 4.3 | 4.6 | 6.1 | 3.9 |
| Together | 85.1 | 85.8 | 85.0 | 78.7 | 78.6 | 77.1 |

- **Sending is 73 to 82 % of the kernel's work and the same for all.** On the loopback it also holds the work of the receiving side.
- **The difference is in receiving and in the check.**
- **No names of kernel functions.** Bravo hides their addresses from normal users (`kernel.kptr_restrict` is 1), and so does the VPS. With that setting at 0 the same recording would name them.

## Tests of single causes

A small library, loaded before the program, changed one thing and left the program as it was. Cycles for a request with 512 connections, each with 95 % interval over eight pairs of runs:

| Change | Program | Kernel | Together |
| --- | ---: | ---: | ---: |
| Blood without its check | -228 (-417 to -40) | -2,350 (-3,030 to -1,660) | -2,570 (-3,420 to -1,730), -2.6 % |
| `hot` without its check | +474 (-19 to 967) | -1,640 (-2,680 to -599) | -1,170 (-1,800 to -534), -1.3 % |
| `splice` with the `poll` of `hot` | -609 (-815 to -404) | +1,550 (-215 to 3,310) | +936 (-924 to 2,800), +1.1 % |
| Blood also without keep-alive | +20 (-109 to 148) | -169 (-853 to 516) | -149 (-952 to 654), -0.2 % |
| `hot` also without keep-alive | +190 (-165 to 545) | -213 (-698 to 273) | -23 (-427 to 382), 0.0 % |

With 16 connections none of these changes has a proven effect on all cycles together.

**The cache.** With 16 connections there are almost no misses in the last level. With 512 the kernel misses it 317 times for a request in Blood, 302 in `hot` and about 210 in `splice`, `trained` and Goose.

| Six short runs, 512 connections, last-level misses for a request | Blood | `hot` | `hot` without its check | `splice` | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| Kernel, median | 319 | 260 | 231 | 210 | 210 |
| Kernel, lowest to highest run | 309 to 324 | 229 to 279 | 222 to 318 | 209 to 222 | 205 to 213 |
| Program, median | 67 | 36 | 35 | 8 | 37 |

The check may cause part of the extra misses in `hot`, but two of the six runs without it were as high as those with it. So this is not proven. We did not find the source of the other misses, nor of
Blood's. Two guesses failed, each in one run:

- **Larger state for each connection does not do it.** `splice` that writes 30 more cache lines for a request misses 38 times in the program, as `hot` does, and still 210 times in the kernel.
- **Neither do large batches.** With at most 64 events from one wait `hot` and Blood are not cheaper.

All programs read into one shared buffer, serve the connections in the same order and keep one upstream connection for each client.

## What it does not show

- **The laptop's gap.** Something there makes the four-call programs gain more: `splice` 30 % and Goose 19 % with 512 connections, against 8 % for `hot`. The laptop runs Linux 6.6 in a virtual machine on another
  processor. A call into the kernel may cost more there. That is a guess. The same library on the laptop would test it.
- **The VPS could not help.** It is a virtual machine too, but pairs of runs there differ by 20 to 30 % both ways.
- **The check has a reason.** It keeps a request from going to a connection that the upstream has closed. What may take its place is a question for the contract, not for this page.
- The limits of the [cycle counts](cycle-counts.md) hold here too: an older processor, builds for x86-64-v2, and a loopback with firewall rules.

## All counts

Means of the runs, for each request or tunnel. "Spread" is the highest minus the lowest run, divided by the mean, for the program where that is largest. A difference smaller than the spread means
little, except in the paired comparisons above.

| S1max, 16 connections, a request | Blood | `hot` | `whole` | `splice` | `trained` | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycles, together | 81,500 | 78,600 | 78,200 | 78,200 | 77,100 | 76,900 | 9 % |
| Cycles, program | 11,100 | 5,970 | 5,100 | 8,990 | 5,810 | 6,910 | 16 % |
| Instructions, program | 8,770 | 4,260 | 3,920 | 6,520 | 5,710 | 6,390 | 13 % |
| Code misses in L2, program | 155 | 93.9 | 44.4 | 142 | 54.6 | 63.9 | 25 % |
| Data misses in L2, program | 98.9 | 67.8 | 65.4 | 39.3 | 32.0 | 90.2 | 24 % |
| Last-level cache misses, program | 0.293 | 0.491 | 0.195 | 0.176 | 0.143 | 0.245 | 206 % |
| Cycles lost waiting for code, program | 8,090 | 4,170 | 3,340 | 6,870 | 3,850 | 4,320 | 10 % |
| Cycles without work, program | 5,980 | 3,430 | 2,780 | 5,220 | 2,870 | 3,100 | 21 % |
| Of these, a load is open, program | 3,190 | 2,000 | 1,670 | 2,470 | 1,690 | 1,940 | 13 % |
| Data TLB misses, loads, program | 1.99 | 1.76 | 2.17 | 1.44 | 0.635 | 4.99 | 152 % |
| Cycles, kernel | 70,400 | 72,600 | 73,100 | 69,200 | 71,300 | 70,000 | 9 % |
| Instructions, kernel | 44,800 | 45,900 | 46,300 | 44,200 | 45,400 | 44,500 | 3 % |
| Code misses in L2, kernel | 666 | 678 | 628 | 579 | 603 | 624 | 26 % |
| Data misses in L2, kernel | 436 | 411 | 407 | 392 | 393 | 415 | 7 % |
| Last-level cache misses, kernel | 8.50 | 8.32 | 6.23 | 7.22 | 7.61 | 6.75 | 92 % |
| Cycles lost waiting for code, kernel | 48,100 | 49,800 | 50,400 | 48,300 | 49,500 | 48,500 | 3 % |
| Cycles without work, kernel | 41,200 | 42,200 | 42,500 | 39,900 | 42,100 | 39,900 | 9 % |
| Of these, a load is open, kernel | 18,700 | 19,000 | 19,100 | 18,300 | 19,400 | 18,500 | 9 % |
| Data TLB misses, loads, kernel | 105 | 109 | 111 | 98.4 | 102 | 98.4 | 16 % |

| S1max, 512 connections, a request | Blood | `hot` | `whole` | `splice` | `trained` | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycles, together | 97,200 | 88,800 | 88,500 | 86,800 | 85,800 | 86,100 | 5 % |
| Cycles, program | 13,900 | 6,520 | 6,290 | 8,390 | 6,050 | 8,310 | 14 % |
| Instructions, program | 8,140 | 2,810 | 2,670 | 5,940 | 5,420 | 6,130 | 20 % |
| Code misses in L2, program | 108 | 55.8 | 32.9 | 136 | 52.1 | 62.0 | 47 % |
| Data misses in L2, program | 100 | 65.8 | 62.6 | 45.0 | 43.4 | 101 | 31 % |
| Last-level cache misses, program | 66.7 | 37.2 | 35.9 | 7.98 | 7.70 | 39.1 | 8 % |
| Cycles lost waiting for code, program | 5,680 | 2,310 | 2,030 | 5,950 | 3,490 | 3,840 | 35 % |
| Cycles without work, program | 9,160 | 4,890 | 4,700 | 5,020 | 3,090 | 4,740 | 10 % |
| Of these, a load is open, program | 7,510 | 4,360 | 4,210 | 2,790 | 2,200 | 3,700 | 8 % |
| Data TLB misses, loads, program | 13.5 | 9.36 | 10.2 | 1.87 | 1.52 | 8.95 | 63 % |
| Cycles, kernel | 83,300 | 82,300 | 82,200 | 78,400 | 79,800 | 77,800 | 5 % |
| Instructions, kernel | 44,900 | 45,600 | 45,700 | 44,600 | 45,600 | 44,300 | 2 % |
| Code misses in L2, kernel | 498 | 501 | 468 | 562 | 565 | 542 | 24 % |
| Data misses in L2, kernel | 481 | 471 | 462 | 461 | 465 | 443 | 3 % |
| Last-level cache misses, kernel | 317 | 302 | 245 | 210 | 207 | 211 | 23 % |
| Cycles lost waiting for code, kernel | 48,000 | 46,400 | 46,800 | 47,900 | 48,300 | 47,500 | 6 % |
| Cycles without work, kernel | 54,100 | 52,600 | 52,300 | 49,400 | 50,200 | 48,800 | 6 % |
| Of these, a load is open, kernel | 35,200 | 33,700 | 33,200 | 29,800 | 30,300 | 29,700 | 12 % |
| Data TLB misses, loads, kernel | 127 | 128 | 134 | 118 | 122 | 117 | 12 % |

| S1 at 3,000 requests/s, a request | Blood | `hot` | `whole` | `splice` | `trained` | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycles, together | 177,000 | 169,000 | 163,000 | 169,000 | 154,000 | 155,000 | 8 % |
| Cycles, program | 27,300 | 16,900 | 13,100 | 22,700 | 10,600 | 13,700 | 10 % |
| Instructions, program | 11,800 | 6,050 | 4,960 | 8,030 | 6,050 | 6,590 | 9 % |
| Code misses in L2, program | 602 | 375 | 221 | 646 | 203 | 231 | 7 % |
| Data misses in L2, program | 262 | 205 | 191 | 174 | 147 | 176 | 21 % |
| Last-level cache misses, program | 48.4 | 32.9 | 34.6 | 5.88 | 6.10 | 35.1 | 50 % |
| Cycles lost waiting for code, program | 22,400 | 13,500 | 9,970 | 19,900 | 8,480 | 10,000 | 10 % |
| Cycles without work, program | 19,900 | 13,300 | 10,000 | 17,700 | 7,020 | 9,500 | 6 % |
| Of these, a load is open, program | 10,800 | 7,680 | 6,400 | 6,240 | 3,590 | 5,610 | 9 % |
| Data TLB misses, loads, program | 17.7 | 16.0 | 13.5 | 18.0 | 9.64 | 16.8 | 46 % |
| Cycles, kernel | 150,000 | 152,000 | 150,000 | 146,000 | 143,000 | 142,000 | 8 % |
| Instructions, kernel | 74,400 | 75,100 | 74,000 | 72,900 | 72,500 | 71,800 | 12 % |
| Code misses in L2, kernel | 3,780 | 3,780 | 3,680 | 3,660 | 3,430 | 3,550 | 8 % |
| Data misses in L2, kernel | 1,500 | 1,490 | 1,400 | 1,530 | 1,490 | 1,530 | 13 % |
| Last-level cache misses, kernel | 168 | 180 | 186 | 161 | 173 | 170 | 12 % |
| Cycles lost waiting for code, kernel | 103,000 | 102,000 | 103,000 | 101,000 | 99,500 | 97,300 | 6 % |
| Cycles without work, kernel | 103,000 | 105,000 | 103,000 | 99,800 | 98,500 | 96,800 | 3 % |
| Of these, a load is open, kernel | 52,400 | 54,400 | 53,500 | 51,100 | 50,400 | 50,100 | 3 % |
| Data TLB misses, loads, kernel | 221 | 217 | 226 | 213 | 189 | 205 | 21 % |

| S2max, a tunnel | Blood | `hot` | `whole` | `splice` | `trained` | Goose | Spread |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycles, together | 599,000 | 600,000 | 564,000 | 501,000 | 486,000 | 557,000 | 10 % |
| Cycles, program | 98,200 | 99,300 | 78,100 | 50,500 | 38,300 | 76,400 | 17 % |
| Instructions, program | 80,600 | 81,700 | 66,400 | 43,300 | 38,000 | 71,500 | 5 % |
| Code misses in L2, program | 1,960 | 2,070 | 1,600 | 1,120 | 686 | 1,450 | 4 % |
| Data misses in L2, program | 835 | 883 | 802 | 472 | 461 | 718 | 4 % |
| Last-level cache misses, program | 23.5 | 17.0 | 12.7 | 3.89 | 5.22 | 6.89 | 143 % |
| Cycles lost waiting for code, program | 72,400 | 72,400 | 56,100 | 34,700 | 25,900 | 47,400 | 16 % |
| Cycles without work, program | 55,000 | 55,900 | 43,800 | 29,300 | 19,600 | 38,700 | 6 % |
| Of these, a load is open, program | 24,100 | 24,800 | 20,900 | 12,700 | 10,300 | 17,200 | 5 % |
| Data TLB misses, loads, program | 45.7 | 45.5 | 41.8 | 29.3 | 24.3 | 35.3 | 30 % |
| Cycles, kernel | 501,000 | 501,000 | 486,000 | 450,000 | 448,000 | 480,000 | 9 % |
| Instructions, kernel | 276,000 | 276,000 | 275,000 | 265,000 | 266,000 | 277,000 | 5 % |
| Code misses in L2, kernel | 8,820 | 8,920 | 8,320 | 7,130 | 6,910 | 7,820 | 6 % |
| Data misses in L2, kernel | 3,450 | 3,420 | 3,240 | 2,850 | 2,780 | 3,080 | 5 % |
| Last-level cache misses, kernel | 345 | 327 | 308 | 304 | 324 | 307 | 27 % |
| Cycles lost waiting for code, kernel | 348,000 | 346,000 | 335,000 | 309,000 | 315,000 | 332,000 | 6 % |
| Cycles without work, kernel | 321,000 | 320,000 | 309,000 | 282,000 | 278,000 | 306,000 | 3 % |
| Of these, a load is open, kernel | 154,000 | 153,000 | 147,000 | 136,000 | 135,000 | 148,000 | 5 % |
| Data TLB misses, loads, kernel | 756 | 730 | 715 | 624 | 613 | 666 | 10 % |

## How counted

- **Machine and method** as in the [cycle counts](cycle-counts.md): an i5-3570K with Linux 7.0.0-44, one worker on one core, generator and upstream on the other three, `perf` between the end
  of the warm-up and the last answer, and no counter multiplexed.
- **Runs** on 1 January 2027. Seven groups of counters, four rounds for S1max and three for S1 and S2max, 588 measurements, and 128 for the tests of single causes. The order of the programs rotated. No
  request failed. Cycles and instructions are in every group, so their means are of 28 or 21 runs.
- **Loads:** S1max for four seconds with equal heads and bodies of 1 KiB, S1 at 3,000 requests/s for five, S2max with 64 clients for four.
- **The proxy's core was the limit** in S1max and S2max: in most runs it was 98 to 99 % busy. In some the generator was disturbed and it had less to do. The cycles for a request change little by that.
- **Builds** with Blood 0.0.28, `BLOOD_CC=clang-20` and `BLOOD_CPU=x86-64-v2`, on the VPS, because the compiler needs AVX2. All but `splice` used their profile. The compiler called four or five functions of it stale.
  Goose was built on Bravo.
- **Recording disturbs.** `perf record` raises the misses in the last level, so the page takes only cycles from it.

## How far is a tunnel from the kernel's minimum?

**Blood's combined proxy, `blend2`, needs 26 to 29 % more cycles than the smallest tunnel that could be measured.** About 79 % of its cycles are that minimum. A program that
adds nothing to the minimum would open at most about 1.27 times as many tunnels/s on Bravo. A bit more than half of what is left is in the program, the rest in the kernel.

| Program | What it is |
| --- | --- |
| `closing` | Blood's final proxy of the closing round |
| `greedy`, `spring`, `blend2` | later prototypes of Blood. `blend2` combines the steps |
| Go | the proxy at `cf11a86c`, built with `CGO_ENABLED=0 GOAMD64=v2 go build -trimpath -ldflags '-s -w'` |
| `splice` | the plain relay in Blood from above |
| `floor` | a bare relay in C, made for this count. It is no proxy and checks nothing. It carries a tunnel in 18 system calls |
| `floor+` | `floor` with `TCP_QUICKACK` 0 on the upstream connection, as Blood sets it |

A tunnel in `floor`: accept, receive the head, open a socket, connect, send the `CONNECT` with a token, two `epoll_ctl`, receive and send the 200, receive and send twice, receive the end, `shutdown`, receive
the end, close twice.

This section is not part of the pool of the closing round either.

### The counts of a tunnel

S2max, 64 clients, one core.

| | `blend2` | `spring` | `greedy` | `closing` | Go | `splice` | `floor` | `floor+` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cycles, together | 538,600 | 548,900 | 583,300 | 596,000 | 547,100 | 502,500 | 426,500 | 424,500 |
| Cycles, program | 68,100 | 69,400 | 90,900 | 97,800 | 68,800 | 50,900 | 5,420 | 5,620 |
| Cycles, kernel | 470,400 | 479,500 | 492,400 | 498,200 | 478,200 | 451,600 | 421,100 | 418,900 |
| Instructions, program | 59,800 | 59,900 | 79,500 | 80,600 | 48,300 | 43,300 | 1,170 | 1,190 |
| Instructions, kernel | 271,300 | 270,700 | 274,300 | 274,500 | 274,200 | 264,800 | 265,400 | 255,200 |
| Code misses in L2, program | 1,265 | 1,233 | 1,649 | 1,963 | 1,131 | 1,122 | 137 | 126 |
| Code misses in L2, kernel | 6,789 | 6,848 | 7,320 | 8,854 | 6,602 | 7,242 | 4,954 | 5,148 |
| Data misses in L2, program | 670 | 668 | 803 | 847 | 531 | 496 | 56 | not counted |
| Data misses in L2, kernel | 2,952 | 2,947 | 3,257 | 3,434 | 2,856 | 2,919 | 2,376 | not counted |
| Cycles lost waiting for code, program | 46,600 | 47,500 | 62,300 | 70,600 | 47,200 | 34,800 | 4,050 | 4,230 |
| Cycles lost waiting for code, kernel | 307,200 | 314,200 | 318,200 | 342,200 | 308,000 | 311,400 | 274,800 | 272,200 |
| System calls | 26.7 | 26.5 | 30.6 | 31.5 | 34.1 | 24.3 | 17.9 | 19, by design |
| Context switches | 0.04 | 0.07 | 0.05 | 0.02 | 0.09 | 0.04 | 0.08 | 0.12 |
| TCP segments, of these pure ACKs | 20, 4 | 20, 4 | 20, 4 | 20, 4 | 20, 4 | 20, 4 | 22, 5 | 20, 4 |

| Difference in cycles, paired runs | Mean | 95 % interval |
| --- | ---: | ---: |
| `blend2` - `floor` | +111,100 | 105,400 to 116,900 |
| `blend2` - `floor+` | +123,300 | 110,700 to 135,800 |
| `blend2` - `splice` | +34,900 | 31,900 to 37,800 |
| `blend2` - Go | -7,400 | -13,500 to -1,300 |
| `blend2` - `closing` | -56,900 | -66,200 to -47,500 |

`floor+` was compared in a series of its own, where `blend2` needed 547,800 cycles. So its difference is not the difference of the two columns.

### Where the cycles go

In order of size for `blend2`, in thousand cycles for a tunnel. These are from recordings, which make a tunnel of `blend2` about 3 % dearer.

| | `blend2` | `splice` | `floor+` | `blend2` - `floor+` |
| --- | ---: | ---: | ---: | ---: |
| Send | 168 | 164 | 153 | +15 |
| Close | 94 | 84 | 93 | +1 |
| Connect | 84 | 84 | 80 | +4 |
| **The program** | **70** | **51** | **6** | **+64** |
| Receive | 32 | 27 | 29 | +4 |
| Shutdown | 31 | 31 | 31 | 0 |
| Open a socket | 17 | 16 | 13 | +4 |
| Socket options | 14 | 6 | 4 | +11 |
| `epoll_ctl` | 14 | 18 | 11 | +3 |
| Wait for events, random numbers | 14 | 12 | 6 | +8 |
| Accept | 12 | 14 | 10 | +2 |
| Poll | 3 | 0 | 0 | +3 |

- **The program:** 42,000 cycles are in Blood's own code, 13,500 in the Kerberos library and 12,000 in libc. Two thirds of the program's cycles are lost waiting for code. The
  Kerberos library makes the token, which `floor` leaves out and a real proxy needs.
- **Calls that the minimum does not make:** four more socket options, two calls for random numbers and one `poll`, which checks the upstream connection before its use.
- **Send, connect and receive** make the same calls in both, yet cost 23,000 cycles more in `blend2`. Colder caches are a likely cause. These counts do not prove it.
- **Bravo's own part:** 77,000 cycles of a tunnel of `blend2` and 70,000 of `floor+` are in the firewall and the tracking of connections, and 19,000 and 13,000 in AppArmor. Another machine may not have them, so the shares
  do not carry over directly.

### How this was counted

- **Runs** on 1 and 2 January 2027, 1.5 seconds each, four rounds for each group of counters. Method and machine as in [How counted](#how-counted).
- **Disturbed runs are left out.** Other work ran on Bravo. A run counts only if the proxy's core was at least 78 % busy, whatever its cycles were. That leaves 7 of 16 runs for `blend2` and 9 to 11 for the
  others, and 7 of 8 for `floor+`.
- **The spread** of the cycles between runs is 1 to 6 %.
- **Context switches** are those on the proxy's core. Wakes of other threads were not split by target.
