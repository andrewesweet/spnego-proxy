# What the four programs do, before the closing round

This page counts the work of each proxy for a request, a tunnel, a GiB and an idle tunnel. It gives no times and no advice.

| Program | Head |
| --- | --- |
| Go | `199638a1` |
| Rust | `8cf4977e` |
| Blood | `d9b00dae` |
| Goose | `d5cf206e` |

They are the release builds of the race, byte for byte. All runs were on the VPS, on one core with one worker and on two cores with two
workers. A cell "a / b" is one core / two cores. No request failed in a run used here.

| Load | What was run |
| --- | --- |
| S1max | small requests with an answer of 1 KiB, 64 connections, each sends the next request after the answer |
| S1 | the same requests at 3,000 a second |
| S2 | 300 new tunnels a second, each carries 64 bytes there and back and closes |
| S3 | bodies of 1 MiB on 16 connections, down or up |
| S4 | 16 tunnels, chunks of 64 KiB, 4 GiB in both directions together |
| S5 | 1,000 idle tunnels |

The connections of S1max, S1, S3 and S4 are open before the count starts. "A changing field" means that every request carries a new
`traceparent`. With equal heads, all requests on a connection are the same.

## Instructions

**How counted:** Callgrind counts the instructions of the program between the end of the warm-up and the last answer, and we divide by the
requests or tunnels that the upstream saw. An instruction that repeats itself to clear or copy memory counts once, and its bytes stand in
the second table.

| Instructions in the program | Cores | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, equal heads | 1 | 9,024 | 5,919 | 7,801 | 5,083 |
| S1max, equal heads | 2 | 9,183 | 6,238 | 7,887 | 5,092 |
| S1max, a changing field | 1 | 9,722 | 6,242 | 8,257 | 5,784 |
| S1max, a changing field | 2 | 9,831 | 6,606 | 8,355 | 5,794 |
| S1, fixed rate | 1 | 13,364 | 7,384 | 10,917 | 5,452 |
| S1, fixed rate | 2 | 14,319 | 8,946 | 10,509 | 5,476 |
| S2, one tunnel | 1 | 88,600 | 86,500 | 95,500 | 51,600 |
| S2, one tunnel | 2 | 94,200 | 93,600 | 96,200 | 51,600 |

| Bytes cleared or copied by one instruction | Cores | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1max, equal heads | 1 | 6 | 0 | 300 | 0 |
| S1max, equal heads | 2 | 8 | 0 | 600 | 0 |
| S1, fixed rate | 1 | 600 | 0 | 14,000 | 0 |
| S1, fixed rate | 2 | 600 | 0 | 11,900 | 0 |
| S2, one tunnel | 1 | 2,200 | 16,400 | 94,000 | 0 |
| S2, one tunnel | 2 | 2,400 | 16,400 | 84,400 | 0 |

These are means of two runs, or of three for Go and Blood in S1 and S2. Tunnels are rounded to 100. Of the 94,000 bytes that Blood handles
this way for a tunnel, about 63,000 are cleared and the rest is copied.

**The kernel is not in this table.** The VPS does not allow its counters to be read, so the instructions in the kernel are still to be
counted on the laptop.

**Without any load** the programs run this many instructions a second, on one core and on two: Go 332 and 73,047, Rust 134 and 131, Blood
1,751 and 2,804, Goose 656 and 690. This is one run each.

## Where the instructions go

**How counted:** each instruction of one run on one core goes to its source function, also when that is inlined, and we put the functions
into groups by name and file. Helpers that copy, compare or search go to the group of their caller. The borders between groups are
approximate. Each table shows every group that is among the first five of a program. For Rust and Blood this run used a build with symbols,
whose count in S1max is within 0.1 % of the release build.

Reading and writing a head stand together, because all four programs do parts of both in one pass.

### S1max, equal heads, for each request

| Group | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| Heads: read, check and write | 6,949 | 2,800 | 1,931 | 2,082 |
| Loop, scheduling, state of a connection | 957 | 1,830 | 3,326 | 2,174 |
| Around the system calls | 247 | 941 | 983 | 536 |
| Clocks and timers | 614 | 168 | 462 | 118 |
| Memory and buffers | 158 | 144 | 728 | 17 |
| Bodies | 0 | 0 | 274 | 156 |
| All others | 95 | 32 | 95 | 0 |

### S1, for each request

| Group | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| Loop, scheduling, state of a connection | 4,172 | 2,374 | 5,018 | 2,333 |
| Heads: read, check and write | 6,961 | 2,818 | 1,983 | 2,082 |
| Around the system calls | 496 | 1,165 | 1,630 | 647 |
| Clocks and timers | 1,239 | 922 | 714 | 231 |
| Memory and buffers | 283 | 157 | 774 | 17 |
| Bodies | 0 | 0 | 274 | 156 |
| All others | 144 | 34 | 113 | 0 |

### S2, for each tunnel

| Group | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| Crypto | 13,600 | 22,200 | 22,300 | 19,700 |
| Loop, scheduling, state of a connection | 18,900 | 17,600 | 23,900 | 9,800 |
| Memory and buffers | 12,900 | 16,400 | 19,400 | 2,900 |
| Token: ASN.1, base64, Kerberos | 12,800 | 4,400 | 6,100 | 2,200 |
| Log | 13,300 | 3,700 | 3,000 | 2,600 |
| Around the system calls | 2,700 | 8,100 | 7,700 | 3,000 |
| Heads: read, check and write | 3,200 | 3,000 | 6,800 | 3,700 |
| Clocks and timers | 6,500 | 5,600 | 2,800 | 1,100 |
| Set-up and end of a tunnel | 2,400 | 3,800 | 400 | 4,300 |
| All others | 500 | 1,800 | 2,700 | 2,300 |

### What is in the large groups

**Go**

- Heads: copying the fields and checking them by the rules takes 2,018, finding the end of the head 1,444, splitting it into lines 884, and
  checking for allowed bytes 708.
- Loop: in S1 most of it is the scheduler of the Go runtime, which looks for work and asks the poller. In S2 its locks come on top.
- S2: SHA-1 takes 10,514, base64 9,558, and escaping the strings of the log 3,225. Crypto is the library of Go. The other three use
  `libk5crypto` of the system.

**Rust**

- Heads: a search for the end of the path takes 377, writing the answer 330, and checking a line 162. The rest is spread over small helpers.
- Loop: polling the tasks of Tokio and tracking which sockets are ready.
- S2: `malloc` and `free` take about 10,400, SHA-1 10,263, AES 10,043, and arithmetic with points in time most of the clocks.

**Blood**

- Heads: comparing a head with the pattern of the one before takes 608 and 208, and comparing the answer with the one before 371.
- Loop: the function that serves the events takes 732, and 3,181 in S2. In S1 and S2 the runtime also hands its thread over around a wait.
- Memory: lending out buffers and taking them back takes about 400 for each request.
- S2: SHA-1 takes 10,263, AES 10,043, and writing the ASN.1 of the token byte by byte 2,113.

**Goose**

- Heads: comparing a head with the pattern of the one before takes 1,285.
- Loop: copying the state of a connection in and out for each event takes 442 and 399, and the step of the state machine 478.
- S2: SHA-1 takes 10,171, AES 7,601, copying the state in 2,008, the agreement with the upstream proxy 1,412, and quoting the strings of the
  log 1,116.

## System calls

**How counted:** `strace` logs the calls of all threads between the end of the warm-up and the last answer, and we divide by requests,
tunnels or GiB. Waits, wake-ups and events come from the same log. A wake-up is a futex call that woke a thread, a write to an eventfd, or a
signal to a thread. A "look" is an `epoll_wait` that returns at once. Calls that stay below 0.1 for a request, 0.5 for a tunnel and 50 for a
GiB in every program are in "all others".

### S1max, equal heads, for each request

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `recvfrom` | 1.00 / 1.00 | 2.00 / 2.00 | 3.00 / 3.00 | 2.00 / 2.00 |
| `sendto` | 0 / 0 | 2.00 / 2.00 | 2.00 / 2.00 | 2.00 / 2.00 |
| `read` | 2.01 / 2.00 | 0 / 0 | 0.01 / 0.01 | 0 / 0 |
| `write` | 2.00 / 2.00 | 0 / 0 | 0 / 0 | 0 / 0 |
| `epoll_wait` | 0.07 / 0.10 | 0.03 / 0.05 | 0.03 / 0.06 | 0.03 / 0.07 |
| all others | 0.03 / 0.05 | 0 / 0.02 | 0.01 / 0.03 | 0 / 0 |
| **All calls** | 5.10 / 5.15 | 4.03 / 4.07 | 5.05 / 5.11 | 4.03 / 4.07 |
| Reads that found nothing | 1.01 / 1.00 | 0 / 0 | 1.00 / 1.00 | 0 / 0 |
| Waits in epoll that may sleep | 0 / 0 | 0 / 0.02 | 0.03 / 0.06 | 0.03 / 0.07 |
| Looks into epoll that do not sleep | 0.06 / 0.10 | 0.03 / 0.03 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 31.1 / 19.9 | 59.2 / 40.4 | 63.2 / 31.4 | 61.8 / 30.0 |
| Waits in futex | 0 / 0 | 0 / 0.01 | 0 / 0 | 0 / 0 |
| Wake-ups of another thread | 0 / 0 | 0 / 0.01 | 0 / 0 | 0 / 0 |

### S1, for each request

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `epoll_wait` | 5.01 / 4.67 | 1.81 / 1.71 | 1.81 / 1.91 | 1.86 / 1.86 |
| `recvfrom` | 1.00 / 1.00 | 2.00 / 2.00 | 3.00 / 3.00 | 2.00 / 2.00 |
| `sendto` | 0 / 0 | 2.00 / 2.00 | 2.00 / 2.00 | 2.00 / 2.00 |
| `read` | 2.02 / 2.02 | 0 / 0 | 0.01 / 0.01 | 0 / 0 |
| `write` | 2.00 / 2.00 | 0 / 0 | 0 / 0 | 0 / 0 |
| `futex` | 0.01 / 0.03 | 0 / 0.16 | 0 / 0 | 0 / 0 |
| all others | 0.07 / 0.13 | 0 / 0 | 0.02 / 0.07 | 0 / 0 |
| **All calls** | 10.11 / 9.84 | 5.81 / 5.87 | 6.84 / 6.99 | 5.86 / 5.87 |
| Reads that found nothing | 1.02 / 1.02 | 0 / 0 | 1.00 / 1.00 | 0 / 0 |
| Waits in epoll that may sleep | 1.50 / 1.24 | 1.81 / 1.65 | 1.81 / 1.91 | 1.86 / 1.86 |
| Looks into epoll that do not sleep | 3.51 / 3.43 | 0 / 0.06 | 0 / 0 | 0 / 0 |
| Waits and looks without an event | 1.50 / 1.24 | 0 / 0.04 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 0.7 / 0.8 | 1.1 / 1.2 | 1.1 / 1.0 | 1.1 / 1.1 |
| Waits in futex | 0 / 0.02 | 0 / 0.08 | 0 / 0 | 0 / 0 |
| Wake-ups of another thread | 0 / 0.01 | 0 / 0.07 | 0 / 0 | 0 / 0 |

### S2, for each tunnel

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `epoll_wait` | 17.94 / 18.62 | 7.73 / 7.78 | 8.26 / 9.14 | 7.19 / 7.26 |
| `setsockopt` | 6.00 / 6.00 | 10.00 / 10.00 | 9.00 / 9.00 | 4.00 / 4.00 |
| `recvfrom` | 0 / 0 | 1.00 / 1.00 | 6.00 / 6.00 | 6.00 / 6.00 |
| `epoll_ctl` | 2.00 / 2.00 | 4.00 / 4.00 | 4.00 / 4.00 | 2.00 / 2.00 |
| `sendto` | 0 / 0 | 4.00 / 4.00 | 4.00 / 4.00 | 4.00 / 4.00 |
| `write` | 5.00 / 5.00 | 1.00 / 3.96 | 1.00 / 1.00 | 1.00 / 1.00 |
| `close` | 2.00 / 2.00 | 2.00 / 2.00 | 2.00 / 2.04 | 2.00 / 2.00 |
| `shutdown` | 2.00 / 2.00 | 2.00 / 2.00 | 2.00 / 2.00 | 1.00 / 1.00 |
| `getrandom` | 1.00 / 1.00 | 2.00 / 2.00 | 2.00 / 2.00 | 1.02 / 1.02 |
| `read` | 6.00 / 6.00 | 0 / 0 | 0 / 0.08 | 0 / 0 |
| `recvmsg` | 0 / 0 | 5.54 / 5.57 | 0 / 0 | 0 / 0 |
| `accept4` | 1.99 / 2.00 | 1.00 / 1.00 | 1.00 / 1.92 | 1.00 / 1.01 |
| `socket` | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| `connect` | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| `nanosleep` | 2.76 / 0.44 | 0 / 0 | 0 / 0 | 0 / 0 |
| `ppoll` | 2.04 / 2.09 | 0 / 0 | 0 / 0 | 0 / 0 |
| `getsockopt` | 0 / 0 | 1.00 / 1.00 | 1.00 / 1.00 | 0 / 0 |
| `poll` | 0 / 0 | 1.00 / 1.00 | 0 / 0 | 0 / 0 |
| `fcntl` | 0 / 0 | 0 / 0 | 1.00 / 1.92 | 0 / 0 |
| `getpeername` | 0 / 0 | 0 / 0 | 1.00 / 1.00 | 0 / 0 |
| `futex` | 0.92 / 0.14 | 0 / 0.08 | 0 / 2.70 | 0 / 0 |
| `madvise` | 0 / 0 | 0 / 0 | 0.02 / 0.70 | 0 / 0 |
| `clock_gettime` | 0 / 0 | 0 / 0 | 0 / 0.61 | 0 / 0 |
| all others | 0.06 / 0.33 | 0 / 0 | 0 / 0.05 | 0 / 0 |
| **All calls** | 51.70 / 49.62 | 44.28 / 47.39 | 44.28 / 51.15 | 31.21 / 31.28 |
| Reads that found nothing | 0 / 0 | 0.54 / 0.57 | 0 / 0 | 0 / 0 |
| Waits in epoll that may sleep | 4.49 / 4.59 | 7.73 / 7.54 | 8.26 / 9.14 | 7.19 / 7.26 |
| Looks into epoll that do not sleep | 13.45 / 14.03 | 0 / 0.25 | 0 / 0 | 0 / 0 |
| Waits and looks without an event | 5.39 / 5.80 | 0 / 0.12 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 0.7 / 0.7 | 1.1 / 1.4 | 1.1 / 1.1 | 1.1 / 1.1 |
| Waits in futex | 0.61 / 0.14 | 0 / 0.04 | 0 / 0.91 | 0 / 0 |
| Wake-ups of another thread | 0.30 / 0 | 0 / 2.99 | 0 / 0.86 | 0 / 0 |

### S3 down, for each GiB

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `splice` | 4,169 / 4,140 | 2,124 / 2,128 | 4,118 / 4,106 | 2,238 / 2,094 |
| `recvfrom` | 1,024 / 1,024 | 3,072 / 3,072 | 3,074 / 3,073 | 3,072 / 3,072 |
| `sendto` | 0 / 0 | 2,048 / 2,048 | 2,050 / 2,049 | 2,048 / 2,048 |
| `ioctl` | 1,024 / 1,024 | 2,051 / 2,061 | 0 / 0 | 0 / 0 |
| `read` | 3,011 / 2,773 | 0 / 0 | 30 / 38 | 0 / 0 |
| `write` | 2,061 / 2,063 | 0 / 1 | 0 / 0 | 0 / 0 |
| `getsockopt` | 51 / 59 | 1,024 / 1,024 | 0 / 0 | 0 / 0 |
| `epoll_wait` | 182 / 284 | 154 / 223 | 342 / 585 | 313 / 384 |
| `setsockopt` | 253 / 296 | 0 / 0 | 0 / 0 | 5 / 5 |
| `epoll_ctl` | 152 / 177 | 0 / 0 | 0 / 0 | 0 / 0 |
| `fcntl` | 101 / 118 | 0 / 0 | 0 / 0 | 0 / 0 |
| `close` | 51 / 59 | 0 / 0 | 15 / 19 | 0 / 0 |
| `clock_gettime` | 0 / 0 | 0 / 0 | 2 / 55 | 0 / 0 |
| `futex` | 0 / 16 | 0 / 68 | 1 / 2 | 0 / 0 |
| all others | 86 / 132 | 0 / 0 | 18 / 22 | 0 / 0 |
| **All calls** | 12,164 / 12,167 | 10,473 / 10,626 | 9,651 / 9,948 | 7,677 / 7,604 |
| Reads that found nothing | 1,987 / 1,749 | 1,024 / 1,024 | 1,024 / 1,024 | 1,024 / 1,024 |
| Waits in epoll that may sleep | 3 / 6 | 154 / 186 | 342 / 585 | 313 / 384 |
| Looks into epoll that do not sleep | 179 / 278 | 0 / 37 | 0 / 0 | 0 / 0 |
| Waits and looks without an event | 2 / 7 | 0 / 1 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 11.8 / 7.8 | 13.9 / 9.9 | 12.0 / 7.0 | 7.2 / 5.7 |
| Waits in futex | 0 / 8 | 0 / 34 | 1 / 2 | 0 / 0 |
| Wake-ups of another thread | 0 / 9 | 0 / 25 | 0 / 0 | 0 / 0 |
| KiB for each `splice` that moved data | 502 / 505 | 974 / 976 | 501 / 503 | 942 / 990 |

### S3 up, for each GiB

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `splice` | 4,302 / 4,151 | 2,154 / 2,357 | 4,106 / 4,110 | 2,091 / 2,157 |
| `recvfrom` | 1,024 / 1,024 | 2,871 / 2,719 | 3,073 / 3,074 | 3,072 / 3,072 |
| `sendto` | 0 / 0 | 2,048 / 2,048 | 3,073 / 3,074 | 2,903 / 2,980 |
| `read` | 4,262 / 4,149 | 0 / 0 | 31 / 39 | 0 / 0 |
| `write` | 2,509 / 2,530 | 0 / 1 | 0 / 0 | 0 / 0 |
| `epoll_wait` | 157 / 317 | 176 / 226 | 310 / 666 | 156 / 338 |
| `setsockopt` | 245 / 255 | 0 / 0 | 0 / 0 | 0 / 0 |
| `epoll_ctl` | 163 / 170 | 0 / 0 | 0 / 0 | 0 / 0 |
| `fcntl` | 109 / 114 | 0 / 0 | 0 / 0 | 0 / 0 |
| `close` | 54 / 57 | 0 / 0 | 16 / 20 | 0 / 0 |
| `nanosleep` | 49 / 57 | 0 / 0 | 0 / 0 | 0 / 0 |
| `futex` | 1 / 35 | 0 / 89 | 1 / 2 | 0 / 0 |
| `clock_gettime` | 0 / 0 | 0 / 0 | 2 / 57 | 0 / 0 |
| all others | 82 / 132 | 21 / 19 | 18 / 24 | 0 / 0 |
| **All calls** | 12,958 / 12,991 | 7,270 / 7,460 | 10,631 / 11,066 | 8,222 / 8,546 |
| Reads that found nothing | 2,804 / 2,671 | 823 / 671 | 1,024 / 1,024 | 1,024 / 1,024 |
| Waits in epoll that may sleep | 2 / 15 | 176 / 194 | 310 / 666 | 156 / 338 |
| Looks into epoll that do not sleep | 155 / 302 | 0 / 32 | 0 / 0 | 0 / 0 |
| Waits and looks without an event | 3 / 15 | 0 / 2 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 13.8 / 7.2 | 12.4 / 9.7 | 13.3 / 6.2 | 13.8 / 6.5 |
| Waits in futex | 0 / 18 | 0 / 41 | 1 / 2 | 0 / 0 |
| Wake-ups of another thread | 0 / 19 | 0 / 29 | 0 / 0 | 0 / 0 |
| KiB for each `splice` that moved data | 481 / 499 | 964 / 884 | 503 / 502 | 992 / 965 |

### S4, for each GiB of both directions together

| Call | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: |
| `splice` | 2,302 / 2,394 | 2,295 / 2,758 | 2,140 / 2,632 | 2,614 / 3,334 |
| `epoll_wait` | 29 / 250 | 6 / 102 | 42 / 303 | 183 / 16 |
| `epoll_ctl` | 227 / 221 | 0 / 0 | 18 / 235 | 0 / 0 |
| `sendto` | 0 / 0 | 29 / 38 | 8 / 14 | 13 / 14 |
| `ppoll` | 39 / 49 | 0 / 0 | 0 / 0 | 0 / 0 |
| `nanosleep` | 39 / 18 | 0 / 0 | 0 / 0 | 0 / 0 |
| `ioctl` | 0 / 0 | 33 / 45 | 0 / 0 | 0 / 0 |
| `recvmsg` | 0 / 0 | 29 / 38 | 0 / 0 | 0 / 0 |
| `getsockopt` | 0 / 0 | 11 / 25 | 0 / 0 | 0 / 0 |
| all others | 101 / 135 | 22 / 26 | 62 / 94 | 30 / 31 |
| **All calls** | 2,659 to 2,865 / 2,838 to 3,270 | 2,384 to 2,483 / 2,818 to 3,486 | 2,203 to 2,368 / 2,538 to 3,872 | 2,490 to 4,059 / 2,929 to 4,033 |
| Reads that found nothing | 2 / 3 | 0 / 0 | 0 / 0 | 0 / 0 |
| Waits in epoll that may sleep | 1 / 94 | 2 / 93 | 42 / 303 | 183 / 13 |
| Looks into epoll that do not sleep | 29 / 156 | 4 / 10 | 0 / 0 | 0 / 3 |
| Waits and looks without an event | 1 / 46 | 0 / 1 | 0 / 0 | 0 / 0 |
| Events for each wait or look | 7.1 / 1.7 | 19.1 / 2.5 | 25.6 / 4.4 | 2.0 / 10.0 |
| Waits in futex | 0 / 2 | 0 / 3 | 1 / 0 | 0 / 0 |
| Wake-ups of another thread | 8 / 15 | 0 / 7 | 0 / 0 | 0 / 0 |
| KiB for each `splice` that moved data | 944 / 919 | 946 / 798 | 989 / 925 | 869 / 666 |

The total of S4 is the range over five runs. All other cells are means, of two runs for requests and tunnels, three for S3 and five for S4.

## An idle tunnel

**How counted:** the memory of the control group of the proxy with 1,000 idle tunnels, minus that before they opened, divided by 1,000. The
limit for connections was off. The kernel reports program memory (`anon`) and kernel memory (`kernel`) apart. Both runs are shown.

| Bytes for each idle tunnel | Cores | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| Program memory | 1 | 1,180 and 1,245 | 913 and 881 | 881 and 811 | 582 and 582 |
| Program memory | 2 | 725 and 971 | 1,339 and 1,430 | 1,208 and 1,208 | 655 and 651 |
| Kernel memory | 1 | 5,652 and 5,734 | 5,661 and 5,751 | 5,816 and 5,628 | 5,685 and 5,612 |
| Kernel memory | 2 | 5,714 and 5,644 | 5,714 and 5,681 | 5,710 and 5,661 | 5,689 and 5,673 |

The kernel memory is nearly all in small kernel objects, such as sockets, files and entries in epoll. No socket buffer was held.

## How exact this is

The runs behind a number agree within 2 %, except on these lines. The table shows the distance between the lowest and the highest run in per
cent.

| Line | Cores | Go | Rust | Blood | Goose |
| --- | ---: | ---: | ---: | ---: | ---: |
| S1, fixed rate, instructions | 1 | 2.6 |  | 3.5 |  |
| S2, one tunnel, instructions | 1 | 3.9 |  |  |  |
| S2, one tunnel, instructions | 2 |  |  | 2.7 |  |
| S1, fixed rate, calls | 2 | 2.9 |  |  |  |
| S3 down, calls | 1 |  |  |  | 8.0 |
| S3 up, calls | 1 | 4.0 |  |  |  |
| S3 up, calls | 2 | 3.6 | 3.3 |  |  |
| S4, calls | 1 | 7.5 | 4.1 | 7.3 | 55 |
| S4, calls | 2 | 14 | 22 | 41 | 33 |

In S5 the program memory of Go differs by 5 % on one core and by 29 % on two, that of Rust by 4 % and 7 %, and that of Blood by 8 % on one
core. The kernel memory differs by up to 3.3 %.

- **Valgrind slows the program and hides the SHA instructions of the processor.** Go then uses its plain SHA-1. With the SHA instructions
  about 10,500 instructions fewer show up for each tunnel of Go. The SHA-1 of the other three is plain code either way.
- **Go ran without preemption by signals** under Callgrind, because it crashed with it.
- **`strace` slows the program too.** Calls that depend on time are too many for each request: `nanosleep`, `getrusage` and `tgkill` of Go,
  and `openat`, `read`, `close` and `clock_gettime` of Blood. In S3 and S4 it also changes how full the pipes and sockets are.
- **S1 depends on the rate.** With more pause between requests a program goes to sleep more often for each one.

As a check, we ran the programs directly on the processor and counted each step, at the same slow pace as under Callgrind: 5 requests and
1.5 tunnels a second.

| Instructions at a slow pace | Counted by | Go | Rust | Blood | Goose |
| --- | --- | ---: | ---: | ---: | ---: |
| S1, one request | Callgrind | 17,060 | 16,834 | 27,143 | 5,745 |
| S1, one request | steps | 17,662 | 17,844 | 29,726 | 5,975 |
| S2, one tunnel | Callgrind | 108,356 | 87,697 | 96,011 | 52,232 |
| S2, one tunnel | steps | 91,036 | 86,697 | 109,183 | 53,787 |

The steps are 3 to 10 % more in S1. In S2, Go has 16 % fewer, which fits the SHA instructions. Blood has 14 % more, and we did not find the
cause.
