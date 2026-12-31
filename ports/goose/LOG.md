# Log of the Goose version

What was decided and why, what the compiler does wrong, what is not proved, and ideas for later.

## Design

- **One loop for each core, and no locks between connections.** A client stays with the loop that accepted
  it. The loops share one memory area behind one mutex: the breaker, the tickets, the count of places and the
  name lookups.
- **Each connection is a coroutine.** Its frame and its state live in memory of the loop that no thread
  owns. A step works on a copy and stores it at the end. So a failed check loses one connection, and another
  worker adopts the rest. A guardian thread that touches no connection waits for the worker.
- **Kerberos messages are built by libkrb5 and carried by Goose.** The step functions of libkrb5 do no input or
  output. The proxy asks the breaker before each packet, and knows what it has sent.
- **The key of a password is made in Goose** for the AES types with SHA-1, from the block functions of
  libcrypto (`src/derive.goose`). libkrb5 gets it in a keytab in memory. It still makes the key itself for every
  other type, for a reply without a salt and for an unusual count of rounds. It refuses less than 4,096.
  The key must have the first type of the request, because libkrb5 moves the types of a keytab to the front.
- **A login blocks a thread of its own.** So does reading the password file, because it may be a pipe.
- **Plain sockets use `splice`** for much data in a tunnel, and for content whose framing stays as it is. A pipe
  belongs to a connection only while bytes wait in it. Without a pipe, or a free descriptor for one, it copies.
- `--stack-reserve 16M`: the default reserves 2 GB of address space for each data stack, and a process with
  many threads can meet a limit there.

These belong to the design. They were not chosen by measurement of the finished proxy.

## Foreign functions

Goose has no `unsafe`. Its counterpart is a call into a library, where no check of the compiler reaches.
The sources declare 169 functions in six libraries: libc 89, libkrb5 40, libk5crypto 4, libssl 24, libcrypto 11, libresolv 1.
They call them at 269 places. There is no C in the proxy. `tests/layout.c` and `tests/constants.sh` compare the
declared structures and numbers with the C headers. `tests/signatures.py` compares the
result and the parameters of each function with the headers, by size and as a number or a pointer.

## The compiler at commit 939062aa

Its own tests list programs that it compiles wrongly. `tests/patterns.py` finds their forms in our source, and it
proves first that it finds each of them in an example:

| Form | Names in the compiler's tests |
| --- | --- |
| `break`, `continue` or `return` inside an expression that builds an array or a later result | `exit_*` (8) |
| A reference or a slice gets a new target while a `for` or a `defer` still uses it | `for_repointed_*` (4), `bce_for_rebound_row`, `bce_defer_rebound` |
| A comparison with an operand whose `defer` writes the other one | `compare_reference_before_defer` |
| The constant length of a row, read from an array that may be empty | `bce_fixed_row_length` |
| Results of a function that never returns, passed on | `never_returns_forwarded_results` |

The rules forbid more than the faulty programs: no reference is bound twice, no slice is a variable, no `break` has
a value, and no exit stands inside brackets. The proxy lost nothing by that.

Two more forms are refused at the build, and two change only which of two failed checks is reported.

**Suspects.** None so far. Every fault that was found was ours.

## Faults found while building, and by what

| Fault | Found by |
| --- | --- |
| `splice` reports a reset once, and a `recv` after it sees an ordinary end. The tunnel passed the reset on as a normal end | `conform`, FEAT-RULE-40 |
| Bytes that left a buffer at the start of a step did not set the write clock back | `conform`, FEAT-RULE-41 |
| The wait for an answer counted the time in which the server took the request | `conform`, FEAT-LIMITS-4 |
| With 32 descriptors and a loop for each core, no epoll instance was left, and the loops were restarted without end | `conform`, FEAT-LOG-8 |
| A byte total was computed only if the condition before it was false. A tunnel that fell silent could live for twice the idle timeout | `tests/tunnel_test.goose`, not `conform` |
| The listener was gone before every loop knew of the stop, so an answer in that moment did not say `close` | `conform`, FEAT-ERRORS-1, one run in three |
| A granted ticket that was already over was used | `conform`, FEAT-RULE-55 |
| The doubt about a TGT lasted until a login succeeded, and not until one was tried. So there were too many logins | trace, breaker |
| At the end of the drain a half-closed tunnel got an ordinary end instead of a reset | trace, tunnel |
| At the end of the drain a CONNECT without an answer got a reset instead of a close | trace, tunnel |
| A TLS record that arrives slowly did not count as progress, and the idle timeout ended the tunnel | native, FEAT-TLS-3 |
| The repair of that fault took key updates and session tickets for progress, though they carry no payload | `conform`, FEAT-RULE-41, in the rerun |
| A name server that stays silent until the end of an attempt gave a 500 instead of a 503 | native, FEAT-RULE-49 |
| The credentials were never closed at the stop | native, FEAT-AUTH-9 and FEAT-BREAKER-4 |

All wire demands passed before the traces and the native checks found six faults more. One repair broke a demand
that had passed. So the whole catalogue runs again after the last change of the source.

**The tests, once.** `tests/tunnel_test.goose` failed one time beside a load, and commit 2918b3a was pushed
with that. The test expected that loopback delivers at once. It passed some 3,000 times without a change, but failed
32 of 32 times with a delay on the loopback device (`tc qdisc add dev lo root netem delay 50us` in a namespace).
The proxy was right: it had received nothing. The test now waits for the kernel, and passes with delays from 50 us
to 1 ms. That the first failure had this cause is very likely, but its state was not logged.

It still failed in 11 of 12 runs on a laptop with WSL, whose loopback delivers late, and in none of 72 runs in a private
network. So `test.sh unit` and `test.sh faults` make a network namespace for each test.

## Checks of the whole proxy

`tests/live.py` runs the real program in a namespace of its own, with a real KDC behind a relay that counts, holds and
drops messages. `tests/plant.py` changes a copy of the sources for a check. The tree and the release build
contain none of these changes, and no switch for them.

**Adoption after a failed check.** The planted fault is a failed `assert` at a place that the check chooses:

| Place of the fault | What must hold |
| --- | --- |
| Event loop, four times in a row, with a plain upstream, TLS 1.2 and TLS 1.3 | Only the connection at fault is lost. Tunnels beside it deliver every byte, the place and the descriptors come back, and new clients are served |
| Event loop, during the drain, on two loops | The tunnels go on. The process ends when they end, or at the drain timeout |
| Login thread, twice in a row | All who wait get a 503 at once. Each loss counts once as a failure, the breaker opens, and the next probe works |
| Login thread while it holds the shared mutex | The same. The half-made change is not kept |
| Login thread, during the drain | The request that waits gets its 503, and the process ends |

**Planted faults.** `test.sh faults` plants 83 faults, one at a time. First every check has to pass without a fault. Then
the check of each fault must fail, and must say what the list in `test.sh` expects.

Not covered: a failed check in the main thread ends the process. That thread reads the flags, waits for the
signal and leads the drain.

## The review of the baseline

Astra reviewed commit c7617178 once. Each of its findings was confirmed and repaired, with a test that fails without
the repair.

| Finding | Repair | Test |
| --- | --- | --- |
| A 103 counted as leave to send the content, so an early final answer left the connection open | Only a 100 does | `live hints` |
| Only the first 16 addresses of a name were tried | All are | `live addresses`, `limits_test` |
| Chunk extensions were limited to 64 KiB for the whole body | The limit is for one chunk | `limits_test` |
| A Date that `Connection` names was removed and not replaced | A removed field is not found any more | `live date` |
| `Max-Forwards` above 2^63 was passed on unchanged | It is counted down digit by digit | `limits_test` |
| Durations above 9 * 10^18 ns were refused | The limits are those of 64 bits | `limits_test` |
| `test.sh faults` took any failure for the discovery of the fault | It wants a run without a fault, and the expected message | `test.sh faults` |
| The breaker model did not say when a refresh is due | It has ticket ages of its own | `breaker_test` |
| The tunnel model counted bytes and did the drain itself | It compares the bytes, with and without a pipe, and calls the code of the proxy | `tunnel_test` |
| The fault for the write clock also stopped the other clock | One fault for each clock, and traffic the other way | `live idle` |
| The count of clock changes could miss them | It follows each thread in order, and is itself tested | `live calls` |
| The matched entry of `-noproxy` was not given in its own spelling | It is, and `-debug` logs it | `rules_test` |
| The refusal without a named cause was tested without a connection | It is tested on the wire | `live refusal` |

The review did not look for secrets, races or errors at the foreign functions in depth. So these were done here:

- The new breaker model found that a refresh came up to one second early, because 5/6 of a lifetime was rounded down.
- A search through the memory of the process found the password once after the start. The working copies are wiped now, and
  `live secrets` repeats the search. A rejected password stays there once, because the proxy must know it.
- The signatures of the foreign functions are compared with the headers. None was wrong.
- A trace rejected 1 of 314 tunnels: a server with TLS got a bare FIN when the client ended while the transport had no
  room. The close_notify now waits for room, and `live last-word` fills the transport to the last byte.
- The shared state, the locks and the frees were read once more. One thing was changed: a login that ends after the stop
  does not store its rejected password.

## Round one of the optimisation

The profile of the baseline came first: instructions with callgrind, and system calls with strace, for each request, tunnel
and GiB. All eight ideas are kept. `token` needs one more library, libk5crypto, which comes with libkrb5. `key` needs
functions of libcrypto 3 that OpenSSL calls deprecated. `pipes` and `lowat` need options of Linux.

The ratios are from one laptop, with 12 paired blocks and 95 % intervals. The counts are from another machine. A ratio
below 1 is a gain, except for S1max. `tunnel-calls` is compared with `request-calls`, `pipes` with `tunnel-calls`, `lowat`
and `names` with the six others, and the rest with the baseline.

| Idea | Technique | Before and after, counted | Ratio on its target | Lines of `src` |
| --- | --- | --- | --- | --- |
| `request-calls` | The head goes with its content, a short receive ends the reading | S1: 8.90 to 6.05 system calls for a request | S1max 1.281 [1.279, 1.292] | +32 -13 |
| `tunnel-calls` | Options come from the listener, nothing known is asked again | S2: 46.8 to 33.0 system calls for a tunnel | S2 CPU 0.962 [0.940, 0.972] | +45 -27 |
| `pipes` | `splice` for bodies too, 32 pipes of up to 256 KiB for each loop | S3: 40,600 to 14,000 calls for a GiB. S4: 34,000 to 9,300 | S3 0.319 [0.315, 0.326], S4 0.408 [0.405, 0.414] | +195 -108 |
| `slot` | Smaller slots, fewer globals that each thread copies | S5: 10.02 to 8.72 MiB with 1,000 tunnels | S5 0.864 [0.863, 0.866] | +50 -27 |
| `token` | The ticket is prepared once, its derived keys are kept | S2: 106,625 to 55,700 instructions for a tunnel | S2 CPU 0.926 [0.917, 0.938] | +196 -72 |
| `key` | The key of the password comes from the SHA-1 of libcrypto | S8: 74.4 to 21.7 million instructions | S8 0.860 [0.847, 0.876] | +255 -21 |
| `names` | One pass over a field line, field names are numbers | S1: 20,088 to 14,649 instructions for a request | S1max 1.035 [1.028, 1.042] | +159 -61 |
| `lowat` | `TCP_NOTSENT_LOWAT` for clients, but not for much data in a tunnel | S6: 135 to between 67 and 71 MiB | S6 peak 0.596 [0.592, 0.599] | +14 |

The time for each idea was not recorded. The calls into libraries went from 151 functions at 249 places to 164 at 284.

**The first six together** against the baseline: S1max 1.286 [1.278, 1.292], and 1.281 [1.272, 1.288] with a changing field.
S1 CPU 1.013 [0.999, 1.024] on one core and 0.915 [0.893, 0.938] with the delay of a LAN. S2 CPU 0.888 [0.846, 0.895], on two
cores 0.859 [0.849, 0.876]. S3 0.323 for a download and 0.322 for an upload. S4 0.421 [0.411, 0.428]. S5 0.857
[0.856, 0.858]. S8 0.852 [0.845, 0.855].

- **`names` was raced twice.** Alone it gained 1.022 [1.016, 1.030] with equal heads, below the 3 % that an idea needs, and
  1.032 with a changing field. The table has its second race, on the six others.
- **`lowat` had to be changed.** Its first form made S4 4.4 % worse. With the limit the kernel refuses more writes of a bulk
  transfer: 1.32 times as many [1.24, 1.43], and 0.995 [0.95, 1.04] since much data in a tunnel ends the limit. That this is
  the whole loss was not shown. Larger limits did not help. A slow client of such a tunnel costs as much as before.
- **`lowat` and the p99 of the quick clients in S6:** 1.065 [1.004, 1.187]. No count explains it. With `lowat` 2.4 % of the turns
  of a loop do work for slow readers, without it 5 to 7 %, and the median of that work is 512 KiB in both.
- **`key` failed FEAT-RULE-54 in its first form.** libkrb5 moves the types of a keytab to the front of its next request, against
  the order of `krb5.conf`. Now it gets a key only for the first type of the request.
- Tried and given up before a race: `malloc_trim` after a login (no gain), `TCP_WINDOW_CLAMP` and a smaller receive buffer on the
  side of the server (little gain, or slow with a far server).

### The review of round one

Astra reviewed commit 3dbb0eba against the baseline once. The first three were wrong answers that the baseline did not give.
Each has a live case that the baseline passes and that commit fails.

| Finding | Repair | Test |
| --- | --- | --- |
| A refused CONNECT whose body broke in the same receive as its head went on as a tunnel, and its head was sent twice | Only a 2xx starts a tunnel | `live broken-refusal` |
| A server that closed right behind its answer got the next pipelined request, which ended as a 502. The short receive had ended the reading before the end was seen | A connection is read once more before it is used again, if epoll was not asked since a short receive | `live quick-close` |
| A login failed after a KDC had named another realm. The keytab still had the first realm in the name | After a referral the library derives the key | `live referral` |
| The proxy built a token from a ticket that had ended while it waited for the connection. libkrb5 had refused that beyond the clock skew | The same check, with the same codes as the library at each boundary | `kerberos_test` |
| The model of the tunnel no longer sent bytes through pipes: the first empty turn switched `splice` off | It is switched on before each step. A pipe that loses a byte is found | `tunnel_test` |
| Some working copies of the password key were not wiped | They are. No test fails without it: the search of `live secrets` found no part of the key after a login, even without any wipe, because the stack of the thread is gone. The search does find a keytab that was not closed | `live secrets` |
| README said that at most 128 KiB wait unsent for a client. One write can go beyond that | The text | - |

One finding is older than this round and not repaired. It is the first of the known weaknesses.

Medians of the baseline on that laptop, 16 blocks, one core:

| S1max | S1 CPU, p99 | S2 CPU, p99 | S3 down, up | S4 | S5, 1,600 tunnels | S6 p99, peak | S7 | S8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 117,600/s | 38.2 ms for 1,000, 0.313 ms | 0.168 ms, 0.608 ms | 269.5, 273.6 ms for a GiB | 195.5 ms for a GiB | 9.6 MiB | 0.270 ms, 134 MiB | 79,700/s | 19.1 ms |

## Round two of the optimisation

The race: 12 paired blocks on the laptop, 789 rows, none invalid. The base is 93f0dfbe, round one with its first repair.
`profile` and the three before it were raced one by one first. `spread` is compared with the four, `pipes2` with `spread`.

| Idea | Technique | Ratio on its target | Lines of `src` |
| --- | --- | --- | --- |
| `pattern` | A head like an earlier one goes on without the parser | S1max 1.105 [1.099, 1.121], changing field 1.120 [1.113, 1.134] | +363 -27 |
| `hold` | The receive buffer on the side of the server stays small while the client is slow | S6 peak 0.290 [0.288, 0.291] | +46 -1 |
| `desk` | An open tunnel gives back what only its setup needed | S5 0.924 [0.922, 0.925] | +128 -48 |
| `profile` | clang gets a profile of the published scenarios | S1max 1.030 [1.021, 1.040] | 0 |
| `spread` | A loop hands a new client to a loop that has at least two fewer | S4 on two cores, time 0.745 [0.700, 0.766] | +83 -6 |
| `pipes2` | 1 MiB for the pipes that the budget leaves over | S4 CPU on one core 0.926, S3 0.954 down and 0.968 up | +33 -18 |

`quickack` and `pipes` were tried and not kept. So the round used seven of its eight ideas, with `pipes2` as the second form of `pipes`.

| All together against the base | Ratio |
| --- | --- |
| S1max, changing field, two cores | 1.124 [1.118, 1.131], 1.123 [1.119, 1.138], 1.110 [1.094, 1.177] |
| S1 CPU with the delay of a LAN | 0.847 [0.831, 0.863] |
| S6 peak | 0.294 [0.293, 0.298], 80 to 23.5 MiB |
| S5 | 0.929 [0.927, 0.931] |
| S3 CPU, down and up | 0.935, 0.955 |
| S4 CPU on one core | 0.918 [0.908, 0.942] |
| S4 on two cores, time | 0.722 [0.712, 0.774], 5.2 to 3.75 s |
| S4 on two cores, CPU for a GiB | 1.270 [1.105, 1.277] |
| S2 p99 on one core | 1.039 [0.984, 1.220] |

`spread` costs CPU in S4 on two cores, because it uses both of them now. The repairs of shorter clocks and the review came after this race.

Calls into libraries, all counted by one script: 151 functions at 233 places in the baseline, 164 at 258 after round one, 169
at 267 now. The 249 and 284 of round one were counted in another way. The five new functions are of libc.

### A client that sends all before it reads

`lowat` of round one could hang. A client sends a GET and then a large POST on one connection, and reads nothing until the
POST has left. The answer to the GET fits into the sockets without the bound, and not with it. The proxy reads the POST
after that answer, so each waits for the other. The orchestrator found it in the Go version.

| Answer before a POST of 16 MiB | Baseline 789fc0d5 | Round one, ebf25212 | Now |
| --- | --- | --- | --- |
| 512 KiB, 1 MiB, 2 MiB, to a GET, sized and chunked | passes | hangs | passes |
| The same to a request with a body of 200,000 bytes that has left before | passes | hangs | passes |
| 3 and 4 MiB, all of these forms | hangs | hangs at 4 MiB, 3 not run | hangs |
| 512 KiB to 4 MiB, to the POST itself while its content still leaves | passes | passes | passes |
| 2 MiB in a tunnel, in pieces of 1, 8 and 64 KiB | passes | passes | passes |

The bound comes from the listener, so each answer has it, also one to a request with a body. Now it ends for a client that
sends on while it does not read. Epoll tells of those bytes, so there is no timer. S6 keeps its peak: 65 and 72 MiB, against
68 and 69 before. `live late-reader` is red without the repair.

The review of the Rust version gave two more cases:

- **Two connections: Goose hung too.** The client asks for A on one and for B on another, and reads B first. The server sends B
  only when A is written. In `live two-connections` the baseline takes an A of 4 MiB, and round one hung with some of 1.5 MiB
  and more. Nothing on A shows it, so the limit now also ends for a client that has taken nothing for 6 to 8 s, now 6 to 7 s. The loop looks every
  second, and only while the client has no room. A client that pauses for 3.5 s keeps the limit, and so did eight clients like
  those of S6 for 25 s. S6 stays at 71 and 73 MiB.
- **An urgent byte: Goose did not hang.** It looks at the next byte and does not ask for a number of waiting ones, and that
  look steps over the mark. `live late-reader` sends one now. Ten forms passed: before and in a head, in the content, alone,
  and one for each 64 KiB.

Reviews of the same idea in Go and Blood found shorter clocks that such a limit can outlast. Commit 08c27c80 has all but the
last of these faults, and the baseline has none.

| Fault | Repair |
| --- | --- |
| A server sends B only when A is written, and the client reads B first. With `-response-timeout 4s` B became a 504. `-tunnel-setup-timeout` gave a 504 for a CONNECT, and `-idle-timeout` cut a tunnel | The first repair looked at the client of A more often. The review showed that it was too late, see there |
| At `-max-conns` a client that reads nothing kept its place with its last answer. Others got a 503 after 3 s | When a client has waited 1 s for a place, the limit ends for those that would soon be gone |
| A drain of 1 s cut an answer that would have fitted into the sockets | The stop signal ends the limit for all |
| Our own find: the last stage of a connection lasts 5 s. When the client read nothing in that time, the end of its last answer was lost, 21 of 288 KiB. The same for a refused CONNECT | No limit there. These bytes are in the memory of the proxy anyway |
| The time since the last write as the measure of a slow client | Not here. The proxy asks for the bytes that the client has not acknowledged. `live two-connections` has a client that takes 8 KiB a second and keeps the limit |

### The review of round two

Astra reviewed commit 19292bb1 against ebf25212 once, with a run for each finding. All eight were confirmed.

| Finding | Repair | Test |
| --- | --- | --- |
| The clock of B may be half over before A meets the limit, and a client that takes A slowly never ends it. B still became a 504, and only since `hold` | A connection that has waited for half of its clock tells all loops. Until that clock ends no answer is held back. The handshake with a server has the same clock now | `live stalled` |
| A kept connection ended with the end of an answer still in the proxy, at the stop signal and at `-read-timeout`. Older than this round | It gets the last stage like every other end | `live stalled` |
| A client that was in the queue of another loop when the signal came was served | The loop looks at the signal before it takes the client | `live guests` |
| A failure while a client is registered lost its place for good. Older than this round | The place is written down first | `live guests` |
| The wait for a place began when the other loop took the client. A 503 came after 4.6 s in place of 3 | The time of the accept goes along | `live guests` |
| A kept connection held its place too, although a short `-read-timeout` would have ended it. Older than this round | It counts as soon gone | `live stalled` |
| `live two-connections` passed although each check of a first answer failed: they ran in threads | The threads give their failures to the case | - |
| The fault `refusal-as-tunnel` could not be planted since `desk` | It can. All 80 faults ran again, and all are found | `test.sh faults` |

The review found no difference between `pattern` and the parser, no use of a desk or a pipe after it was given back, and no
client that was served twice.

What this costs: a server that takes longer than half of a clock, 2.5 minutes by default, lets slow clients of the whole proxy
have as much memory in the kernel as before round one, until it answers.

## The closing round

Only ideas of the pool, one for each commit. The base is 4b5200fe, whose program is that of round two. The counts are from
the development machine. The race on the laptop had 16 blocks in two sessions, and its interval is that of 95 %.

| Name | Idea of the pool | Technique | Counts | Race, new over old |
| --- | --- | --- | --- | --- |
| `even` | The loop with the fewest connections | A loop hands a new client over at a difference of one, and counts a client only after it has accepted it | 16 tunnels of S4 on two loops: 9 and 7 in 11 of 12 runs before, 8 and 8 in 60 of 60 now. S2 keeps its calls and instructions | **Stays.** S4 on two cores, time 0.964 [0.959, 0.986]. Its price is CPU there, 1.025 [1.022, 1.028] |
| `lean` | What only rare steps need leaves the record | Smaller fields in a slot, 424 bytes in place of 528. The texts of the settings and the bitmap of the ports leave the globals, which each thread copies. The receive buffer starts at 16 KiB and grows when a read fills it | S5 from 8.16 to 8.18 down to 7.71 to 7.79 MiB | **Stays.** S5 0.951 [0.949, 0.952] |
| `start` | The start of a body leaves with its head, and the counts of S3 up | The first bytes of an upload, up to 16 KiB, go out in one call with the head. Only answers did that before | S3 up: one send fewer for each body that came with its head | Goes. S3 up, CPU 0.973 [0.957, 1.0009] |
| `pipes` | Pipes of 1 MiB, and the counts of S4 on two cores | With two loops 14 pipes of each take 1 MiB in place of 10. The others keep the 64 KiB that Linux gives them, and had 256 | S4 on two cores: 2,064 and 1,551 splices for a GiB in place of 2,200 to 2,595 and 1,829 to 2,080. The small pipes had carried 9 to 16 % of the bytes | Goes. S4 on two cores, time 0.996 [0.994, 1.001], CPU 0.998 [0.993, 1.000] |
| `state` | The counts of S1max: loop and state of a connection | A step saves the two fields of the header that it changes, and not all of it. The stride of the slots is computed once | A request takes 4,918 instructions in place of 5,455, a tunnel 49,722 in place of 51,552 | Goes. S1max 0.999 [0.994, 1.007], S2 CPU 1.001 [0.997, 1.012] |
| `compare` | The counts of S1max: comparing a head | The bytes of a gap are checked in a loop over a slice, which needs no bounds checks | A request takes 5,071 to 5,197 instructions in place of 5,455. Eight bytes at a time took no fewer | Goes. S1max 0.998 [0.992, 1.010] |

**`state` and `compare` save instructions that the clock does not show.** A tenth of the instructions of the proxy is about 500 of a
request in S1max, and the kernel runs about 43,600 for it, counted on another machine. An idea that saves only instructions of the proxy has little left to gain here.

`o3`, optimisation level 3, takes 5,272 to 5,365 instructions for a request in place of 5,482 to 5,492. It was the weakest of seven and stayed
out of the race, which takes six.

No idea came into the range of 1 to 3 % that leads to a bundle, so there was no second race.

`even` found a fault of its own check. A loop that lost the race for a client counted it for a moment, and another loop then
handed its next client to the wrong side: 12 and 8 sockets in one run of `live spread`. Now a client counts from its accept on.

### The review of the closing round

Astra reviewed commit eb1a21ce against 697ca0d1 once. It reproduced each finding, those of the last two rows with made-up numbers.

| Finding | Repair | Test |
| --- | --- | --- |
| A loop is lost after it has sent a client to another loop and before it has counted it. That loop then counts one client too few for good. New with `even` | Each loop counts only the clients that it owns, and a queue counts for itself. The worker that takes a loop over counts them anew from what it finds, and wakes all loops | `live places` |
| A loop is lost while a client gets the place it waited for. The place stays taken for good. Older than this round | The same: no count is kept beside those of the loops | `live places` |
| A loop is lost while it gives a place back. The place is given back twice, and `-max-conns` admits one too many. Older than this round | The same | `live places` |
| A loop is lost before a new client is in a slot. The client stays open without service, and its place stays taken. Older than this round | The loop notes the descriptor right after the accept, and the next worker resets that client | `live places` |
| Exactly 4 GiB over TLS between two looks at the count were no progress for the idle clock. New with `lean` | The count is noted after each record | None. The case `live record` covers the clock itself |
| Bytes that wait for a client could not grow from just below 2 GiB, although the size fits. New with `lean` | The next size ends at the largest one | `unit limits_test` |

The first four need a check that fails in a few lines that have none. The test plants one there. It found no fault in the lengths of bodies
and tunnels, in the buffer that grows, in the settings as bytes in the C heap, or in the texts of the log.

### Where another program needs 10 % less

The [counts](../../docs/plans/port-comparison/counts-before-closing-round.md) of all four, line by line where Goose is not within 10 % of the best.

| Line | Goose | The best | Why, and what we did |
| --- | --- | --- | --- |
| S1max and S1, loop and state | 2,174 and 2,333 | 957 (Go), and Rust has 1,830 in S1max | The state is copied from shared memory and back for each event, so that a failed check costs one connection. `state` copied less of it, and the clock did not show it |
| S1max and S1, around the system calls | 536 and 647 | 247 and 496 (Go) | Each call goes through a table of the libraries, because Goose links none. No idea of the pool changes that |
| S1max and S1, bodies | 156 | 0 (Go, Rust) | Both count that work in another group. All together Goose needs the fewest |
| Comparing a head | 1,285 | 816 (Blood) | `compare` took fewer, and the clock did not show it |
| S2, crypto | 19,700 | 13,600 (Go) | Go has a library of its own. Ours is that of the system, and AES from OpenSSL cost more memory than it saved, see below |
| S2, reading and writing heads | 3,700 | 3,000 (Rust) | Under 2 % of the instructions of a tunnel. Not tried |
| S2, around the system calls | 3,000 | 2,700 (Go) | As in S1 |
| S2, set-up and end | 4,300 | 400 (Blood) | The groups end in different places: loop and set-up together are 14,100 here and 24,300 in Blood. Not tried apart from `state` |
| S2, all others | 2,300 | 500 (Go) | As above |
| S2, waits that may sleep | 7.19 | 4.49 (Go) | Go has 13.45 looks on top, so its calls to epoll are 2.5 times ours |
| S3 down, calls to epoll | 313 and 384 | 154 and 223 (Rust) | 160 calls of 7,677. A pause before a wait gained nothing in the other three |
| S3 up, all calls | 8,222 and 8,546 | 7,270 and 7,460 (Rust) | The head and the start of a body took two sends. `start` made it one, without a proven gain |
| S3 up, reads that found nothing | 1,024 | 823 and 671 (Rust) | The look at the server's connection before a request, after an event that named it. |
| S4 on one core, calls to epoll | 183 with 2.0 events | 6 (Rust) with 19.1 | It depends on the run: 55 with 11.4 events in ours. It seems that the proxy sleeps more often when it is quicker than the two ends. We did not prove it. At 183, waits are one of 15 calls |
| S4 on two cores, `splice` | 3,334 of 666 KiB | 2,394 of 919 KiB (Go) | Only 10 of 32 pipes of a loop had 1 MiB. `pipes` gave 14, without a gain. `even` divides the tunnels |
| Instructions without load | 656 | 134 (Rust) | The main thread looks once a second whether a password that was rejected has changed in its source. No scenario measures it |

### Answers to every idea of the pool

The pool is the six lists of the other three, [round one](../../docs/plans/port-comparison/ideas-round-one.md) to
[round six](../../docs/plans/port-comparison/ideas-round-six.md), our own of
[round one](../../docs/plans/port-comparison/ideas-goose-round-one.md) and
[round two with the last exchange](../../docs/plans/port-comparison/ideas-goose-round-two.md). "Had it" names the commit or idea that had it
already. Counts are from the development machine. Ratios are new over old with the interval of 95 %, from the race of round two on the
laptop: 12 blocks against 93f0dfbe. "Closing" marks what the closing round looked at again.

| Idea | Answer |
| --- | --- |
| **Requests** | |
| One buffer and one write for a response, one parser for plain messages, offsets for fields, buffers that a thread keeps | Had it. A small answer takes one `send`, `request-calls` |
| Field names as numbers, a bitmap for tokens, fewer passes, the date once a second, no general formatter for heads | Had it, `names` and the baseline |
| Epoll keeps a silent connection and reports changes, direct calls that cannot block | Had it since the baseline. Each socket is registered once |
| A loop handles whole requests, a connection stays on its loop, each loop is a thread of its own, accept on the loop | Had it since the baseline |
| With one core everything on the main thread | Had it in effect. The main thread sleeps in `sigwait`, and one loop does the work |
| The last request as a pattern, and with gaps, for answers too | **Adopted** as `pattern`. 14,550 to 5,550 instructions for a request, 15,559 to 6,034 with a changing field. S1max 1.105 [1.099, 1.121], and 1.120 [1.113, 1.134] with a changing field |
| Field lines like those of the last request are not parsed again, or line by line | Not tried beside `pattern`, which leaves no line to parse when it fits. It would help only heads with more than six gaps |
| A plain first answer of a connection goes the short way | `pattern` does that, because connections share their patterns |
| One lazy timer for a connection | Had it since the baseline. A timer is only moved to an earlier moment, and one that comes too early is set again |
| Groups of 16 requests, a look at the next connections, keep only spare buffers that take a whole read | Not tried. The loop takes up to 128 events for each call and has one buffer. The others gained nothing |
| Wait actively for 100 or 200 µs | Closing: tried, with one loop and 100 µs. The CPU for 1,000 requests at 2,000 a second is 5 times as high, 0.14 in place of 0.028 s, and 6.6 times with the delay of a LAN. Go saved calls through its runtime with it, and Goose has none |
| `io_uring` | Not tried. Rust's toy showed no gain over epoll |
| No look at the server's connection before a request | Not dropped. The look is free unless epoll has told of something, or a short receive was believed in the same turn |
| A new connection wakes one loop and not all | Had it since the baseline, with `EPOLLEXCLUSIVE` |
| One processor of the runtime while that is enough | Not practical. Goose has no scheduler of its own. Closing: one thread less, without the guardian of the loop, would save 1.8 % of S5. Then nobody can start a lost loop again at once |
| Give a new connection to the loop with the fewest connections | **Adopted** as `spread`, when the other loop had at least two fewer. Closing: **adopted** `even`, which takes a difference of one too |
| **Builds** | |
| Link-time optimisation, one codegen unit | Had it in effect: the compiler writes one C file. With the runtime in that file too (`--standalone`) 2.7 % fewer instructions for a request, before `profile`. Closing: beside `profile` it takes 4 to 7 % more |
| Optimisation level 3 | Tried, 5 % fewer instructions of 5,550, about 1 % of S1max. Closing: beside `profile` it saves 3 %, `o3`. Not raced |
| A build with a profile | **Adopted** as `profile`. A request takes 13,439 instructions in place of 14,490, a tunnel 50,966 in place of 52,932. S1max 1.030 [1.021, 1.040] |
| **Bulk data** | |
| `splice` for bodies and tunnels, a pipe only while data moves, a way back to copies | Had it, `pipes` of round one |
| The first read takes 16 KiB | Had it, `pipe::GLANCE` |
| The start of a body leaves with its head, and splicing begins at once | Had it for answers, `request-calls`. Closing: `start` does it for uploads. Not kept |
| An upload splices at once from 16 KiB on | Had it for bodies above 64 KiB. Smaller ones need at most four receives. S3 has bodies of 1 MiB, so no scenario would show it |
| Pipes of 512 KiB and 1 MiB | Tried as `pipes`, with half as many pipes. One core: S4 0.910 [0.884, 0.948], S3 0.944. Two cores: S4 takes 2.5 times the CPU, because one loop had most tunnels and too few pipes for them. **Adopted** as `pipes2`, which keeps the number of pipes and makes some larger. See below |
| A loop at its limit hands tunnels to one that sleeps | Not tried. It cost Blood 1.36 times the CPU. `spread` places connections before they have a state to move. Closing: `even` leaves no difference that a loop could hand on in S4 |
| Fewer wake-ups in S4, a pause before a wait, no send until the poller reports room | Not tried. The others gained nothing, and the last one broke TUNNEL-12 |
| **Slow clients** | |
| A bound on what waits for a client | Had it, `lowat`: 128 KiB, for downloads only, and lifted for much data in a tunnel |
| The bound grows and shrinks with the client | Not adopted. The fixed bound of 128 KiB cost S3 nothing in round one, and the rest of S6 was on the other side of the proxy |
| The receive buffer on the side of the server is held while the client is slow | **Adopted** as `hold`. Peak of S6 0.290 [0.288, 0.291], from 80 to 23 MiB |
| Ask once after 256 KiB how much is unsent | Not adopted. The bound comes from the listener and needs no call |
| A bound of 32 KiB, larger steps, forget the room after a body | Not tried, the others gave them up. `hold` first forgot the client after each body, and S3 then took 1.21 to 1.27 times the CPU here |
| Closing: the hold starts with the first room of a client, ends after a wait of 1 ms, and comes back, or follows a look after 256 KiB | Had the idea as `hold`, which starts with the connection and ends when the client has shown that it is quick. S6 peaks at 23 MiB, and Go and Blood have 33 and 31 with these forms. Without the way back a client that is slow after a quick answer has the bound and not the hold. No published scenario has one |
| **Open tunnels** | |
| No buffer in a silent tunnel, one for each thread, only descriptors, one loop for all tunnels, no task and no timer thread | Had it since the baseline |
| State of rare steps only while they run, what only the exchange needs leaves the record, a table for tunnels that rest, a small task for each tunnel | **Adopted** as `desk`. A silent tunnel keeps 512 bytes in place of 1,232. S5 0.924 [0.922, 0.925], from 8.70 to 8.10 MiB with 1,000 tunnels. Closing: **adopted** `lean`, with 424 bytes |
| Give back the memory of a burst, empty buffer pools, give up the pages of the program file | Tried in round one: `malloc_trim` after a login brought nothing. A tunnel of a burst leaves no buffer. Closing: tried again, with `trim_memory` in the main thread too. It gives back 100 KiB of 8.1 MiB alone, and 30 beside `lean`. Not kept |
| **New tunnels** | |
| Tokens from fixed parts, the AP-REQ from libkrb5 with our own SPNEGO, the token on the serving thread, a buffer that fits | Had it, the baseline and `token` |
| Options inherited from the listener, fewer calls at the start and the end, `accept4` | Had it, `tunnel-calls` |
| `poll` before `accept`, one waker, TCP_INQ | Not practical. The loop accepts only after an event, once, so it finds somebody unless another loop was faster |
| A first read right after the accept | Had it since the baseline. A new socket counts as readable |
| Log lines written in one place | Had it. A line is one `write` from the loop, and a tunnel has one |
| Random bytes from the kernel, one `getrandom` for a token | Had it: 1.02 calls for a tunnel |
| The last ACK of the handshake leaves with the first data | Tried as `quickack`. No gain, one call more. Not kept |
| Closing: options from the listener, the address from `accept4`, a failed connect from epoll, the last end from `close` | Had it, `tunnel-calls`: 31.8 calls for a tunnel, where Blood went from 43 to 35 |
| Set up tunnels in the loop, a way for plain CONNECT without a general parser | Had it since the baseline. `pattern` leaves CONNECT to the parser, whose share of S2 is 4 % of the instructions, together with the writer |
| **Start** | |
| The key of the password from OpenSSL, single steps of SHA-1, in a keytab in memory | Had it, `key` |
| The key that proves the login also opens the reply | Had it. The keytab serves both. S8 takes 21.7 million instructions, about one derivation |
| AES from OpenSSL for tokens | Closing: tried in a small program. Encryption and checksum of an authenticator take 0.36 µs in place of 1.47, which is 0.8 % of S2 CPU. OpenSSL takes 248 KiB for its start, 3 % of S5. Not kept. libk5crypto has its own AES here, unlike what this line said before |
| No Multipath TCP on the listener | Never had it |
| Fewer libraries at the start, loops before other tasks | Closing: the relocated pages of libcrypto are 380 KiB of S5 and those of libssl 56. Not practical: Goose opens each library that the program can reach before main, never closes one, and cannot call the address that `dlsym` gives |
| **Conventions as types** | Mostly had it: numbers for names, methods, stages and causes are enums, and a `match` must name each one |

### One loop got nearly all clients

The race showed 0.49 of two cores for S4, which is one core of the two. Epoll wakes a sleeping loop for a new client, and it is
often the same one. Sockets of the two loops in six runs or more on two cores, two of each being the loop's own:

| Scenario | Before, worst run | With `spread`, worst run |
| --- | --- | --- |
| S4, 16 tunnels | 34 and 2 | 20 and 16 |
| S3, 16 connections | 34 and 2 | 20 and 16 |
| S1max, 64 clients | 2 and 130 | 68 and 64 |

Now each loop counts its connections in the shared memory. The loop that accepts a client hands it to another one that has
at least two fewer, through a queue in the hub and the eventfd that wakes that loop. A difference of one stayed until `even`, so most
clients cost no wake-up. A loop that is adopted keeps its queue. S2 takes as many system calls as before, 32.0 for a tunnel.

### Why `pipes` was slow on two cores, and `pipes2`

`pipes` gave each of two loops 16 pipes of 1 MiB in place of 32 of 256 KiB. With all 16 tunnels of S4 on one loop, both
directions of each want a pipe, so half of them found none and copied. `pipes2` keeps 32 pipes of the old size for each
loop, and makes the first ones 1 MiB as far as half of the user's 64 MiB allows: 32 with one loop, 10 with two, 3 with
three. Calls for a GiB, with the 16 tunnels forced on one of two loops:

| | `recvfrom` | `sendto` | `splice` |
| --- | --- | --- | --- |
| `pipes` | 5,629 | 5,678 | 2,939 |
| `pipes2` | 93 | 71 | 7,383 |

With the tunnels spread, S4 takes 5,431 calls of `splice` on two cores in place of 9,816. On one core S4 takes 4,331 in place
of 9,301, and S3 4,543 in place of 8,558.

## Proof tools

What there is: bounds, overflow and tag checks at run time (`--debug` adds the last two), `goose check --claims`, which
says which checks the compiler has proved and what may abort, and `requires` and `ensures` clauses.

What Goose lacks, compared with other languages:

- a tool that explores the interleavings of threads, and a detector of data races
- a fuzzer guided by coverage, and a library for property tests. Ours make their input themselves
- sanitizers, and a check of the calls into libraries
- a report of memory that was never freed in the C heap
- a prover for the state machines. The breaker is compared with a model on random walks instead, and
  the tunnel with a model on every sequence of four events

## What is not proved

- FEAT-AUTH-10 is about macOS. This version runs on Linux only.
- FEAT-RULE-67 does not apply: the tickets are private to the process, and `kinit` cannot replace them.
  It applies as soon as the proxy reads a ticket cache from a file.
- That there is no data race. No tool looks for one, and the review did not get to it. The only shared memory is the hub behind its mutex.
- That the compiler is right about this source. The search for patterns knows only the faults that its own
  tests list.
- How the foreign functions use what they get: lifetimes, and which side frees. That was read, and not tested.
- That a long run loses no memory in the C heap.
- The logins against another KDC than that of MIT Kerberos.

## Ideas, not used so far

- A head is copied three times on its way: to the scan, to the parser and to the output.
- The hub is copied in and out as a whole under its mutex. Most requests need three fields of it.
- `SSL_MODE_RELEASE_BUFFERS` for idle tunnels over TLS.
- Each step copies the connection and its frame, about 1.2 KB, in and out.
- `-march` through the C compiler.

## Known weaknesses

- Two tokens can have the same time and microseconds, against BREAKER-11. It takes a clock that was set back into the very second
  of a token that was made 1,000,000 tokens, or a multiple of it, earlier. The microseconds count the tokens of the process.
- A worker that is lost leaves the TLS session and the buffers of the lost connection in the C heap.
- The pipes count against a limit of the user as long as they are open. Beyond it Linux makes them small, and
  tunnels get slower. Several busy proxies of one user can reach it. FEAT-TUNNEL-3 failed for this
  reason once, beside a run of `conform`: 513 calls instead of 65. 1,100 open pipes of another process show the same.
- A login thread that is lost does not free its libkrb5 objects, and does not wipe its copy of the password.
- The place of a name lookup is lost if its thread breaks a check. There are 64 places.
