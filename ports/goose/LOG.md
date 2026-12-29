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
- **Plain tunnels use `splice`.** A pipe belongs to a connection only while bytes wait in it. The number of
  pipes is fixed at the start, so that a tunnel works without a free descriptor. Without a pipe it copies.
- `--stack-reserve 16M`: the default reserves 2 GB of address space for each data stack, and a process with
  many threads can meet a limit there.

These belong to the design. They were not chosen by measurement of the finished proxy.

## Foreign functions

Goose has no `unsafe`. Its counterpart is a call into a library, where no check of the compiler reaches.
The sources declare 151 functions in five libraries: libc 76, libkrb5 42, libssl 24, libcrypto 8, libresolv 1.
They call them at 249 places. There is no C in the proxy. `tests/layout.c` and `tests/constants.sh` compare the
declared structures and numbers with the C headers. `tests/signatures.py` compares the
result and the parameters of each function with the headers, by size and as a number or a pointer. One function,
`krb5_set_debugging_time`, is exported by MIT but in no header. Only the test of the authenticators speaks for it.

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

**Planted faults.** `test.sh faults` plants 38 faults, one at a time. First every check has to pass without a fault. Then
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

## Ideas, not used in the baseline

- A head is copied three times on its way: to the scan, to the parser and to the output.
- Every receive goes on until `EAGAIN`. A short receive says the same with one call less.
- The hub is copied in and out as a whole under its mutex. Most requests need three fields of it.
- `SSL_MODE_RELEASE_BUFFERS` for idle tunnels over TLS.
- Each step copies the connection and its frame, about 1.6 KB, in and out.
- `-march` and profile-guided builds through the C compiler.

## Known weaknesses

- A worker that is lost leaves the TLS session and the buffers of the lost connection in the C heap.
- The pipes count against a limit of the user, whether they are used or not. Beyond it Linux makes them small, and
  tunnels get slower. Many proxies of one user reach it, or one with more than 64 loops. FEAT-TUNNEL-3 failed for this
  reason once, beside a run of `conform`: 513 calls instead of 65. 1,100 open pipes of another process show the same.
- A login thread that is lost does not free its libkrb5 objects, and does not wipe its copy of the password.
- The place of a name lookup is lost if its thread breaks a check. There are 64 places.
