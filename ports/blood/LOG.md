# Running log of the Blood port

Blood 0.0.23. Newest entries last. The final report compares this log with the ones for Go and Rust.

## C and FFI

| What | Lines or calls | Why |
| --- | --- | --- |
| `krb5_shim.c` | 182 lines, 4 functions | MIT Kerberos hands out structs, macros and pointers to pointers. The shim turns them into an integer handle, two buffers and an error text. |
| `proxy_krb_setup` | 1 call, before any thread starts | It sets `KRB5_CONFIG`; `setenv` is not thread-safe. |
| `proxy_krb_login`, `_token`, `_free` | 3 calls, one task | One password login, one SPNEGO token, release. |
| `setsockopt` | 4 calls | Keep-alive times and a reset on close; `std.sys.Net` has neither. |
| `getpeername` | 1 call | `std.sys.Net.accept_nonblocking` does not return the client's address. |
| OpenSSL 3, in `tls.blood` | 29 functions, no C of ours | TLS to the upstream proxy. `pkg/tls` is unaudited by its own account. Fifteen calls set up or release a context or connection, five move bytes (`SSL_connect`, `SSL_read`, `SSL_write`, `SSL_shutdown`, `SSL_has_pending`), and the rest read state and error texts. |
| `BIO_number_read`, `BIO_number_written` | 2 of those 29 | They count bytes on the wire. A half-received TLS record is progress, so it must keep an idle tunnel open (FEAT-TLS-3). |
| `signal` | 1 call | OpenSSL writes with `write`, which raises SIGPIPE on a closed connection. |
| `socketpair`, `TLS_server_method` | tests only | A real OpenSSL peer without loopback TCP. |

## What was hard

- **SPNEGO refused a good credential.** A credential from `gss_krb5_import_cred` gave `SPNEGO cannot
  find mechanisms to negotiate`. `gss_acquire_cred_from` with the SPNEGO mechanism and a named
  memory cache works.
- **MIT Kerberos reads a missing configuration file as an empty one.** The proxy started and would
  have failed at the first login. FEAT-CLI-21 caught it; the proxy now reads the file first.
- **A task may only borrow `Shareable` values.** A `linear struct` made of channels is not
  shareable, while the same struct without `linear` is. Values that a task must own travel through
  a channel or a `Mutex`.
- **A test layer cannot borrow a local.** The scripted KDC keeps its state inside the layer and
  offers a second service to steer it, as `std.sys.Clock.Test` does.
- **Two builds at once in one checkout cancel each other** (`source was superseded by a newer
  owner`). Conformance runs for several slices have to take turns.
- **`try` wraps exactly one failure type, and `?` is refused while a linear value is held.** Start-up
  does everything that can fail before it opens the poller.
- **There is no formatter.** `blood` says `formatting is not implemented yet`, so the `format` step
  of `lab check` only refuses tabs and trailing white space.

## What found the faults

| Fault | Found by |
| --- | --- |
| A Kerberos handle or descriptor left open on an early return | the checker, each time (`linear_not_consumed`) |
| State shared between tasks without a lock | the checker (`worker_violation`) |
| Effects that a function names and does not use | the linter (`unused_needs`) |
| Listener refused port 0; missing Kerberos file accepted; 1 MiB limit on heads below what Go takes; no `proxy request` debug line | the contract, first full run |
| A server connection taken from the idle list had serial 0, so its event token could equal that of the listener | reading the code; no test and no lab case had failed |
| Each event loop kept its own accept back-off, so the second loop started again at 5 ms | the contract (FEAT-LOG-8), with two loops |
| A success in one loop reset the back-off that another loop was raising | the contract, one run in several |
| A negative Max-Forwards passed on, empty host in `CONNECT :443`, no limit on a complete response head, sessions left behind by a failed poller, smallest duration refused, lengths above 18 digits refused | the review bot on the pull request |
| With `-max-conns` reached and one client waiting, two loops used 2.8 s of CPU in 2 s, because a loop that found the house full woke every loop, itself included. Now 0 ms in 2 s | writing `house_tests.blood`, the model of that protocol. No contract case saw it then; FEAT-LIMITS-1 does now |
| A fraction of a duration cut at nine digits; an integer flag out of range called a parse error; a bracket accepted in a port | the helper's tests with Go's vectors |
| A busy tunnel kept every byte it had sent until its buffer ran empty; an upstream connection taken up again after a direct one was used as a direct one; no response timeout after an early answer, and a wrong one after `100 Continue`; the read timeout cut a response that a slow client was still reading; a request admitted between the signal and the letter to the loop; a debug line with the password of a URL; a trailer passed on although `Connection` named it | the adviser's review, with a failing test for each |
| Shutdown waited for a blocked name lookup: 19.5 s with `-drain-timeout 2s`, now 2.0 s | the adviser's review, by reading; measured here |
| TLS reads or writes that wait for the other direction could spin or stall; a zero byte in a password hid which password was refused | the adviser's review, by reading; not reproduced |
| No `Date` added to a final or interim response without one, an unsolicited 101 passed on, a body in the error for a HEAD request | the second and third reviews of the contract; the lab cases showed all of them |
| A tunnel stayed open while one side took nothing, as long as the other direction moved; both own tests of a stalled reader had a silent reverse direction | a new lab case with a TLS upstream that sends and never reads |
| Lane tests over loopback TCP failed under load | repeated runs; they now use Unix socket pairs |

## Proofs

| What | How far |
| --- | --- |
| Circuit breaker, the shipped code | every order of failures, successes and waits, for thresholds 1 to 3 |
| Tunnel, the shipped session code | all 576 states with up to 3 bytes each way: no byte lost, doubled or swapped, no end before the last byte, closed only when both sides have ended |
| Full house and shutdown, a hand-written model of `lane.blood` | all 4,960 and 11,376 states for 1 and 2 places, two loops and four clients |
| Request heads | 2,500 trials a run, and 35,652 fuzz cases in 30 s: the parser never traps, and the next hop reads a forwarded request with the same framing and one `Host` |
| Bodies | 2,500 trials each: the same output however the input is split, and chunked output decodes to the input |

Each model has a broken variant that the checker must refuse, so a model that proves nothing shows.
The model of the full house also corrected the author: a comment said that the order of two steps
mattered, and the checker found no difference.

There is no linearizability check. The state that the loops share is three atomic counters or flags
and one mutex around the accept back-off. The model covers the counters, not the running code.

The first full run of the contract against the event loops, before any fix, passed 88 of the 91
required wire rules. The other three need TLS to the upstream.

## Several event loops with a slow login

`tools/slow_login.py` holds every KDC answer back by one second. Six requests wait for that login
while eight tunnels echo 512-byte messages and new tunnels keep opening. One run each, on a laptop
that was doing other work, with a Python client that is itself a large part of each time:

| Event loops | Login | Echo p50 | Echo worst | Connect worst |
| --- | --- | --- | --- | --- |
| 1 | 3060 ms | 2.1 ms | 24.6 ms | 15.5 ms |
| 2 | 3087 ms | 2.0 ms | 45.3 ms | 25.8 ms |
| 4 | 3091 ms | 2.4 ms | 34.8 ms | 23.9 ms |
| 2, no delay | 129 ms | 2.9 ms | 29.1 ms | 22.7 ms |

With two loops the CPU time split 500 ms to 440 ms. All four runs ended with exit status 0.
