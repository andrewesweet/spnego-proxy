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
- **There is no formatter.** `blood` says `formatting is not implemented yet`, so the `format` step
  of `lab check` only refuses tabs and trailing white space.

## What found the faults

| Fault | Found by |
| --- | --- |
| A Kerberos handle or descriptor left open on an early return | the checker, each time (`linear_not_consumed`) |
| State shared between tasks without a lock | the checker (`worker_violation`) |
| Effects that a function names and does not use | the linter (`unused_needs`) |
| Listener refused port 0; missing Kerberos file accepted; 1 MiB limit on heads below what Go takes; no `proxy request` debug line | the contract, first full run |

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
