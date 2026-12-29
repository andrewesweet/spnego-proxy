# Can the proxy be written in Goose?

Small programs that answer the six questions in `docs/plans/port-comparison/goose.md`. They are a test, not the port.

```sh
flock /tmp/spnego-proxy-lab.lock spikes/goose/run.sh
```

It needs Goose, clang 20, Go, the MIT Kerberos and OpenSSL 3 libraries, and unprivileged network namespaces.
`GOOSE=/path/to/goose` tries another compiler.

## Answers

| | Question | Answer | Number |
| --- | --- | --- | --- |
| 1 | An event loop serves 1,000 tunnels | go | 1,000 and 4,096 tunnels in one thread, every byte right, 3.3 and 6.8 MB of memory |
| 2 | Kerberos login and token | go | login in 7 ms while the loop runs on, 26 µs for each token |
| 3 | A failed check spares the others | go, within limits | 1,000 of 1,000 tunnels go on, and 100 losses under load cost no byte |
| 4 | Address space | go, with smaller stacks | 8 workers need 381 GB with 2 GB stacks, 4.3 GB with 16 MB stacks |
| 5 | Tunnel bytes stay in the kernel | go | 0.13 s of CPU for each GiB, against 0.29 s with a copy |
| 6 | TLS to an upstream | go | 200 sessions verify the name, longest step of the loop 2.2 ms |

Our own C: **no function, no line**.

## 1. The event loop

`tunnels.goose`, `relay.goose`. Each connection is a coroutine, which yields until epoll reports its socket. One thread
runs them all. An idle tunnel holds its two sockets and nothing more. A pipe belongs to it only while bytes wait there.

## 2. Kerberos

`login.goose`, `krb.goose`, with the MIT KDC of `spikes/kerberos`. A login blocks, so it runs in a worker, and an eventfd
wakes the loop when it is done. The ticket stays in a `MEMORY:` cache. The token is SPNEGO, and `spikes/kerberos/verify.c`
accepts it. A wrong password, an unknown service and an absent KDC each give the text of the library.

## 3. A failed run-time check

`contain.goose` breaks one connection on purpose, with an index out of bounds.

| What contains it | The other connections |
| --- | --- |
| nothing | all closed, the process ends |
| `thread_spawn_contained` alone | those of the same worker hang for ever, and their sockets leak |
| the same, and `close_range(CLOSE_RANGE_UNSHARE)` in the worker | those of the same worker are closed by the kernel |
| the same, and a new worker that adopts the sockets | **all go on**, only the broken one is closed |

For adoption, each worker keeps a journal in memory from `mmap`: its epoll descriptor, the connection that runs, and for
each connection its sockets and pipes. Goose does not free that memory with the worker. A request head stays in the
socket (`MSG_PEEK`) until it is whole, and tunnel bytes wait in pipes, so nothing that counts is lost with the worker.
A guardian thread starts the next worker. It took over up to 1,000 tunnels in less than 1 ms in the median and 4.8 ms at
worst, in 300 losses under load.

A state that would be lost, such as a TLS session to the upstream in the middle of its handshake, is lost with its
connection. The port must keep such states few, or put them in the journal.

**Not contained**, the whole process ends: overflow of a data stack or of the native stack, `exit()`, a bad pointer in a
library, and a thread or a stack that cannot be made. `beyond.goose` shows them. A service manager must restart the
process for these. Limited arrays (`T[..N]`) and no unbounded recursion avoid the first two.

`abortfree fn` is not needed for this. It would prove that a function cannot fail a check. Adoption handles the failure.

## 4. Address space

A loop with coroutines needs the same number of stacks for one connection as for 4,096: 13 for the main program, 11 for
each worker and 10 for each guardian. A worker for each connection is possible as well: 4,096 of them, with four
growing arrays each, took 34 TB of address space, 174 MB of memory and 57,516 mappings. The usual limit is 65,530
mappings, so this is the end of that road.

Without a limit, 2 GB for each stack does no harm, also in a container with 64 MB of memory (tried by hand with podman,
peak 10 MB). Under `ulimit -v` it fails at the start. The compiler halves the size when a reservation fails, but that
did not save it. For 8 workers, 8 guardians and the main program:

| `--stack-reserve` | Address space | Least limit that worked |
| --- | --- | --- |
| 2G | 381 GB | none of 32, 8, 2 GB |
| 64M | 13.2 GB | 32 GB |
| 16M | 4.3 GB | 8 GB |
| 1M | 1.6 GB | 2 GB |

The size is fixed when the program is built. **Use 16M**: a value larger than that is a defect in a proxy.
Strict overcommit (`vm.overcommit_memory=2`) was not tried.

## 5. Splice or copy

16 tunnels, 8 GiB for each run, one thread, median of three runs:

| | Gbit/s | CPU s/GiB |
| --- | --- | --- |
| `splice` | 63.9 | 0.133 |
| copy through Goose, 16 KB buffers | 29.1 | 0.294 |

With 4,096 tunnels that are all busy, both cost the same, 0.65 s/GiB. The likely reason is that the kernel lets a user
without privileges have only 16,384 pages in pipes (`fs.pipe-user-pages-soft`), which is 1,024 full pipes. Later pipes
are tiny. The relay here also keeps its pipes after a peak: 3,520 idle pipes after that run. The port should have a
fixed number of pipes, and copy when none is free.

## 6. TLS to an upstream

`upstream_tls.goose`, `ossl.goose`. A non-blocking socket below `SSL_connect`, one coroutine for each session, the
name checked by `SSL_set1_host`. A wrong name, an unknown authority and a server without TLS are refused with the text of
OpenSSL. A silent server times out while the others go on.

## C that the port cannot do without

None. `extern "libX.so.N"` binds a library by its name, without a header, a link option or C. `reach.goose` tries each
form that the proxy could need, and all of them work:

| Need | How, in Goose |
| --- | --- |
| a structure that C fills | a `struct` with explicit `pad`, by reference |
| `errno` | `__errno_location` |
| a pointer to a pointer | a `u64&` |
| a list that C owns | `memcpy` from the address |
| a structure that points into Goose storage | the address comes from `memmove(x, 0, 0)`, which returns its first argument |
| a variadic function, such as `fcntl` | `syscall()`, which is not variadic in glibc |
| a signal | `signalfd` |
| a handle that lives long | a `u64` |
| a function of a library as an argument | `dlsym` |

**What does not work is a callback.** C cannot call a Goose function that Goose code waits for: `callback.goose` ends
with an error. The proxy needs no callback. The Kerberos prompter is NULL because the password is an argument, and
OpenSSL checks the certificate without one.

So we would have to ask for C only for one of these: a library that insists on a callback, memory shared with the kernel
that needs atomic access (`io_uring`), or a variadic function with a floating-point argument.

Three rules replace the safety that a C compiler with headers would give:

- `layout_test.c` compares our structures with the C headers. It is a test and not part of the program. The port needs
  the same in its CI, because a wrong declaration is not an error in Goose.
- C writes into Goose storage only through a reference argument, never through a stored address. The optimizer of Goose
  relies on it.
- Storage behind a stored address must outlive its last use.

## Compiler

The programs run the same with the tag `v2026.7` and with commit `939062aadc8cc6665e9947b2eaf7f3f89cd00f36`
(2026-12-28, 142 commits later). **We recommend the commit**, because the tag has defects that give wrong results
without an error.

The project added 111 test programs of its own after the tag. With the tag, 31 of them print something wrong or crash.
With the commit, 15 of the 31 are right. One of these matters most here: a coroutine that keeps a local array over a
`yield`. For the fixture `coro_fill_in_place` the tag prints `249149838991705` in place of `42`.

16 are still wrong at the commit, and the project marks them as known. The port must avoid their patterns:

- `break`, `continue` or `return` inside an expression that builds an array or a second result;
- a new target for a reference or a slice inside the `for` that walks over it, or before a `defer` that reads it;
- a length read from a row of an array that may be empty.

At that commit the CI of the project is green on Linux, macOS and Windows, and red for its job with the address and
undefined-behaviour sanitizers.

