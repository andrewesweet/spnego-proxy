# Shared ideas from round two

Every idea of round two, part B, kept or not. [optimise.md](optimise.md) says how each thread answers them:
adopted, already had it, tried without a gain, or not practical in this language. An answer needs evidence
and does not use up the round's allowance. The list of [round one](ideas-round-one.md) stays open for ideas
that a thread has not adopted.

The numbers are ratios, new over old, with 95 % intervals. Each comes from a filter race on the laptop, six
blocks, on one core unless the row says otherwise. They show where to look and prove no gain. "Shared" means
that the idea came from the first list.

## Requests

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Read, write and peek at a socket with direct system calls that cannot block, without the notice to the scheduler of the language | Go | S1 CPU 0.798 [0.766, 0.860], S1max 1.110 [1.070, 1.118] | yes |
| With one core configured, run everything on the main thread, so that no second thread is woken | Rust | S1max 1.081 [1.054, 1.093] | yes |
| Build with a profile taken under the lab's own kind of load (shared) | Blood | S1max 1.083 [1.051, 1.107], S1 CPU 0.887 [0.859, 0.936] | yes |
| Read a head with fewer passes and save one call for each request | Blood | S1max 1.044 [1.032, 1.073] | yes |
| Write heads without the general formatter, over the next row | Rust | S1max 1.039 [1.020, 1.062] | yes |
| Compare known field names by a bit, format Date once a second (shared) | Rust | S1max 1.027 [1.014, 1.034] | with the row above, 1.067 together |
| Rewrite plain heads with fewer steps (shared) | Go | S1max 1.031 [1.004, 1.045] | yes |

## Bulk data

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Pipes of 256 KiB instead of 64, at most 128 of them | Rust | S4 CPU 0.742 [0.721, 0.754], S3 0.801 and 0.807 | yes |
| Pipes of 512 KiB instead of 256, at most 64 of them | Rust | S4 CPU 0.942 [0.929, 0.962], S3 down 0.950 [0.930, 0.999] | yes |
| Pipes of 512 KiB instead of 64, the first 16 of each event loop | Blood | S4 CPU 0.758 [0.702, 0.779], S3 0.778 and 0.782 | yes |
| Pipes of 1 MiB instead of 512 KiB, for tunnels only | Go | S4 CPU 0.938 [0.907, 0.975]. Bodies gained nothing | yes |
| Take 16 KiB with the first read of a message instead of 64, so that more of a long body stays in the socket for splice | Blood | S3 0.950 [0.903, 0.976] and 0.959 [0.873, 0.986] | yes |

## Open tunnels

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Serve all open tunnels from one event loop instead of three goroutines each | Go | S5 memory 0.491 [0.478, 0.507] | yes |
| Keep only the descriptors of an open tunnel's sockets | Go | S5 memory 0.854 [0.834, 0.877] | yes |
| Return the memory of a burst to the system once it is over | Go | S5 memory 0.812 [0.794, 0.823] | yes |
| Allocate state of rare steps only while they run, and let the relay borrow the connections | Rust | S5 memory 0.649 [0.638, 0.661] | yes |
| The same: state exists only while it is used | Blood | S5 memory 0.894 [0.871, 0.919], S1max 0.981 [0.964, 0.992] | yes |

## New tunnels and tokens

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Set up a tunnel with fewer allocations, one watcher for all clients, and socket options inherited from the listener | Go | S2 CPU 0.924 [0.878, 0.943] | yes |
| Build tokens from the fixed parts of the first (shared). The library still encrypts, so every encryption type works | Rust | S2 CPU 0.946 [0.885, 0.968] | yes |
| Make the token in the event loop, with a buffer that fits the token (shared) | Blood | S2 CPU 0.926 [0.888, 0.989], S5 memory 0.982 [0.968, 1.003] | yes |
| Accept on a worker thread instead of the main thread | Rust | S2 CPU 0.962 [0.902, 0.999], on two cores 0.789 [0.746, 0.811] | yes |
| Socket options inherited from the listener | Rust | S2 CPU 0.990 [0.965, 1.028] | no |
| The same with `accept4` and no second wake-up | Blood | S2 CPU 0.963 [0.932, 1.015] | no |
| The row above, and a first read right after the accept | Blood | S2 CPU 1.042 [0.963, 1.062] | no |

## Start-up and event loops

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Take random bytes from the kernel instead of a library that collects them from CPU jitter | Rust | S8 0.643 [0.629, 0.652] | yes |
| Give a new connection to the event loop with the fewest connections (shared), two cores | Blood | S1max 1.018 [0.993, 1.103] | no |

## Facts for everybody

- Linux gives the pipes of one user 64 MiB together. Above that, new pipes are tiny. Limit the number of
  large ones and use the size that the kernel granted.
- Own replacements for parts of a standard library brought most of the round's faults. An event loop
  that is always busy must still look at its clocks. An answer that arrives in the same turn as the end
  of a limit must not count. Bytes in the kernel's send buffer have not reached the server yet.
- A server may read a refused upload to its end before it completes the refusal. End the proxy's side
  only when the answer has paused for 5 s, or for half of a shorter `-response-timeout`. Never do it for an answer
  that only the end of the connection ends.
- If a stop cuts a TLS record in half, a FIN behind it is an error for an OpenSSL server, which then
  cannot finish its answer. Blood completes the record first. Go and Rust end the transport.
- Fewer system calls did not show as less CPU time in two ideas of Blood and one of Rust.
- A buffer sized for a usual token is too small for a user with a very long name.
- Linux can reset a new connection by itself if the last ACK of the handshake and the first data arrive
  together and two CPUs handle them. A connection from the proxy to its upstream can meet this too. Without
  the separate ACK (`TCP_QUICKACK` set to 0 before `connect`) a test without a proxy had 0 resets in 2.3
  million connections, and 20 in 1.8 million with it. A connection to a client cannot be protected.
  It is a fault of the kernel. Commit 1532ed0d0753 (`inet: Avoid ehash lookup race in inet_ehash_insert()`)
  repairs it. The first versions with it are 6.19, 6.12.63 and 6.6.120. The race laptop has 6.6.87.2 and lacks it.
  Ubuntu's 6.8.0-163 has it, and still reset 37 of 11.1 million connections. So the fix does not end every case.
