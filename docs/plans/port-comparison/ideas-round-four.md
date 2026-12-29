# Shared ideas from round four

Every idea of round four, kept or not. [optimise.md](optimise.md) says how each thread answers them:
adopted, already had it, tried without a gain, or not practical in this language. An answer needs evidence
and does not use up the round's allowance. The lists of [round one](ideas-round-one.md), [round two](ideas-round-two.md)
and [round three](ideas-round-three.md) stay open for ideas that a thread has not adopted.

The numbers are ratios, new over old, with 95 % intervals, from filter races of 6 to 14 blocks on the laptop, on one core
unless the row says otherwise. They show where to look and prove no gain.

## Measured on the laptop

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| After four plain requests in a row a client moves to an event loop, which handles whole requests and short answers itself and gives everything else back to the general path | Go | S1max 1.299 [1.285, 1.303], S1 CPU with the LAN delay 0.966 [0.930, 0.992] | yes |
| A loop at 90 % of its CPU hands tunnels with about half of the bytes to a loop that sleeps | Blood | Time of S4 on two cores 0.733 [0.720, 0.879], its CPU 1.363 [1.189, 1.382] | yes |
| What only the exchange needs leaves the record when the tunnel opens | Blood | S5 control group 0.959 [0.955, 0.967] | yes |
| PBKDF2 and AES from the public API of OpenSSL in place of the Kerberos library's own | Blood | S8 0.967 [0.958, 0.989], S5 control group 1.031 [1.024, 1.033] | no |
| An upload splices at once if 16 KiB or more are missing | Rust | S3 upload CPU 0.916 [0.907, 0.926] | yes |
| The table of resting tunnels passes messages on, and a tunnel starts only for steady traffic | Rust | CPU of the whole S5 run 0.121 s instead of 0.147, median echo 0.795 [0.609, 1.043]; on two cores the echo took 1.359 [0.938, 2.089] | yes |
| One timer that rings before all limits, so that a new limit wakes no thread | Rust | S2 CPU on two cores 1.032 [0.961, 1.106], although the wake-ups for each tunnel fell from 2.9 to 0.7 | no |

Go's S1max idea is the largest gain of the round. A possible cost in the p99 of S6 did not come back in a
[session of its own](results-round-four.md).

## Tried on a development machine and dropped before a race

| Technique | Language | Why |
| --- | --- | --- |
| Fewer wake-ups between two loops in S4 | Go | Thread switches fell from 28,000 to 11,600 and the CPU stayed level |
| Empty the buffer pools after a burst | Go | 2 % of S5 |
| Drop the look at the upstream connection before each request | Go | 2.6 % of S1max, and more requests would meet a dead connection |
| Read into one buffer that is cleared once | Blood | `recv` cleared nothing, so it only added a copy |
| A bulk loop pauses 50 µs before it waits | Blood | 14 % fewer waits, the same CPU |
| After a full socket, send only when the poller reports room | Blood | Linux reports room only when a third of the buffer is free. Bytes waited until the idle limit, against TUNNEL-12 |
| Give the pages of the program file back | Go, Blood | The control group does not change |

## Facts for everybody

- **A short read is not always the last byte.** A read ends at an urgent mark, and bytes may wait behind it. Rust's library took
  the short read for an empty socket.
- **A socket reports a reset only once.** Whoever reads it has to pass it on. Go's log said `EOF` for such a reset, and Rust's
  table had to hand the error to the tunnel. `FIONREAD` counts waiting bytes and leaves the error in place.
- **A table or loop that serves many tunnels has to look at the clocks after each batch.** With 600 busy tunnels and little CPU its queue is
  never empty. Rust's silent tunnels outlived their limit until it did.
- **If an answer arrives while a request is still being written, read it.** A server may refuse early and take no more of the
  request.
- **A tunnel that changes its thread takes its limits along.** Three of Blood's faults came from that move.
- **Kernel memory of a socket is about 3 KiB**, measured by Go and by Blood. No proxy can save it.
