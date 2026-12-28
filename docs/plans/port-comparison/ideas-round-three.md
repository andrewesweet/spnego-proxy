# Shared ideas from round three

Every idea of round three, kept or not. [optimise.md](optimise.md) says how each thread answers them:
adopted, already had it, tried without a gain, or not practical in this language. An answer needs evidence
and does not use up the round's allowance. The lists of [round one](ideas-round-one.md) and
[round two](ideas-round-two.md) stay open for ideas that a thread has not adopted.

The numbers are ratios, new over old, with 95 % intervals, from filter races on the laptop: six blocks, on one core
unless the row says otherwise. They show where to look and prove no gain. "Shared" means that the idea came
from an earlier list.

## Requests

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| One lazy timer for a connection, and no two-way exchange for a request without a body | Rust | S1max 1.051 [1.031, 1.077] | yes |
| One pass that finds the lines of a usual head; every other head takes the general path | Rust | S1max 1.034 [1.007, 1.057] | yes |
| Build with a profile taken under the lab's own kind of load (shared) | Rust | S1max 1.039 [1.018, 1.059] | yes |
| The same | Go | S1max 1.012 [0.980, 1.021] | no |
| A runtime for each thread, two cores | Rust | S1 CPU 1.021 [0.969, 1.070] | no |
| The poller reports changes and not states | Blood | S1max 1.018 [1.003, 1.025], S4 CPU 1.045 [0.978, 1.058] | no |
| A busy loop finishes requests in groups of 16 | Blood | S1max 1.005 [0.995, 1.011] | no |
| Keep only spare buffers that take a whole read | Blood | S1max 0.980 [0.964, 0.994] | no |
| Look at the next connections before their turn | Blood | no gain in S7 | no |

## Bulk data

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| The start of a body leaves with the head, and splicing begins at once | Rust | S3 download CPU 0.889 [0.864, 0.932] | yes |
| Pipes of 1 MiB instead of 512 KiB for tunnels (shared) | Rust | S4 CPU 0.947 [0.934, 0.965] | yes |
| The same | Blood | S4 CPU 0.912 [0.881, 0.957] | yes |

## Open tunnels

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Tunnels without a byte for 500 ms rest in a table, without a task or a timer, and the memory of a burst goes back | Rust | S5 memory 0.713 [0.697, 0.720] | yes |
| A small task of its own for each open tunnel | Rust | S5 memory 0.959 [0.949, 0.985] | yes |
| Four steps together: random bytes without waking the runtime's watcher thread, give up the pages of the program file after a burst, one processor while it is enough, and half the record of an open tunnel | Go | S5 memory 0.506 [0.485, 0.514], S2 CPU 0.929 [0.911, 0.980]. Giving up pages frees nothing on the machine, so do not adopt that step | yes |

## New tunnels and tokens

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Set up plain tunnels in the event loop | Go | S2 CPU 0.944 [0.896, 1.003] | yes, the next row needs it |
| Take clients into the event loop from the accept on | Go | S2 CPU 0.866 [0.816, 0.956], S5 memory 0.947 [0.934, 0.962] | yes |
| Write the closing log lines in one place, not in each tunnel | Go | S2 CPU 0.892 [0.855, 0.918] | yes |
| Build tokens from the fixed parts of the first (shared) | Blood | S2 CPU 0.938 [0.880, 0.997] | yes |
| A tunnel starts and ends with fewer system calls (shared) | Blood | S2 CPU 0.979 [0.967, 0.999] | no |
| The last ACK of the handshake leaves with the first data (shared) | all | none | yes, it avoids a reset by the kernel |

## Facts for everybody

- With TLS to the upstream proxy, count the bytes that leave TLS as progress of a tunnel, and not the octets
  below it. Go and Rust took a `close_notify`, a late session ticket or a key update for traffic, and a silent tunnel lived
  for up to one more idle limit. A record that is still arriving has to count until it is whole.
- After a rest or a long turn, look at the sockets before the clock. A byte that arrived before the limit counts,
  even if the thread was busy at that moment.
- Four fifths of the time of S1max are in the kernel for Rust, with two `recv`, two `send` and four segments for each
  request.
- S7 has 512 connections. Its generator in round two hid what a proxy does there. Results of version 3 cannot be compared with older ones.
