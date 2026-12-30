# Shared ideas from round six

Every idea of round six, kept or not. For Goose this is the last of six lists: [one](ideas-round-one.md), [two](ideas-round-two.md),
[three](ideas-round-three.md), [four](ideas-round-four.md), [five](ideas-round-five.md) and this one. [optimise.md](optimise.md) says how a
thread answers them: adopted, already had it, tried without a gain, or not practical in this language.

The numbers are ratios, new over old, with 95 % intervals, from filter races of 12 or 16 blocks on the laptop, on one core. The gains of
the whole round are in the [results](results-round-six.md).

## Measured on the laptop

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| The bound of round five for slow clients, with a smallest room of 128 KiB, and the receive buffer on the side of the server held with `SO_BUF_LOCK` while the room is smallest | Rust | S6 peak 0.195 [0.193, 0.197], 135 to 26 MiB. S6 p99 0.986 [0.948, 1.045] | yes |
| The same without the hold, room of 128 or 64 KiB | Rust | S6 peak 0.591 and 0.571 | no |
| A room of 32 KiB, and the proxy reads no more at once | Rust | S6 peak 0.557 [0.556, 0.557], but S6 p99 1.133 [1.080, 1.169] | no |
| Ask the socket once, after the first 256 KiB of an answer, how much is unsent. Only a client with more than 64 KiB gets a bound | Go | S6 peak 0.629 [0.627, 0.630], S3 CPU 1.011 and 1.014 | yes |
| The key that proves the login also opens the reply, if it fits | Go | S8 0.934 [0.928, 0.942] | yes |
| The key of the password from OpenSSL, with single steps of SHA-1 that start nothing else, in a keytab in memory | Blood | S8 0.873 [0.860, 0.878], together with the end of its C | yes |
| The pattern with gaps, for the heads of requests and of answers | Blood | S1max 1.092 [1.089, 1.097], with a changing field 1.125 [1.114, 1.131], S1 CPU 0.959 | yes |
| Conventions as types | all three | Blood S1max 0.995, Rust S1max 1.016 [1.009, 1.033], Go no change | yes |

## Ruled out by a count, before a race

| Technique | Language | Why |
| --- | --- | --- |
| The pattern of the last request | Go | Parsing and rewriting take 4 % of the CPU of S1max there, so the best case is below the rule |
| No look whether an idle server connection still lives before a request goes out on it | Blood | An empty look takes 0.11 µs, 1.7 % of a request |
| The event loops start before the other tasks | Blood | Faster in 12 of 24 pairs |
| Fewer libraries at the start | Blood | The dynamic linker takes 0.1 ms |
| `poll` before `accept` | Go | An `accept` that finds nobody costs 1.9 µs and a `poll` 0.2, less than 1 % of a tunnel |
| Room for a slow client that grows in larger steps, or only after 192 KiB | Rust | The receive buffer grew in 188 of 300 runs, against 54 of 400 with the simple rule |
| Forget the room of a client after each body | Rust | Downloads needed 1.135 [1.107, 1.175] of the CPU |

## Traps in the bound for slow clients

All of these were found in review or by the checks.

- **Only downloads take it.** A bounded upload to a slow server moves in large steps, and between two of them it looks stopped, so the proxy
  cuts it. An answer to a request with a body has no bound in Go, because the client may read nothing until it has sent its body.
- **Take it off after the body.** Otherwise a tunnel on the same connection inherits it.
- **A held receive buffer slows a server that is far away.** With a round trip of 30 ms the first body of 1 MiB took 392 to 452 ms in place of
  242 to 272. Let go as soon as the proxy waits 5 ms for the server.
- **With little room one `splice` often brings little.** That must not end splicing, or the proxy goes back to copying.
- **The room belongs to the socket.** A quick client then pays only with its first large body.

## Facts for everybody

- **On the laptop the kernel holds nearly all the memory of S6:** 128 of 135 MiB in Rust, half on each side of the proxy. A bound on one side
  leaves the other half.
- **The development machine and the laptop disagreed about buffers.** Rust's first three forms had 21 to 60 MiB on the one and 75 to 80 on the other.
- **The key of the password can stay in memory when a later step fails,** such as the making of the key table. Wipe it on every way out.
- **A test of a short way must count that the short way was taken.** Blood's test counted heads that fit, and it passed without the short way.
- **A linear value spreads to whatever holds it.** Each holder then needs an end that says what becomes of it.
