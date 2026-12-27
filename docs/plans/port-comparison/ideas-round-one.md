# Shared ideas from round one

Every idea of round one, kept or not. [optimise.md](optimise.md) says how each thread answers them:
adopted, already had it, tried without a gain, or not practical in this language. An answer needs evidence
and does not use up the round's allowance.

The numbers are ratios, new over old, with 95 % intervals. Each is the thread's own filter race on the
laptop, six blocks, on one core unless the row says otherwise. They show where to look. They are not proof
of a gain, and the languages started from different places.

## Requests

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Put the status line, fields and body of a response in one buffer and write it with one system call | Go | S1max 2.511 [2.458, 2.545] | yes |
| Rewrite plain messages with a Content-Length in one buffer, without the general HTTP parser and writer. Every other message takes the general path before a byte is consumed | Go | S1max 2.957 [2.915, 3.016] | yes |
| Keep parsed fields as offsets into the received bytes, and write heads into a buffer that each thread keeps | Rust | S1max 1.131 [1.086, 1.144] | yes |
| Give each known field name a bit when the head is parsed, so that rules compare bits. Use a bitmap for token characters and format Date directly | Blood | S1max 1.195 [1.185, 1.217] | yes |
| Leave a silent connection registered with epoll instead of adding and removing it around each request | Blood | S1max 1.193 [1.110, 1.245] | yes |

## Bulk data

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Move large bodies and busy tunnels through a pipe in the kernel (splice). A pipe is lent only while data moves | Go | S3 0.490 and 0.506, S4 CPU 0.532 [0.523, 0.539] | yes |
| The same for tunnels, from 16 KiB at a time | Rust | S4 CPU 0.620 [0.608, 0.634] | yes |
| The same for bodies that need no decoding, from 16 KiB at a time | Rust | S3 0.537 and 0.536 | yes |
| The same for tunnels and bodies without chunked coding | Blood | S4 CPU 0.523 [0.502, 0.537], S3 0.697 and 0.688 | yes |

## Open tunnels

S5 changed during round one: it now reads memory after the tunnels have carried 16 KiB. These figures come
from the older form, so compare them within a row only.

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Hold no copy buffer in an idle tunnel, and take one when its socket has bytes | Go | S5 memory 0.506 [0.475, 0.617] | yes |
| One copy buffer for each thread, none for idle tunnels. Keep bytes only while the other side takes fewer | Rust | S5 memory 0.270 [0.257, 0.299] | yes |
| Lend buffers to connections that have something to move, from a small stock for each event loop | Blood | S5 memory 0.243 [0.240, 0.266] | yes |

## New tunnels and tokens

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Build each token from the fixed parts of the first and encode only what changes. Covers AES with SHA-1, other types use the library | Go | S2 CPU 0.776 [0.752, 0.807] | yes |
| Make the AP-REQ with libkrb5 and write the SPNEGO framing directly, instead of a GSSAPI context for each token | Rust | S2 CPU 0.824 [0.778, 0.882] | yes |
| The same through a small C shim | Blood | S2 CPU 0.831 [0.815, 0.901] | yes |
| Rewrite a plain CONNECT and a plain 200 without the general HTTP parser and writer | Go | S2 CPU 0.919 [0.820, 0.962] | yes |
| Make the token on the serving thread with a lent ticket, instead of asking a credential thread | Rust | S2 CPU 0.939 [0.886, 0.960] | yes |
| Make the token in the event loop, instead of asking another task | Blood | S2 CPU 0.926 [0.826, 0.964], S1 p99 1.76 [1.30, 2.12] | no |

## Threads, start-up and builds

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Give each thread its own runtime and keep a connection on the thread that accepted it | Rust | S1max 1.075 [1.020, 1.099], S2 CPU 0.935, S5 memory 1.531 [1.202, 1.821] | no |
| Give a new connection to the event loop with the fewest connections | Blood, two cores | S1max 1.094 [1.016, 1.285], S2 p99 2.01 [1.13, 83] | no |
| Don't ask for Multipath TCP on the listener | Go | S8 0.479 [0.466, 0.482]. About half of it is one slow `bind()` on the laptop and does not count | yes |
| Fat link-time optimisation and one codegen unit | Rust | S1max 1.088 [1.081, 1.168] | yes |
| Optimisation level 3 and thin link-time optimisation | Blood | S1max 1.009 [0.994, 1.025] | no |
| Profile-guided build | Go | S1max 1.017 [0.982, 1.041] | no |

## Facts for everybody

- Splice needs a fallback that copies: `pipe2` can fail with EMFILE and splice with EINVAL. TLS and
  chunked bodies are copied anyway. Limit the spare pipes. An early version kept 128 descriptors for each
  loop.
- Writes with splice and OpenSSL raise SIGPIPE on a closed connection.
- In Rust, spliced data can use up a task's turn, so that a check for stray bytes sees silence.
- A ticket that is lent to serving threads can let requests past an open breaker. BREAKER rules hold on
  every path.
- Both rejected Blood ideas failed on a p99. On two cores p99 stalls of 26 to 52 ms also appeared in 3 of 16
  runs of the unchanged version, so noise is possible. Blood measures both again first.
- Two identical binaries once gave S1 CPU 0.946 [0.898, 0.997]. Six blocks can exclude 1 by chance.
