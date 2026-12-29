# Shared ideas from round five

Every idea of round five, kept or not. [optimise.md](optimise.md) says how each thread answers them: adopted, already had it, tried without a
gain, or not practical in this language. The lists of the earlier rounds stay open for ideas that a thread has not adopted.

The numbers are ratios, new over old, with 95 % intervals, from filter races of 6 to 24 blocks on the laptop, on one core unless the
row says otherwise. They show where to look. The gains are in the [results](results-round-five.md).

## Measured on the laptop

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| A session keeps the last plain request as a pattern, as it came and as it went on. If the next head differs only in its path, the pattern gives what to send | Rust | S1max 1.255 [1.244, 1.277], but 0.962 [0.940, 0.966] with a changing field | only with the next one |
| A value that differs once becomes a gap in the pattern, up to four. Only the gaps are checked again. Fields with a rule of their own never become a gap | Rust | S1max 1.235 [1.225, 1.264], with a changing field 1.246 [1.226, 1.259], S1 CPU with the LAN delay 0.837 [0.800, 0.854] | yes |
| The key of the password from the library that is there for TLS, handed to the Kerberos library in a keytab in memory | Rust | S8 0.870 [0.867, 0.877] | yes |
| A download starts with room for 64 KiB in the socket of its client (`TCP_NOTSENT_LOWAT`). The room doubles when the client takes it within 0.1 s and halves after 0.4 s. From 512 KiB on there is no bound | Blood | S6 peak 0.463 [0.462, 0.464] | yes |
| Field lines that are the same bytes as in the last request of the connection are not parsed again, and the date is written once a second | Blood | S1max 1.050 [1.033, 1.063], with a changing field 1.005 [0.997, 1.032] | yes |
| The same, compared line by line, so that one changed field costs only itself | Blood | Fewer instructions with a changing field and no less time; with equal heads 2.5 % slower | no |
| After a request the loop waits up to 200 µs in its own epoll set and holds its processor, in place of three calls through the runtime | Go | S1 CPU 0.926 [0.913, 0.948]; on two cores the CPU fell to 0.725, the p50 rose to 1.87 and the p99 to 4.86 times | no |
| The same only with a single loop, for 100 µs | Go | S1 CPU 0.955 [0.923, 0.964], with the LAN delay 0.978 [0.962, 1.021] | no |

## Tried on a development machine and dropped before a race

| Technique | Language | Why |
| --- | --- | --- |
| A new connection wakes one loop and not all | Blood | One of 6.4 thread switches for each tunnel fell away, and no CPU |
| A plain first answer of a connection goes the short way too | Go | S3 CPU did not move, and no scenario measures it alone |
| `io_uring` with one call for each batch | Rust, as a toy | 0.855 [0.832, 0.880], and the same toy on epoll gave 0.850 [0.829, 0.864] |

## Small savings that add up

Rust won back the cost of a repair in S2 with these. None was raced alone.

- Accepted sockets inherit `TCP_NODELAY`, the keep-alive options and `TCP_INQ` from the listener: five calls less for each tunnel.
- An `accept` that finds nobody costs about ten times as much as a `poll`, because Linux makes a socket and a file before it looks. So ask with `poll`
  whether anybody else waits.
- One `getrandom` for the subkey and the sequence number of a token.

## Facts for everybody

- **The floor.** A toy that forwards bytes and looks at nothing needs 85 % of the CPU of round four's Rust program in S1max, and 73 % with 512
  connections. The rest is the TCP stack.
- **Fewer instructions or calls need not mean less time.** Go estimated 0.88 from a count of calls and measured 0.98. Blood saved instructions and
  lost time. Race it.
- **A gain that needs requests that repeat is a gain for the benchmark.** The lab has a workload with a changing field now (`changing` in the
  workload file).
- **A goroutine that blocks in a raw system call can hold up others,** also with a second processor free.
- **A loop has to take waiting clients in step with its other work.** One client for each turn starves new ones when 1,200 sockets are ready. All of
  them at once starves the tunnels. Blood now takes one more for each 64 ready sockets.
- **On the wire a wrong value from outside must not stop the process.** Blood's checked arithmetic ended the program at a KDC error code that C would
  have passed on. It never got into a merged program.
- **The bytes of the 2xx header section are not tunnel traffic.** They do not restart the idle clock (contract v2.3.11).
