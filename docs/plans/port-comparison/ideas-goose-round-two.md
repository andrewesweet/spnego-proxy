# Shared ideas from Goose's round two and the last exchange

Go, Rust and Blood have not seen these yet. They complete the pool of the [closing round](closing-round.md).

The ratios are new over old with 95 % intervals, from filter races of 12 blocks on the laptop, on one core unless a line says otherwise.
Calls and instructions were counted on a development machine.

## Goose, round two

| Technique | Counted | Effect | Kept |
| --- | --- | --- | --- |
| Rust's pattern with gaps, for the heads of requests and of answers. All connections of a loop share the patterns, so the first request of a new connection can use one too | S1: 14,550 to 5,550 instructions for a request, 15,559 to 6,034 with a changing field | S1max 1.105 [1.099, 1.121], with a changing field 1.120 [1.113, 1.134] | yes |
| Rust's hold on the receive buffer on the side of the server while the client is slow | 80 to 23 MiB | S6 peak 0.290 [0.288, 0.291] | yes |
| The same, but forgotten after each body | S3 took 1.21 to 1.27 times the CPU | Not raced | no |
| An open tunnel gives back what only its setup needed: the record is split, and the part for the exchange goes back to a pool | 1,232 to 512 bytes for a silent tunnel | S5 0.924 [0.922, 0.925] | yes |
| A profile of the lab's published scenarios for the compiler | S1: 14,490 to 13,439 instructions for a request. S2: 52,932 to 50,966 for a tunnel | S1max 1.030 [1.021, 1.040] | yes |
| A loop that accepts a client hands it to a loop that has at least two fewer, through a queue and the eventfd of that loop. It happens before the connection has any state | S4, 16 tunnels on two loops, sockets in the worst run: 34 and 2 before, 20 and 16 after | S4 on two cores: time 0.745 [0.700, 0.766], CPU for each GiB about 1.25 | yes |
| 32 pipes for each loop as before, and the first of them grow to 1 MiB, as far as half of the user's 64 MiB for pipes allows | S4: 9,301 to 4,331 calls of `splice` for a GiB. S3: 8,558 to 4,543 | S4 CPU 0.926, S3 CPU 0.954 down and 0.968 up | yes |
| Half as many pipes, all of 1 MiB | On two cores half of the tunnels found no pipe and copied | S4 CPU 0.910 on one core, 2.5 times on two | no |
| The last ACK of the handshake leaves with the first data | One call more | No gain | no |
| Optimisation level 3 | 5 % fewer instructions of 5,550 | About 1 % of S1max | no |

## The last exchange

| Technique | Language | Effect | Kept |
| --- | --- | --- | --- |
| Rust's hold. It starts with the first room of a client, ends after a wait of 1 ms for the client, and comes back when the client is slow | Blood | S6 peak 0.402 [0.346, 0.495], S3 upload 1.019 [1.011, 1.050] | yes |
| The same with a wait of 5 ms and no way back | Blood | 24 MiB, but the first long answer of a connection was 5 to 9 % slower at 0.5 ms to the server | no |
| Rust's hold, tied to Go's look after 256 KiB | Go | S6 peak 0.373 [0.370, 0.377] | yes |
| The accepted socket takes its options from the listener, `accept4` tells the address, epoll tells of a failed connect, and `close` sends the last end | Blood | S2: 43 to 35 calls for a tunnel. CPU 0.997 [0.988, 1.002], on two cores 0.964 [0.905, 1.073], with the LAN delay 0.977 [0.965, 0.984] | no |

## Traps

- **A bound for slow clients can hurt an honest client.** The list is in the [results](results-last-exchange.md#repairs-that-every-port-needed). Whoever changes
  the bound or the hold runs the 18 `late-reader-*` cases with one and with two workers.
- **A place for a client that is handed over** has to count for `-max-conns` from the accept on, and only once.
- **Sockets that inherit options** also inherit those of the slow-client bound. A tunnel has to lift them.
