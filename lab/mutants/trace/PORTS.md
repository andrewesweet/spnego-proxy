# Faults of the three ports, with a scenario for each

Found by `lab trace` on 2026-12-27 in the Go, Rust and Blood builds for x86-64-v2, with the known
differences on that are on by default. Seeds 1, 2 and 3, 300 scenarios each for the tunnel and 100 for the
breaker. `1/20` is scenario 20 of seed 1. Repeat it with

```sh
lab trace -bin PROXY -seed 1 -only 20 -v                  # tunnel
lab trace -bin PROXY -area breaker -seed 1 -only 8 -v     # breaker
```

The numbers belong to the generator of this commit. Numbers 5, 9, 10b and 13 are races: add `-count 60` if one
run does not show them, and `-count 400` for 3/275.

| Rejected scenarios on seeds 1, 2, 3 | Go | Rust | Blood |
| --- | --- | --- | --- |
| Tunnel, of 300 | 31, 53, 38 | 32, 40, 26 | 38, 48, 32 |
| Breaker, of 100 | 13, 16, 19 | 18, 19, 24 | 29, 39, 39 |

The Rust run 1/174 is undecided on top of that, because its time lies in the margin of D.

## Breaker

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 1 | BREAKER-1 | asks the KDC, and sends a proof made from an empty password, although the password file is empty or missing | – | 1/8, 2/5, 3/3 | 1/8, 2/5, 3/3 |
| 2 | BREAKER-7 | uses a TGT again that the KDC has refused | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 |
| 3 | BREAKER-8 | a missing password counts as a failed attempt and opens the breaker | 1/8, 2/21, 3/9 | 1/11, 3/52 | 1/11, 3/52 |
| 11 | BREAKER-16 | a GET that meets a 407 causes no refresh, so the ticket that the upstream has refused stays in use | 1/3, 2/20, 3/13 | 1/3, 2/20, 3/13 | 1/3, 2/27, 3/13 |
| 12, minor | BREAKER-6 | logs in again when its TGT has less than 30 s left, which is too early for a TGT that lives for less than three minutes | – | – | 1/1, 2/2, 3/4 |

Rust and Blood show number 3 only when the file disappears after the start. Before that, number 1 hides it.

Number 12 has no effect with realistic lifetimes. BREAKER-6 lets a proxy retire a ticket in the last sixth
of its lifetime, which is more than 30 s from three minutes on. The tickets that show it here live for 12 or 15 s.
In single lives with other lifetimes, a new TGT of 26 s brought a second AS request, and one of 34 s or 58 s
did not. The request comes from libgssapi and not from the port: `kg_cred_time_to_refresh` in
`src/lib/gssapi/krb5/acquire_cred.c`. With `-known all,short-ticket` Blood shows the same faults as Rust, 18
and 19 rejected lives on seeds 1 and 2.

## Tunnel

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 4a | TUNNEL-15 | does not notice that the client has aborted before the answer | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 |
| 4b | TUNNEL-15 | does not notice an abort while a write is blocked, and keeps the tunnel past F when T is off | 1/41, 2/162, 3/151 | 1/41, 2/162, 3/151 | 1/41, 2/162, 3/151 |
| 5 | TUNNEL-15 | loses bytes that it has read when the other side resets | – | – | 1/7, 2/118, 3/274, 3/275 |
| 6a | TUNNEL-2, 4 | admits a CONNECT that declares content | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 |
| 6b | TUNNEL-2 | the same with both Content-Length and Transfer-Encoding | 1/86, 2/148, 3/279 | – | 1/86, 2/148, 3/279 |
| 7a | TUNNEL-5 | takes an HTTP/1.0 200 with Transfer-Encoding as an agreement | 2/299, 3/296 | 2/299, 3/296 | 2/299, 3/296 |
| 7b | TUNNEL-7 | takes a 407 with two different Content-Length fields, or with one that is no number, as a challenge | – | 1/62, 1/192, 2/6, 3/248 | 1/62, 1/192, 2/6, 3/248 |
| 7c | TUNNEL-5 | answers 502 to a valid 103 with Transfer-Encoding | – | – | 1/116, 2/90 |
| 8a | TUNNEL-6 | names a FIN without a final answer `http_protocol_error` | – | – | 1/87, 2/139, 3/86 |
| 8b | TUNNEL-6 | passes on a 103 with such a Content-Length and does not answer 502 | – | 1/92, 1/107, 2/161, 3/2 | 1/92, 1/107, 2/161, 3/2 |
| 8c | TUNNEL-6 | the same for an HTTP/1.0 103 with Transfer-Encoding | – | – | 1/21, 3/231 |
| 9 | TUNNEL-11 | over TLS 1.2, passes on the client's bytes after the upstream proxy has ended | 1/146, 2/263, 3/172 | 1/146, 2/263, 3/172 | 2/263, 3/172 |
| 10a | TUNNEL-5 | answers 502 to a 200 with such a Content-Length, which a 2xx to a CONNECT makes meaningless | 1/28, 1/65, 2/44, 3/9 | – | – |
| 10b | TUNNEL-17 | exits at a signal while a connection is in its final drain | 1/202, 2/98, 2/196, 3/24, 3/117 | 2/196, 3/117 | 1/291, 2/196, 3/117 |
| 13 | TUNNEL-16 | when T cuts a blocked tunnel, closes a connection whose TCP still holds bytes. The next byte of the peer turns that into a reset, and what the peer would still have read is lost | 1/57, 1/81, 2/144, 2/290, 3/67 | 1/57, 2/144, 2/290, 3/43, 3/67 | 1/81, 2/144, 2/290, 3/43, 3/72 |

The answer with a Content-Length that is no number (`nope` or `+5`) is new in the generator. A 403 with it
is refused correctly by all three.

In 1/57 of number 13 the client reads again 1.9 s after the cut, well before T + F. Of the 522,784 bytes that
the TCP of the Go port had taken, 69,560 arrive. `cut-fin` excuses a FIN in place of the reset, and not this
loss.

## Number 5: who loses the bytes?

Bytes that are missing after a cut prove nothing if a TCP had them last, because a receiver that gets a
reset may throw away what it holds. Here the proxy had them last. `tcp_info` counts on both of its
connections, read just before the far side's reset, show that it had read 4,480 to 174,680 bytes that it
never wrote to the client. The client then read to a clean FIN, so everything that the proxy did write
arrived. That holds in all 11 records inspected, from scenarios 1/7 and 2/118.

The loss depends on timing. Rejected runs of Blood in series of 60 repeats, the last one with the final
build of the tool:

| Scenario | First | Second | Last |
| --- | --- | --- | --- |
| 1/7 | 2 | 3 | 2 |
| 2/118 | 9 | 8 | 7 |
| 3/274 | 11 | not run | 11 |

Go passed both of its series on each scenario, 360 runs in all.

3/275 is the same loss in the other direction. The client aborts while the far side does not read. 0.4 s
later the far side reads on and gets a clean FIN, 13,464 to 124,352 bytes short of what Blood had received.
That happened in 14 of 1200 repeats. Go, Rust and the reference proxy passed 1200 each.
