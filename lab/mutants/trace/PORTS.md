# Faults of the three ports, with a scenario for each

Found by `lab trace` on 2026-12-27 in the Go, Rust and Blood builds for x86-64-v2, with all known
differences on. Seeds 1, 2 and 3, 300 scenarios each for the tunnel and 100 for the breaker. `1/20` is
scenario 20 of seed 1. Repeat it with

```sh
lab trace -bin PROXY -seed 1 -only 20 -v                  # tunnel
lab trace -bin PROXY -area breaker -seed 1 -only 8 -v     # breaker
```

The numbers belong to the generator of this commit. Numbers 5, 9 and 10b are races: add `-count 60` if one
run does not show them.

## Breaker

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 1 | BREAKER-1 | asks the KDC, and sends a proof made from an empty password, although the password file is empty or missing | – | 1/8, 2/5, 3/3 | 1/8, 2/5, 3/3 |
| 2 | BREAKER-7 | uses a TGT again that the KDC has refused | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 |
| 3 | BREAKER-8 | a missing password counts as a failed attempt and opens the breaker | 1/8, 2/21, 3/9 | 1/11, 3/52 | 1/11, 3/52 |

Rust and Blood show number 3 only when the file disappears after the start. Before that, number 1 hides it.

## Tunnel

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 4a | TUNNEL-15 | does not notice that the client has aborted before the answer | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 |
| 4b | TUNNEL-15 | does not notice an abort while a write is blocked, and keeps the tunnel past F when T is off | 1/41, 2/45, 3/151 | 1/41, 2/45, 3/151 | 1/41, 2/45, 3/151 |
| 5 | TUNNEL-15 | loses bytes that it has read when the far side resets | – | – | 1/7, 2/118, 3/274 |
| 6a | TUNNEL-2, 4 | admits a CONNECT that declares content | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 |
| 6b | TUNNEL-2 | the same with both Content-Length and Transfer-Encoding | 1/86 | – | 1/86 |
| 7a | TUNNEL-5 | takes an HTTP/1.0 200 with Transfer-Encoding as an agreement | 2/299, 3/240 | 2/299, 3/240 | 2/299, 3/240 |
| 7b | TUNNEL-7 | takes a malformed 407 as a challenge | – | 1/62, 2/146 | 1/62, 2/146 |
| 7c | TUNNEL-5 | answers 502 to a valid 103 with Transfer-Encoding | – | – | 1/116, 2/90 |
| 8a | TUNNEL-6 | names a FIN without an answer `http_protocol_error` | – | – | 1/87, 2/139, 3/86 |
| 8b | TUNNEL-6 | passes on a malformed 103 and does not answer 502 | – | 1/92, 2/253, 3/292 | 1/92, 2/253, 3/292 |
| 9 | TUNNEL-11 | over TLS 1.2, passes on the client's bytes after the upstream proxy has ended | 1/146, 2/6, 3/172 | 1/146, 2/6, 3/172 | 2/6, 3/172 |
| 10a | TUNNEL-5 | answers 502 to a 200 with conflicting Content-Length fields | 1/28, 2/44, 3/20 | – | – |
| 10b | TUNNEL-17 | exits at a signal while a connection is in its final drain | 1/202, 2/98, 2/196, 3/24, 3/117 | 2/196, 3/117 | 2/196, 3/117 |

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
| 1/7 | 2 | 3 | 3 |
| 2/118 | 9 | 8 | 4 |
| 3/274 | 11 | not run | 5 |

Go passed both of its series on each scenario, 360 runs in all.
