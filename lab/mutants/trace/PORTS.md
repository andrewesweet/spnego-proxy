# Faults of the three ports, with a scenario for each

## Forwarding, TRACE and local errors, round-one binaries

The lab ran 23 selected cases per port against the next major version.
Each port showed these differences.

- With `-x-forwarded-for` on, the upstream saw both incoming scheme
  lines and both host lines. HTTP-12 requires one replacement of each.
  See `h3-xfp-enabled` and `h4-xfh-enabled`. Both flag-off cases passed.
- Terminal TRACE got a 200 with zero body bytes. HTTP-13 requires the
  screened request head. See `g1-2-trace-echo-screening`.
- After a local loop error on a complete persistent GET or HEAD, the
  proxy sent `Connection: close`. It also announced closure after the
  server received a whole fixed-length POST and sent a malformed reply.
  HTTP-14 requires reuse. See `errors-1-format-loop`, `errors-1-head` and
  `errors-1-pipeline`. Failure on the first answer establishes nothing
  about the queued GET, the idle deadline or the place limit.
- An unknown user still got 502 in both credential trials. This repeats
  the BREAKER-13 difference below.

Only Rust failed HTTP-4 on responses. It answered 502 on the first
LF-terminated 200 status line for an upstream GET, a direct GET and an
upstream CONNECT. Go and Blood passed all 24 exchanges apiece, including
103 and CRLF on the client side. See the three `response-lf-*` cases.

All three passed the loop and dial trials with outstanding content,
the shutdown trial and both trials with a prior interim response.
In `errors-1-partial-chunk` Go gave no observable response head within
7 s of starting the trial. Its choice of connection header is unmeasured.
Rust and Blood passed. The [control trials](../round2/README.md)
describe how the lab distinguishes a partial upload from a prior 1xx.

## Later request rules, round-one binaries

The lab ran 22 selected cases on each round-one binary. These are
observations against the new major-version rules. They do not change
the earlier scores. All three served eight 1 MiB heads within the memory
allowance. Each also forwarded a 1 MiB head with a long request target
intact and passed the response log check. All three showed these differences.

- Answered 400 on a silent first connection and on a partial first
  request. A partial second request on the upstream route got EOF.
- Called a failed GET lookup and a missing route `connection_refused`.
  A lookup timeout got `connection_timeout`.
- Answered 400 to a same-target CONNECT after a direct GET, both
  sequentially and pipelined. A change of route, a forbidden port and
  a missing port all passed.
- Answered 502 to a CONNECT one byte over 1 MiB plus 8 KiB after
  a successful GET. HTTP-1 requires 431.
- Logged `listening` with `-connect-ports " , "` and kept running
  when the case stopped them after 5 s. HTTP-2 requires exit 1.

Rust refused conflicting framing and bare LF. Blood refused bare LF
but forwarded bytes on the framing trial. Go forwarded bytes on both.
The response line ending decision is recorded above.

## Major version, seed 1

The lab ran each supplied Linux binary once through `lab conform -jobs 4`
and once per area through `lab trace -seed 1 -known all -no-shrink`.
The host network was shared. These runs measure conformance only.
The earlier three-seed findings below retain their numbers.

Each cell counts failures. The wire column counts catalogue demands.
Several of the 383 cases can fail one demand. The last two columns are
subsets of the rejected breaker recordings. The last counts a wrong
credential status and at least one independent fault in the same recording.

| Binary | Wire / 223 | Cases / 383 | Tunnel / 314 | Breaker / 116 | BREAKER-13 | With another fault |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `go-v2` | 53 | 76 | 42 | 72 | 69 | 10 |
| `rust-v2` | 54 | 77 | 39 | 72 | 69 | 15 |
| `blood-x86-64-v2` | 54 | 77 | 49 | 79 | 69 | 19 |
| `go-r1` | 53 | 76 | 43 | 72 | 69 | 10 |
| `rust-r1` | 54 | 77 | 38 | 72 | 69 | 15 |
| `blood-r1` | 54 | 77 | 47 | 79 | 69 | 19 |

Each binary failed nine P0 wire demands. The cases left none unmeasured.
The trace runs had no tool errors or undecided verdicts. They allow the
known differences enabled by `all`. They do not excuse the new demands. The counts alone do not
show a change between rounds. For example, the reset in number 13 can
come before or after the last acknowledgement.

### New findings common to all six binaries

The numbers in the last column are scenarios of seed 1 or case ids.
Use `lab conform -bin PROXY -id CASE` for the latter.

| No. | Rule | What the lab saw | Witness |
| --- | --- | --- | --- |
| 14a | BREAKER-13 | A 502 for a missing or marked password, which needs 500 `proxy_configuration_error` | breaker 8, `auth-credential-body` |
| 14b | BREAKER-13 | A 502 for a final KDC error 6, 7 or 23, which needs the same 500 | `rule-breaker-13-final-error` |
| 14c | BREAKER-13 | A 502 while open, where the password is unmarked and the client needs 503 with the remaining wait | breaker 0, `breaker-open` |
| 15a | TUNNEL-6 | `connection_refused` for a TLS alert, a certificate failure and a protocol error. The three causes are `tls_alert_received`, `tls_certificate_error` and `tls_protocol_error` | tunnel 311, 312, 313 and FEAT-RULE-24 to 29 |
| 15b | TUNNEL-6 | `connection_refused` for an unresolved name and for no route. The causes are `dns_error` and `destination_ip_unroutable` | `rule-tunnel-6-dns-error`, `rule-tunnel-6-route-unroutable` |
| 15c | TUNNEL-6 | `connection_timeout` on a name lookup with a 1 ns dial limit. The case expects `dns_timeout` | `rule-tunnel-6-dns-timeout` |
| 16a | TUNNEL-19 | No 503 by W + 1 s while K stays full, including for a silent client | tunnel 310, `rule-places-wait` |
| 16b | TUNNEL-19 | Only the served socket above baseline with 65 more clients connected. No group of 64 gets the refusal | `rule-places-queue` |
| 16c | TUNNEL-19 | An excluded client does not get the 403 within 1 s while K is full | `rule-places-deny` |

The missing 503 also blocks the signal case from establishing how its
drain would end. Missing proof-limit flags prevent measurement of the
longer wait in the combined C and Z case. Neither is counted as evidence
of a further fault in the drain or the calculation.

In breaker scenario 7 the 502 and the reuse of a refused ticket are
reported separately. In scenario 68 the recorder initially attributed a
refusal to a later attempt after error 7. Rechecking the stored recordings
with `2be92e4` removed the unsupported BREAKER-3 finding. The 502 still
fails BREAKER-13. The correction left the rejection totals unchanged.

## Earlier three-seed runs

Found by `lab trace` on 2026-12-27 in the Go, Rust and Blood builds for x86-64-v2, with the known
differences on that are on by default. Seeds 1, 2 and 3, 300 scenarios each for the tunnel and 100 for the
breaker. `1/20` is scenario 20 of seed 1. Repeat it with

```sh
lab trace -bin PROXY -seed 1 -only 20 -v                  # tunnel
lab trace -bin PROXY -area breaker -seed 1 -only 8 -v     # breaker
```

The counts below are the original measurements. The longer runs keep these scenario numbers.
Numbers 5, 9, 10b and 13 depend on timing. Try `-count 60` if a run misses one, or `-count 400` for 3/275.
Even a series can miss a fault.

| Rejected scenarios on seeds 1, 2, 3 | Go | Rust | Blood |
| --- | --- | --- | --- |
| Tunnel, of 300 | 31, 53, 38 | 32, 40, 26 | 38, 48, 32 |
| Breaker, of 100 | 13, 16, 19 | 18, 19, 24 | 29, 39, 39 |

The Rust run 1/174 is undecided on top of that, because its time lies in the margin of D.

## Breaker

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 1 | BREAKER-8, 4 | contacts the KDC with an empty file and sends a proof made from an empty password | – | 1/8, 2/5, 3/3 | 1/8, 2/5, 3/3 |
| 2 | BREAKER-7 | uses a TGT again that the KDC has refused | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 | 1/7, 2/0, 3/46 |
| 3 | BREAKER-8 | refuses without contacting the KDC after the password returns, as if missing values had opened the breaker | 1/8, 2/21, 3/9 | 1/11, 3/52 | 1/11, 3/52 |
| 11 | BREAKER-16 | a GET using a held ticket meets a 407 and causes no refresh | 1/3, 2/20, 3/13 | 1/3, 2/20, 3/13 | 1/3, 2/27, 3/13 |
| 12, minor | BREAKER-6 | sends another AS request while a newly granted short-lived TGT is still far from replacement | – | – | 1/1, 2/2, 3/4 |

Number 1 concerns the packet and the proof. BREAKER-1 admits the attempt. BREAKER-8 requires a
void, with no packet, and BREAKER-4 bars the proof. In 1/7 of number 2 the KDC answered the TGS request
with error 32. The next presentation of the same TGT after the answer was read breaks BREAKER-7.

For number 3, Rust and Blood show the effect when the file disappears after the start. Before that,
number 1 hides it. In Go 1/8 and in Rust and Blood 1/11, the request comes more than a second after
the file is restored. The earlier voids cannot bar a new attempt. The internal count is hidden.

For number 11, a separate replay of 1/3 used one denial and one GET, 1.5 s after the first CONNECT
finished. All three answered 502 and sent nothing to the KDC. The missing refresh is visible without
assuming what ticket a later request would use.

In number 12, BREAKER-6(b) bars even a fresh AS request without a proof. In 1/1 it came between
the TGT grant and the first TGS request. There was no second proof there.
The tickets that show it here live for 12 or 15 s.
In single lives with other lifetimes, a new TGT of 26 s brought a second AS request, and one of 34 s or 58 s
did not. This is consistent with the refresh threshold in libgssapi
(`kg_cred_time_to_refresh` in `src/lib/gssapi/krb5/acquire_cred.c`). With `-known all,short-ticket` Blood shows the same faults as Rust, 18
and 19 rejected lives on seeds 1 and 2.

## Tunnel

| No. | Rule | Fault | Go | Rust | Blood |
| --- | --- | --- | --- | --- | --- |
| 4a | TUNNEL-15 | does not notice that the client has aborted before the answer | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 | 1/20, 2/20, 3/35 |
| 4b | TUNNEL-15 | does not notice an abort while a write is blocked, and keeps the tunnel past F when T is off | 1/41, 2/162, 3/151 | 1/41, 2/162, 3/151 | 1/41, 2/162, 3/151 |
| 5 | TUNNEL-15 | loses bytes that it has read when the other side resets | – | – | 1/7, 2/118, 3/274, 3/275 |
| 6a | TUNNEL-2, 4 | admits a CONNECT that declares content | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 | 1/76, 2/79, 3/183 |
| 6b | TUNNEL-2, 4 | the same with both Content-Length and Transfer-Encoding | 1/86, 2/148, 3/279 | – | 1/86, 2/148, 3/279 |
| 7a | TUNNEL-5 | takes an HTTP/1.0 200 with Transfer-Encoding as an agreement | 2/299, 3/296 | 2/299, 3/296 | 2/299, 3/296 |
| 7b | TUNNEL-5, 6 | reports a challenge for a 407 with conflicting or invalid Content-Length. The cause must be `http_protocol_error` | – | 1/62, 1/192, 2/6, 3/248 | 1/62, 1/192, 2/6, 3/248 |
| 8a | TUNNEL-6 | names a FIN without a final answer `http_protocol_error` | – | – | 1/87, 1/116, 2/90, 2/139, 3/86 |
| 8b | TUNNEL-5, 6 | fails to answer 502 to a 103 with conflicting or invalid Content-Length | – | 1/92, 1/107, 2/161, 3/2 | 1/92, 1/107, 2/161, 3/2 |
| 8c | TUNNEL-5, 6 | the same for an HTTP/1.0 103 with Transfer-Encoding | – | – | 1/21, 3/231 |
| 9 | TUNNEL-14 | over TLS 1.2, forwards bytes the client sent after seeing the upstream end | 1/146, 2/263, 3/172 | 1/146, 2/263, 3/172 | 2/263, 3/172 |
| 10a | TUNNEL-5 | answers 502 to a 200 with conflicting or invalid Content-Length, which a 2xx to a CONNECT makes meaningless | 1/28, 1/65, 2/44, 3/9 | – | – |
| 10b | TUNNEL-17 | exits at a signal while a connection is in its final drain | 1/202, 2/98, 2/196, 3/24, 3/117 | 2/196, 3/117 | 1/291, 2/196, 3/117 |
| 13 | TUNNEL-16 | after T, resets before F with bytes still unacknowledged that never reach the peer | 1/57, 1/81, 2/144, 2/290, 3/67 | 1/57, 2/144, 2/290, 3/43, 3/67 | 1/81, 2/144, 2/290, 3/43, 3/72 |

In 4a the far connection survives the client abort before the answer. In 4b a blocked write gives
the proxy until F at most. A missing log alone establishes neither fault. For 6a and 6b, contacting
the far side already breaks TUNNEL-4. A client need not wait to see a 2xx.

TUNNEL-5 takes HTTP/1.0 with Transfer-Encoding first, even for a 200 (7a) or a 103 (8c).
Invalid Content-Length makes a 407 or 103 unusable (7b and 8b), but is ignored on a 200 (10a).
The 502 is due at once for an unusable answer. Passing on a 103 alone proves nothing.

The former 7c belongs to 8a. In Blood 1/116 and 2/90 the proxy passed on an HTTP/1.1 103,
then waited for FIN. TUNNEL-5 says to keep reading. A 502 was due at FIN, with
`connection_terminated`. Only the error type was wrong.

For 9, late delivery alone proves nothing. In one Go 1/146 run the client had sent 156,393 bytes
when it saw the end at 311.6 ms. It sent again at 323.0 ms. At 330.2 ms the upstream had received
172,777 bytes. TLS 1.2 requires the proxy to close that side when it reads the upstream end.

For 10b, D permits an earlier exit only once no exchange is left. In Go 1/202 the client had received
the refusal and FIN but had kept its sending side open. The proxy exited about 0.1 s after the
refusal, even before the 0.9 s that the known difference for a short final drain allows.

In 1/57 of number 13 the client reads again 1.9 s after the cut, well before T + F. Of the 522,784 bytes that
the TCP of the Go port had taken, 69,560 arrive. `cut-fin` excuses a FIN in place of the reset, and not this
loss.

## Who loses the bytes in number 5?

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

A further check on a shared host saw no loss in 60 repeats each of Blood 1/7, 2/118 and 3/274.
The earlier records above remain the evidence for this race.
