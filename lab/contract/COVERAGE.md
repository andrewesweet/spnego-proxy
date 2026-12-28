# Contract v2.3.4 coverage

The 41 new cases below extend the [v2.3.3 checks](AGREEMENTS.md).
Counts here are individual cases. A catalogue entry can have several.
The first three runs of the 22 new referee cases gave 462 expected passes
and 23 expected failures. None was wrong or unmeasured.
The other 19 cases use planted observations in Go tests.

| Rule | Cases | Evidence and control |
| --- | --- | --- |
| BREAKER-4, 5 | `rule-breaker-replica` | A replica rejects a proof. A retry is optional. The primary returns another error. A second request with the same value must stay local. Copies shared by the two relays count once. Catches `forget-rejection`. |
| BREAKER-6(e) | `rule-breaker-no-replacement` | A non-renewable TGT comes due while a younger service ticket is usable. Remove the password value. Catches `empty-refresh`. |
| BREAKER-7, 8 | `rule-breaker-doubt`, `rule-breaker-missing-count` | Retain doubt after either 31 or 44 across a barred login. With a TGT but no password, count a failed service exchange. Catch `forget-doubt` and `missing-void`. |
| BREAKER-15 | `rule-breaker-pause-origin` | Insert a void three seconds into a five-second Z. Spend the rest of the old budget after the original Z. Catches `extend-pause`. |
| BREAKER-16 | `rule-breaker-tokenless`, `-tokenless-held`, `-late-change`, `-late-expiry` | Reuse an authenticated GET connection, whose first request caused the login or took a ticket already held. Delay a CONNECT challenge through another grant or expiry, both with and without an initial attempt. Check ticket identity. Catch `refresh-tokenless`, `refresh-kept`, `refresh-replaced` and `expiry-again`. |
| BREAKER-3, 10(d), TUNNEL-17 | `rule-breaker-fifo-deadline`, `-refresh`, `-stop` | Replace the file with a pipe without a writer after login. Check L after expiry, forwarding with a held ticket and exit by D separately. Catch `fifo-block` and `fifo-stop`. |
| LIBRARY-1 | `library-tls-not-yet-valid` | The leaf starts in one hour. Catches `accept-invalid`. |
| LIBRARY-4 | `library-kdc-error-reply`, `-failover-count`, `-failover-deadline` | Move the release of error 6, refuse both connections and withhold an answer. Catch `error-failover`, `count-failover` and `reset-deadline`. |
| HTTP-3 | `http10-transfer-encoding` | HTTP/1.0 with chunked coding alone and with a zero length. Reject forwarding, success, wrong error and incomplete closure. |
| HTTP-4, 14 | `http234-bare-cr-response-*` (3), `http234-chunk-lf-*` (2) | Interim and final heads on both GET routes and CONNECT. Five chunk boundaries on two GET routes and two versions. Reject an empty close, complete body, copied LF or post-fault data. After a local 502 a persistent GET must reach a fresh server connection. |
| HTTP-11 | `http234-listener-*` (3) | Loopback name and IPv6 wildcard with and without an allowlist. Reject wrong warning count, wrong level or a listener that fails to serve. |
| HTTP-13 | `http234-trace-*` (3) | Invalid Host and target authorities require 400. Forwarding flags must leave the screened echo unchanged. Reject changed, empty or forwarded echoes. |
| HTTP-15 | `userinfo-*` (6) | GET on both routes and terminal TRACE with debug logging. Invalid CONNECT with and without a port and a bad absolute port with default logging. Reject a marker in the answer, peer request or process log. Test both 400 and a cleaned echo. |
| TUNNEL-4 | `rule-agreement-empty`, `-large`, `rule-held-head-resume`, `-abort` | Bare 200 with and without a banner, 120 ordered lines below 1 MiB and 1,024 lines above 8 MiB. Check complete delivery when reading resumes, including after far abort. Catch `agreement-no-date`, `agreement-empty` and `head-abort`. |
| TUNNEL-12, 15 | `rule-held-head-reverse`, `-drain` | While part of the smaller head is held, send client bytes or reset the far end. Catch `one-loop` and `no-cut-limit`. |
| TUNNEL-16 | `rule-held-head-clock` | Let another 2 MiB through the larger head, then hold the rest. Check T and T + F from renewed progress. Catch `head-stale` and `head-no-clock`. |
| TUNNEL-21 | `idle-tunnel-cpu` | Two hundred tunnels on each route in turn. Charge process CPU for five seconds, then exchange 200 markers. Reject excess CPU. Withhold judgement near the clock resolution or under unreliable conditions. |

## Limits of the evidence

The optional primary retry need never occur on the wire. The breaker model
checks its value and destination, including copies. It catches `retryValue`,
`retryReplica` and `copyReplica`. Two more paths treat an unusable AS or
TGS reply as an unnamed error. They check failure accounting and the
public refusal. Only an accepted proof earns a refund. The model catches
`skipBad` and `refundBad`. It does not parse encrypted replies.

The error-6 profile has no named primary. Release the error after 60 ms
and 260 ms. Both are below the shortest reference login timeout. Fail
only when the other relay's first message follows the answer both times
and moves with it within 40 ms. Allow a fixed resend timer, overlapping
messages and copies at the same relay. Report ambiguous timing as
NOT-MEASURED. The deadline case cannot force a particular address order
or oblige a proxy to spend all of L. The count case observes the two
Retry-After values at threshold two.

For the smaller head, the proxy may still hold part of the preceding
GET when the server finishes writing the agreement. Subtract the unread
GET body from the sum of the client receive queue, the proxy send queue
and the reader buffer. Until at least 8 KiB of the agreement has reached
TCP, drain the remaining GET in steps of at most 16 KiB for up to three
seconds. Then stop reading. Require a partial write, unacknowledged bytes
and a pause in progress. If the whole head fits, report NOT-MEASURED.
The independent field checks still reject a bare 200. The larger trials
predate a response head limit. HTTP-1 limits requests only.

The `buffer-get` variant queues about 256 KiB of a GET in the proxy ahead
of a pipelined CONNECT answer. Stopping at the server's last write left
224,880 bytes of the GET outside TCP and both cases unmeasured. With the
extra reads, the reverse and drain cases gave 44 expected passes and two
expected failures across 24 proxies. None was unmeasured.

## Linux results

| Port and revision | Pass | Fail | Not measured |
| --- | ---: | ---: | ---: |
| Go `863f9cc` | 26 | 13 | 2 |
| Rust `b0b6869` | 35 | 4 | 2 |
| Blood `8a490cf` | 37 | 2 | 2 |

Both IPv6 wildcard checks require a private network namespace. The host
could not provide one. No wildcard listener was opened on the host.

| Port and revision | Rule | Observation |
| --- | --- | --- |
| Go `863f9cc` | HTTP-3 | Forwarded the HTTP/1.0 request with chunked coding alone and returned the peer's 200. The request with a length got 400. |
| Go `863f9cc` | HTTP-15 | The TRACE echo contained user information. The upstream GET logged it at debug level. Both invalid CONNECT forms and the invalid absolute port logged it at default level. |
| Rust `b0b6869` | HTTP-4 | Reset before a status on both GET routes in all 20 combinations. These cover size and last chunk with and without extensions, and the end of data, for HTTP/1.0 and 1.1. |
| Go `863f9cc`, Rust `b0b6869`, Blood `8a490cf` | BREAKER-3 | No answer within 35 s after expiry with the pipe in place. L is 30 s. |
| Go `863f9cc`, Rust `b0b6869` | TUNNEL-17 | Still running three seconds after SIGTERM with D set to two seconds. |
| Go `863f9cc` | BREAKER-10(d) | With the pipe in place a request with a usable service ticket got no answer within three seconds. |
| Go `863f9cc` | TUNNEL-12, 15 | With the smaller agreement blocked, no reverse bytes arrived in three seconds. In a separate trial the client socket was still open six seconds after the far reset. |
| Go `863f9cc` | TUNNEL-16 | With T set to three seconds the far side reset 1.43 s after renewed progress and the client reset after 6.43 s with over 3 MiB unacknowledged. |
| Blood `8a490cf` | TUNNEL-16 | At the same T the far side reset after 1.34 s and the client after 6.35 s with over 3 MiB unacknowledged. |
| Go `863f9cc` | TUNNEL-21 | Process CPU was 540 ms direct and 550 ms upstream. All tunnels still worked. The limit is less than 100 ms per route. |

After the change to drain the buffered GET, three runs of both smaller
head cases gave the same results. Rust `a536c43` and Blood `8a490cf`
passed both each time. Go `7aaa64d` failed both each time. No reverse
bytes arrived within three seconds and the client socket remained open
six seconds after the far reset. All 18 verdicts were measured.

## Gaps recorded before v2.3.5

See [the next set of cases](V235.md) for the results and remaining limits.

| Rule | Evidence still needed |
| --- | --- |
| HTTP-1 and response handling | Propose a response head limit first. Separately settle early final responses such as 413 when the server stops reading a large upload. |
| HTTP-10 | TCP keep-alive probes on both sockets, including zero. |
| LIBRARY-3, 5, 6 | Final dot in SNI, preference between two supported types, mixed unsupported types, and independence of expiry and other clocks from clock skew. |
| LIBRARY-8, HTTP-6 | GET address fallback, lookup and attempts sharing C, and no new attempt after success. Two accepts alone cannot show the interval between starts. |
| TUNNEL-9, 12 | Blocked refusal at the client, restart of F where required and a visibly incomplete cut. |
| BREAKER-9, 11 | Cache replacement and clock changes. Check uniqueness after a backward jump and return to real time after a single forward jump. |
| BREAKER-10(a to c) | Existing tunnel, request already forwarded and direct bypass across breaker opening. |
| BREAKER-17 | Resolver failure accounting. SRV weighting is a SHOULD. Judge it only with reliable evidence. |
