# From a socket recording to a behaviour of the tunnel model

## 1. Translate the recording

Use a common monotonic clock. Record uncertainty, target, connection, attempt and decrypted events at both peers. Preserve stream order. Try both orders across sockets if their times overlap. Use different targets for parallel tests.

Bind observations to exchange `e` and current `p = x[e]`. The far socket is `p.conn`. Retire it on replacement. Side `up` is the client, side `down` the far peer. Stream `up` goes to the far peer. Labels for exchange 2 start with `2.`.

| Evidence | Match |
|---|---|
| Client connects | `Serve` is hidden, and a client without a place may have sent its whole CONNECT before it. With K = 0 every client is served from the start. A connection stays in `slots` until the proxy closes it. |
| Client CONNECT | `ClientCONNECT(e,p)` with class good, host, port, length, te, both, zero or zone. Use the complete header. |
| New far connection | `Contact` before `Accept` or `Fail(cause)`. `TLSFail` takes alert, certificate or other from what the upstream sent, also after the handshake. In direct mode `Accept` is the commit: the moment when the proxy learns of the handshake. A target that resets within the tolerance after it may also match `Fail`. A first CONNECT on a connection that is older than its request matches nothing. Silence cannot establish Ignore. |
| Upstream sees CONNECT | Earlier `Ask(token)`, or `Begin.token` for a partial write then `TakeRest`. Check target. Store only token equality classes absent, a, b. A first CONNECT without a token matches nothing. |
| Upstream sends HTTP | `SendReply(h)` per classified header or part, `ChallengeBody` for a 407 remainder, `SendBody(piece/end/cut)` for refusal content. Normal EOF completes an unframed body. |
| Client sees HTTP | Queue earlier `PassHead` or `PassRefusal`. Check status, framing, fields and content prefix. Map the last member of `Proxy-Status` to `says`: `error`, `received`, or none. Track optional interim forwarding separately. |
| Payload | `Send(e,p,d)` at source. `Arrive(e,p,d)` at destination after Receive and Pass. An application read bounds arrival from above. ReadToggle records Pause or Read only. |
| Peer ends or resets | `End(e,p,s)` for FIN or close_notify. Use NoAnswer before final headers and framing events in a body. `Reset(s)` for RST or bare TLS FIN. Abort is the later report. |
| Peer sees EOF or RST | `ArriveEnd(d)` follows a FIN from PassEnd, TLSReply, DrainEnd, Close or Exit. Match RST to finish[d] or Replace. On a TLS link a close without close_notify is `rst`. Add receipt flags for resets and retired sockets. |
| Supervisor | Match Signal and Exit only with external evidence. |
| Log line `tunnel closed` | Match it to the last entry of `log`, after Close or Exit. Compare `reason` with `why` and the counts with the lengths of `passed`. |
| More clients than K | Set K and N. A client that has no answer and caused no contact may not be served yet. Its handshake shows nothing, and only W runs for it. A 503 with `proxy_internal_response` to such a client is no event of this model. Match it with [Places.tla](Places.tla): `Take` is hidden and at the connect while fewer than Q clients are above K, `TurnAway` is the 503, `LetGo` the close. |

Compare actual octets before assigning triples of exchange, stream and position. Split writes at framing, buffer, commit, FIN and timer boundaries. Collapse a span only if every relevant prefix, capacity and progress boundary survives. Scale B and M together. Refine atomic headers and refusal parts before judging a cut inside one.

## 2. Search for a matching prefix

Extend Tunnel. Set N, B, M, Mode, Link, R, S, T, K and Features for the test, Fault to "-", Trace to TRUE and Path empty. Add Obs, cursor idx, hidden count gap, pending outputs and receipt flags. Initialise at Init with empty queues. Constrain Next to a hidden step or the next match. A receipt alone may leave v unchanged. Increment idx once per match. Allow late delivery after done.

Reading an agreement is the commit, in one step. Hidden steps include admission, lookup, tokens, inbound arrival, proxy reads, decisions, transport writes, Room, Ack, Know, Abort, Notice, Discard, disposal and clock expiry. With Q reachable states at fixed cursor including time regions but excluding gap, Q minus one hidden steps suffice by cycle removal. Prefer TLC closure without a cap. A smaller arbitrary limit makes a miss inconclusive. The examples allow 15 hidden labels, each at most once. Limit 16 suffices.

For timed replay add bounded time and origins per clock. Advance to observations or relevant boundaries in a single consistent order.

- C starts on attempt. R starts after the whole request, restarts on answer bytes and resumes fresh after held refusal output clears.
- S starts at Admit and runs on through every phase until the outcome is settled: an agreement, a refusal, a 407 to the second CONNECT, or another cause. Nothing restarts it. A 407 to the first CONNECT does not stop it.
- F starts on holding refusal output without progress. Drain F starts separately on abort report, last refusal pass, TLS downstream PassEnd, or T (`Fcut`). F cannot pass while the proxy knows that everything is acknowledged (`Know`). A recording cannot show `Know`. So a late reset, up to F, is no fault of a port unless the port says that it asks its TCP.
- At T the attempt, the discard and the start of F are one step. `Room` after it changes nothing.
- At commit start idle and writes for existing holdings. Receive and Pass refresh idle. First holding starts its write clock. Passing there refreshes it, including header bytes. FIN refreshes neither.
- A reset of a cut tunnel is early only if bytes were certainly unacknowledged and neither F nor D can have passed. The recorder sees the acknowledgement only in a packet capture. Without one an early reset is inconclusive, also if bytes are missing at the receiver: its TCP may have acknowledged them and thrown them away at the RST.
- A side that got the other's end before the cut may show the reset by an error, by a RST on the wire, or not at all. Accept each.
- D starts on signal. Allow only Exit at D. With D at zero it has passed in the step of the signal. R, S and T at zero are off.

An origin in [a,b] gives earliest expiry a+L and latest b+L if uninterrupted. Include clock error. Explore ties and queued bytes at R. Never infer room or a failed attempt from a read. Ambiguous timing is inconclusive.

Check safety and `NoMatch == idx < Len(Obs)` under Replay. A NoMatch violation accepts. Exhaustion rejects within bounds. Other errors invalidate the test. Finite silence cannot establish starvation.

### Three untimed runs

[Sockets.tla](Sockets.tla) uses one plain upstream exchange, M = B = 1, R and T off, no abort, signal or unrecorded peer send. P means client sends CONNECT then A, upstream accepts and sees CONNECT. Q means upstream sends 200, client sees 200, upstream sees A, client sends FIN and upstream sees EOF.

| Recording | TLC |
|---|---|
| P, Q, upstream sends B, client sees B, upstream sends FIN, client sees EOF | Accepted in 26 steps |
| P, upstream sees A, upstream sends 200, client sees 200 | Rejected. No prior agreement |
| P, Q, client sees EOF | Rejected. No reverse FIN or release |
