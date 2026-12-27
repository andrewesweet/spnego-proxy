# From a socket recording to a behaviour of the breaker model

## 1. Build the record

Start at process birth or branch over starting states. Fix limits, mode and retention for the run. Record monotonic times, connection and request ids, order and direction. Use a controlled KDC and upstream. Replace tickets, proofs and values with opaque ids. Keep secrets out of TLC.

| Source | Record and model action |
|---|---|
| Client | A complete header is Arrive(i). It consumes Admission, Probe, Join, or an immediate Forward or Refuse for an absent slot. A bypass uses Direct(i). Map a write shutdown to HalfClose(i), a confirmed departure to Leave(i), and a tunnel endpoint close to EndpointClose(i). |
| KDC request | AS(k,−) has no proof. The first proof is Proof(k,value). Identical bytes identify Copy(k,value). Group rounds of one method. A second distinct proof requires PrimaryProof(primary,value). Use TGS(k,ticket), ForeignTGS(k,0), Renew(k,ticket) or Resend(k,step). Retain identity across transports. |
| KDC reply | Match exchange, destination and code. Feed Preauth, Accept, Reject, GrantAS, GrantService, Referral, RefuseTGT, Renewed, Decline or OtherError with (code,k) from ReplyName. A terminal reply on the socket need never reach Read. A known drop is Lost(code,k). Late carries no effect. Silence needs only elapsed time. |
| Upstream | Forward(i,pair) or ResendUpstream(i,pair) uses the decoded time pair. Check token presence and actual pair uniqueness before renaming fresh pairs to model ids. A connection alone sends no request. Complete(i) can follow a forwarded request. |
| Client reply | Refuse or RefuseW carries (i,reply). Check status, challenge, Proxy-Status, connection attempt, disclosure markers and optional delay. Queue the decision until observed. Delivery alone gives only an upper bound on readiness. |
| Lab | Supply File(normalised value), Kinit(present), ClockStep, Sleep and endpoint events. If value, loss, transmission time or clock order is unknown, branch over feasible assignments. |

## 2. Search for a matching execution

Extend Breaker with a cursor, hidden-step counter and queued outputs. Conjoin Next with Safe on the successor. Match one visible step per record. Hidden steps keep the cursor. Delivery consumes queued output in connection order. Leave Plan empty and disable deadlock checking. Check Unmatched. A counterexample consumes all records and accepts. Exhaustion rejects only within an adequate observation model. An attempt may remain pending.

Insert Read, Notice, Bar, Refresh, end steps, early ticket ends, rejudgements and pending decisions. Rejoin and Readmit need no new header. A failed starter cannot retry. At W refuse first. At L ignore unread answers. Drain urgent actions before Tick. There is no universal finite bound on invisible refreshes and voids. For a finite recording, discard stuttering and repeated equivalent states at a fixed cursor and time, projecting away raw void totals. A simple path needs at most the number of distinct projected states minus one hidden edges. Increase a practical cap until closure, or return inconclusive. The examples have two headers, at most one live exchange, no refresh time, edits or departures. Between observations one read, one end, at most two decisions and one rejudgement suffice. The cap is 12.

For real time use integer clock cells fine enough for the observations, with limits and ticket ages rescaled. Branch over event orders and tick counts consistent with one common timeline. Keep socket delay separate from send time. With possible end times [e,f], a probe before e+C−0.1 s is early. After f+C+1 s the old opening cannot explain refusal. Use C at least 2 s. Use the strict “less than 1 s” tests for arrivals near changes, edits before proofs and AS after edits. Use the specified 1 s windows for replacement, L, W, departure, ticket and tunnel ends and error rows. Allow settlement by W+1 s, early ticket retirement by min(5 minutes, lifetime/6), and one second of retry rounding tolerance at header write. Report SHOULD departures separately. Do not accumulate a second of slack per hidden step.

## 3. Three executable prefixes

The fixture in Trace.tla and breaker.py uses reliable ordered sockets, immediate output, P fixed, initially empty tickets, 503 refusals and no losses in transit. All events fit in the first 15 s cell. Each arrow within a group takes 0.1 s. The next header is at 5 s. No limit is close. C and L are 30 s. N is 3 unless shown.

* **Accepted**. Header 1 → AS other → 25 → proof P → acceptance → TGS primary → service grant → upstream 1 with fresh pair (0,1).
* **Rejected**. N=1. Header 1 → AS primary → refusal 1. Header 2 → AS primary. The first refusal follows a sent failure. The second send falls inside C.
* **Rejected**. Header 1 → proof P to replica → 24 → distinct primary proof P → refusal 1. Header 2 → new proof P to replica. The primary exception forces a read of 24. No acceptance can lift the mark. A bare 24 on the wire would be insufficient.

The fixture recognises this alphabet only. A real adapter must add clock intervals, transport queues, output ordering and field checks above. Without bounded transport delay or evidence of reads, some records cannot decide a breach.
