# A proxy worker for Linux

One worker owns both sockets. It can handle a whole exchange in place
and fall back to the full protocol state machine. Figures come from
[separate trials](CEILING.md) against closing Blood unless stated. Gains overlap.

## Accept and dispatch

Give each worker level-triggered epoll, a mailbox with a wake descriptor,
a deadline heap and a slot table. Tag events and replies from DNS and
authentication tasks with slot and serial. Reject old serials. Process events
in order, then timers. Reuse slots after the batch. Bring wakes forward for
earlier deadlines. Recheck on waking.

Reserve a place before each accept. Take up to 64 clients. Offer the next
worker alternate clients eligible to start a request. Register the delivery
before the receiver can stop. Send one message before local reads. Transfer
the place and start time. Check expiry on arrival. If mail is pending or the
peer was busy in the last 30 ms, take eight locally instead. On a local
turn, on receipt or with one worker, install the watch and read immediately.

Sample thread CPU every 10 ms, excluding active polls. A quarter of a core
marks a worker busy. At 90% start counting tunnel bytes. At 90% again,
move about half the traffic to a quiet worker in whole tunnels carrying at
least 256 KiB each. Detach watches and recover pipe bytes before transfer.

Batching raised one-core tunnel rate 10% against one accept per turn.
Stale samples can skew ownership. Test simultaneous arrivals (192 of 192
even splits), busy peers, unread mail, expiry and shutdown in transit.

## Wait for the next event

After a non-empty batch with live clients, poll until ready, the next deadline,
60 µs or 4,096 polls. Ignore immediate hits. Start at 80 points, add five
for readiness after a miss and subtract three for a full empty window.
Clamp to 0–160. Below 80 sample every seventh gap. Pause for 10 ms after
a gap over 30 µs between polls or 16 successive CONNECT replies taking
over 300 µs. Count split replies once. Block when empty or stopping.

At middle load the request median fell 24% for 16% more CPU. Sleeping
after the last close saved 17% CPU on light tunnels against the candidate.
Polling can widen the spread. Test changing load, pre-emption, due timers
and delayed replies.

## Repeat a small HTTP exchange

After normal validation, keep a plain persistent pair's two head patterns,
direction, serials, timer and counts in a compact row. Require a bodyless
request and a whole reply fitting 16 KiB. Match every fixed byte. Apply
parser checks to variable paths and values. Allow changes only to fields
forwarded unchanged and ignored by rules. Use the current body and refresh
generated dates. On mismatch or partial I/O restore the session with exact
input, unsent tail, counters, deadline and outstanding request.

Before reuse, poll idle servers together with zero timeout for up to 16 ready
events. Stop before a listener or wake. Check input, priority data, read
closure and errors. Spend a quiet result once. Otherwise check individually.
Never replay a sent request. Return one 502 if the server closes before replying.

At 512 connections the compact layout raised throughput 19%. Grouping
added 4.3% over individual checks. Budget 704 bytes per row. A server can
close or send stray bytes after a quiet check. The proxy may mistake those
bytes for the next reply to the same client. Grouping widens this interval.
Test every split, two clients, changed bodies, deadlines, group boundaries
and closes on either side of the check.

## Open, relay and log tunnels

For plain upstream CONNECT, poll once after dial with zero timeout. Only
a pure writable event within deadline can skip a wait. Require upstream
agreement before success. With keepalive periods of at least 10 s, defer
upstream settings only if a setup wake is due within 2 s. Apply them on
wake or before handover. On one worker 600 short tunnels needed 1,200
socket settings against the candidate's 3,000.
Test pending dials, refusal, handover and silence with no idle limit.

Borrow an empty buffer after dial and append fields in place. Use recv for
repeated HTTP and plain tunnels. These separately cut total instructions
by 0.7% per tunnel and 1.5% per request at 512 connections. Test buffer
return and changed requests.

Relay plain bytes through one 64 KiB worker buffer. Give a blocked destination
its own tail. After a full read try splice through a bounded pipe pool.
Copy on refusal. A copy-only relay reached 22% of closing tunnel bandwidth.
Release spares on the last close. Keep TLS, errors and half closes on the
ordinary path. Deferring one repeated EOF watch change cut changes from
1 to 0.31 per tunnel at 3,000/s but may cost one wake. Test blocked tails,
both close orders and descriptor counts.

Append complete tunnel records per worker. Flush before exceeding 4 KiB,
before waiting and on exit. Write oversized lines alone and debug lines
immediately. At 13,000/s one worker cut writes from 26,001 to 11,449.
A crash can lose one batch. Test order, counts, pipe boundaries and poller failure.

## Pace long HTTP replies

At 16 KiB of contiguous body to read or 16 KiB sent, limit pipe reads
and unsent TCP bytes (`TCP_NOTSENT_LOWAT`) to 64 KiB. Estimate acknowledged
bytes as bytes written less `TIOCOUTQ`. Require two windows acknowledged
for the first increase, then the old window plus the new one. Double below
100 ms and halve above 400 ms. At 512 KiB lift the limit for the connection.
For smaller windows keep the byte mark and time. If the next large reply's
first sample reaches the mark within 100 ms, finish the step. Otherwise
restart at 64 KiB.

At 64 KiB lock upstream receive buffer growth with `SO_BUF_LOCK` where
available. Raise smaller buffers to 288 KiB. Unlock on growth or after
a 1 ms upstream wait with client space. Lift pacing for new client input,
uploads, short deadlines and shutdown. When blocked check every 1.5 s. Lift on queue
pressure or four checks without progress to avoid stalling another reply.

At 500 µs round trip this raised download rate 11% and cut CPU per GiB 15%
against the candidate. Budget 10 MiB more buffer space for 64 readers
starting at 128 KiB. Test queued and late acknowledgements, slow readers
and the live `early` check for stalled replies.

## What each port needs

- [Go](../../internal/proxy/tunnel_loop_linux.go) runs edge-triggered tunnel
  loops in goroutines. The runtime owns their threads. Extend the loops to
  ordinary HTTP or forgo grouped checks. Pin each loop to an OS thread for
  thread CPU samples or change accounting.
- [Rust](../rust/src/app.rs) can keep Tokio for pacing, matching and logging.
  To own poll batches and waits, use dedicated threads with a poller, timers
  and a wake bridge to Tokio. This looks like the largest change.
- [Goose](../goose/src/events.goose) already owns worker threads and epoll.
  Preserve pending reads and ownership across a batch or worker loss.
  For edge-triggered polling, drain to would-block or queue another turn.
