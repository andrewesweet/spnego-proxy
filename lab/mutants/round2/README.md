# Testing the round-two cases

Run `nice python3 lab/mutants/round2/run.py` from a checkout with the lab's Kerberos tools and GNU `patch`.
Optional arguments are `head`, `direct`, `reroute`, `via`, `lf`, `forwarded`, `trace`, `reuse` and `cli`.
Each group takes about a minute, and `LAB_NO_LOCK=1` lets two of them run side by side. The script builds
the Go proxy in temporary copies, one for each patch, and never edits a contestant. It compares the complete
set of case IDs and verdicts with the expected result. A missing case or an unmeasured verdict fails the
trial. The script goes on after a wrong verdict and names all of them at the end.

These changes are controls for the named cases only. The Go port has kept the rules of round two since v3, so
the unbroken port is the positive control of each group and must pass every case in it. The patches have
no context lines. Each hunk replaces a line that occurs once in its file, so a patch applies at any
offset and fails loudly when its line has changed.

## Measurements

On 29 December 2026, against the Go port at `cc7101b` on a shared Linux host, 66 builds gave
502 expected verdicts, 293 passes and 209 failures.

| Group | Cases | What the cases caught |
| --- | ---: | --- |
| Head | 13 | Twice and half the budget, one byte below it, a CONNECT exemption, a dial without a request, a separate 8 KiB request line limit, 8 MiB of extra storage per client, silent partial timeouts, an answer on an idle connection, a CONNECT with declared content, both framing fields, bare LF and a missing response log |
| Direct | 9 | The upstream text on five direct failures. Four checks keep the upstream text on the upstream route. |
| Reroute | 5 | Rejecting a sequential or pipelined CONNECT to the same destination, dropping a change to the upstream, allowing a forbidden port or a portless target |
| Via | 27 | The HTTP prefix in all 27 cases. A fixed 1.1 failed four and a fixed 1.0 failed 25. |
| Response LF | 3 | Refusing a bare LF, or sending LF without CR to the client |
| Forwarding | 5 | Keeping or appending scheme and host, dropping them with the flag off, losing a port, removing a replacement as hop-by-hop or replacing the address chain |
| TRACE | 6 | Empty echo, case-sensitive or value-based filtering, an omitted safe field, a retained continuation, a marker in the response head, a wrong length, forwarding or changing OPTIONS |
| Reuse | 37 | Unconditional or silent closure, incorrect close options, unread content, ignoring an interim answer or shutdown, releasing a place early or losing the read deadline |
| CLI | 16 | Empty and white-space-only lists, negative durations and missing, duplicate or unconditional warnings |

The old log case required a conflict resolution event even on a
request refused before forwarding. It failed the correct control.
Only the response still needs this event. A separate fault omits it.
A correct warning containing “listening” 200 ms before the bind used
to trigger a premature dial. The trial now waits for the INFO event.

A proxy with a separate 8 KiB request line limit passed the large-field
trial. A second case uses the same 1 MiB budget for a long request
target. It caught the premature 414 and checked every octet at the receiver.
A preceding empty CRLF is outside the budget. A complete HEAD with both
framing fields exposed a body in the control's own 400. The revised
scanner remembers HEAD and the case rejects a body on that response.

Both exact-size cases passed at 1 MiB and caught a control whose
budget was one octet smaller. The later CONNECT case used to miss
a second upstream connection that sent no bytes. It now compares
the connection count before and after the refused CONNECT as well
as checking that only the preceding GET arrived.

The old timeout checks passed a silent close at 650 ms with a 1 s limit
and a partial-head response at 3.5 s with a 2 s limit. An 800 ms silence
check still missed a close at 900 ms. The client now measures to EOF
from just before dial and rejects any observed end before 1 s. The
second case uses the same 1.8 to 2.8 s observation window as a later
partial request.

The first memory check sometimes passed a proxy that reserved its
buffers at accept, before the first sample. The revised check samples
before connecting and again once both TCP queues are empty on each
connection. The same fault added 83,052, 80,952 and 77,944 KiB on
three runs. The limit is 40,960 KiB. This observation covers resident
anonymous pages of the proxy while the heads are incomplete. It does
not measure socket buffers or transient peaks during parsing.

The host could not bring up a private loopback interface. A failed bind
is no evidence of a working listener. For the CLI control the script uses
a second loopback address in the lab and makes only the disposable Go
proxy classify it as non-loopback for the warning. The proxy must still
answer a request. A real wildcard bind is checked by `lab conform` in
its private network only. It remains unmeasured on this host.

The [contract referee](../../contract/REFEREE.md) supplies the DNS,
routing and TLS faults. Its `minus-drain` fault now accepts a negative
duration at startup. Separately a Go test plants a 409 for conflicting
framing and bare LF. Both vector rows passed that proxy before HTTP-3
and HTTP-4 were applied to the imported vectors. Both now reject it.

## Response line endings

The first 48 observations used a 200 with bare LF on the status line,
one field line, the empty line or all lines. Both the baseline and
round-one binaries gave 200 in Go and Blood and 502 in Rust, for GET
and CONNECT. HTTP-4 now requires acceptance on responses.

The three coded cases each run those four edits on a 200 alone and
on a 103 before a 200. They cover the upstream and direct GET routes
and upstream CONNECT. The lab checks raw CRLF before parsing the
client head. A proxy can make its own agreement to CONNECT. The first
trial wrongly required an upstream field on that agreement and rejected
Go and Blood. The corrected trial passed both, and caught both faults.

## Forwarding and TRACE

The earlier cases missed removal of a replacement after a client
nominated the old field in Connection. They also missed a TRACE echo
made after removing a nominated field. The two forwarding cases and
the coded TRACE case now catch these faults. The TRACE trial uses
synthetic markers. It checks the whole answer for a misplaced marker
and requires an unrelated field with the same value as a removed field.

## Reuse after an error

The old proxy failed 30 of 33 initial trials. In 28 of them the lab
now follows the refusal with a local OPTIONS on the same socket.
The other two require a clean pipelined GET and a client that keeps
its place until the idle timeout. A control that silently closed
without announcing it failed all 30 too. Separate controls pass both
ways of handling an upload whose consumption the client cannot see.

The first positive control noticed unread content only on a loop
refusal. It passed all 33. It failed four further trials on a refused
dial, an unavailable credential, shutdown and a reset during a chunk.
The revised control counts consumed bytes and watches for shutdown.
It passed all 37. Ignoring unread content alone failed the dial, login
and partial chunk trials. Ignoring shutdown alone failed the fourth.

In the partial chunk trial the server resets during the upload without
sending a 1xx. If the lab cannot observe an error head, the choice of
connection header is unmeasured. Two other cases send a 100 during
an upload or a 103 before a malformed answer. Both require closure.
The idle trial closes its own socket on seeing the proxy's end so
that a final drain can release the place before the waiting deadline.
