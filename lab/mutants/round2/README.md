# Testing the round-two cases

Run `nice -n 19 python3 lab/mutants/round2/run.py` from a checkout
with the lab's Kerberos tools. Optional arguments are `head`, `direct`,
`reroute`, `via` and `cli`. The script builds the Go proxy in temporary
copies or with an overlay. It never edits a contestant. It compares
the complete set of case IDs and verdicts with the expected result.
A missing case or an unmeasured verdict fails the trial.

These changes are controls for the named cases only. The unchanged
Go proxy supplies some of the faults. In particular its error messages
still name the upstream on direct requests. Each group has a positive
control. It must pass every case in that group.

## Measurements

The trials on a shared Linux host gave 292 expected verdicts, 185 passes
and 107 failures. Each control passed all its cases.

| Group | Cases | What the cases caught |
| --- | ---: | --- |
| Head | 13 | Twice and half the budget, a CONNECT exemption, a separate 8 KiB request line limit, 8 MiB of extra storage per client, silent partial timeouts, an answer on an idle connection, both framing fields, bare LF and a missing response log |
| Direct | 9 | The upstream text on five direct failures. Four checks keep the upstream text on the upstream route. |
| Reroute | 5 | Rejecting a sequential or pipelined CONNECT to the same destination, dropping a change to the upstream, allowing a forbidden port or a portless target |
| Via | 27 | The HTTP prefix in all 27 cases. A fixed 1.1 failed four and a fixed 1.0 failed 25. |
| CLI | 16 | Empty and white-space-only lists, negative durations and missing, duplicate or unconditional warnings |

The old log case required a conflict resolution event even on a
request refused before forwarding. It failed the correct control.
Only the response still needs this event. A separate fault omits it.
A correct warning containing “listening” 200 ms before the bind used
to trigger a premature dial. The trial now waits for the INFO event.

A proxy with a separate 8 KiB request line limit passed the large-field
trial. A second case uses the same 1 MiB budget for a long request
target. It caught the premature 414 and checked every octet at the receiver.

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

## Upstream line endings, observation only

On both the baseline and round-one binaries, the lab sent an upstream
200 with bare LF on the status line, a field, the empty line or all
lines. It did so for GET and CONNECT. In the 48 exchanges Go and Blood
returned 200 throughout and Rust returned 502 throughout. No case or
rule selects between these behaviours. RFC 9112 §2.2 allows recognition
of LF. TUNNEL-5 rejects an unusable response but does not resolve that
choice. A possible rule would require 502 `http_protocol_error` before
commit for either method.
