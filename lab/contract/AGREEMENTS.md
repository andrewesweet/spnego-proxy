# CONNECT agreements and zero timeouts in contract v2.3.3

Four wire cases extend three existing P1 demands. The tunnel model treats
an agreement as one event. Its timing and transitions are unchanged.

| Case | Demand | What the case observes |
| --- | --- | --- |
| rule-agreement-short | FEAT-RULE-19 | One write with a short 200, an unknown field and a banner. Check the field, Via, a new Date at receipt and the banner. |
| rule-agreement-split | FEAT-RULE-19 | A 201 in three writes 25 ms apart. The last includes the banner. Accept 201 or 200. Check repeated X-Route and Set-Cookie lines, the Via chain and a valid Date. Reject hop, proxy authentication and framing fields, including options on two Connection lines. |
| rule-zero-read | FEAT-CLI-6 | Wait 200 ms before the first request byte and 200 ms after ten bytes. Finish CONNECT and read the banner. |
| rule-zero-dial | FEAT-CLI-5 | Delay the upstream TLS handshake by 250 ms after accept. Require a verified connection and read the banner. |

The short head fits the Go fast path. The 201 forces the general path.
TCP can combine writes. Order matters within each name. Via members
may share a line. The timer cases ignore the response fields.
These finite waits catch immediate expiry. They cannot prove an unlimited wait.
Existing cases wait 2.5 s for a response (`limits-4-disabled`), 600 ms in
a silent tunnel (`tunnel-idle-timeout`) and 1.6 s across four interim
responses (`rule-promise-tunnel-6-setup-timeout`).

## Results

On Linux, Go and Rust built at `f6ed61a` and Blood `blood-v2.3.2-v2`
from `d57dd05` all omitted Date on the short agreement and both Set-Cookie
lines on the split agreement. Only Go returned EOF on the delayed request.
All three completed the delayed handshake.

The old reference failed all four cases. It also lacked the read flag
and set an immediate TLS deadline at zero. The updated reference and
its 20 variants passed all four. Nine planted faults gave ten expected
failures. Dropping all received fields fails both agreements. The other
faults reverse fields, ignore Connection options, forward authentication
or framing, omit Date, prepend Via or expire one of the two timers at zero.

Run from `lab` with the usual lab prerequisites.

```sh
lab referee -case 'rule-agreement-*,rule-zero-*'
lab conform -bin "$PROXY" -id rule-agreement-short,rule-agreement-split,rule-zero-read,rule-zero-dial
```
