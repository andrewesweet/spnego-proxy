# BREAKER: obtaining Kerberos credentials, and failing to

No RFC defines a circuit breaker. RFC 4120 says what the messages of a KDC mean, and the
HTTP RFCs say what a client may be told. The rest follows from four harms:

- **H1, lockout.** A directory counts wrong passwords and then locks the account. The user
  loses every service, not only this proxy.
- **H2, flood.** Clients retry, and each retry becomes work for a KDC that is already failing.
- **H3, stranding.** A client waits for an answer that cannot come.
- **H4, afterlife.** The cause is gone, but the proxy still refuses.

## Words and limits

- **Attempt:** one effort by the proxy to get a ticket for the upstream from the KDC. It
  includes every message of that effort: the first AS request, the answer
  `KDC_ERR_PREAUTH_REQUIRED`, the second AS request, the TGS exchanges, a change from UDP to
  TCP, retransmissions, and the search for a KDC. It ends once, in success or failure. Making
  a token from a ticket already held is not an attempt.
- **Password proof:** an AS request that carries pre-authentication data made from the
  password. Only this message can cost the user a failed logon.
- **Login:** an attempt that sends a password proof.
- **Rejected password:** the KDC answered a password proof with `KDC_ERR_PREAUTH_FAILED`.
- **Open:** the breaker forbids attempts. **Closed:** it allows them. **Probe:** the first
  attempt after an open period.
- **Refusal:** the proxy answers a request with an error and starts no attempt for it.
- `N` is `-cb-threshold` (default 3, 1 to 4294967295). `C` is `-cb-timeout` (default 30 s,
  greater than zero). Both come from the product promise.
- `L` is the longest attempt and `W` is the longest wait of one request for a credential.
  Neither has a promised value. See OQ-1.
- **Allowance:** "at most" limits have 1 s added. "At least" limits have 0.1 s taken off. A
  test uses `C` of 2 s or more, so that the allowance cannot hide a fault.

All limits are per proxy process. Two proxies with one account spend its failed logons
separately.

## Attempts

### BREAKER-1 At most one attempt is in progress at any time

> [RFC 4120 §10] Kerberos is vulnerable to many kinds of denial of service attacks: [...] and those by overloading the Kerberos KDC itself with repeated requests.

**Source:** hazard
**Level:** MUST
**Reading:** The proxy is a Kerberos client with one identity and one target service. All its
requests need the same ticket, so a second attempt beside the first gains nothing. It costs
much. With a wrong password, a browser that opens 20 connections would send 20 failed logons
before the first answer arrives (H1). With a slow KDC, it would send 20 times the load (H2).
No limit above one is safe for every `N`: any overlap lets attempts leave before the outcome
that should have stopped them is known. This also settles what "consecutive" means. Attempts
do not overlap, so they have one order, and it is the order in which they end.
An attempt that the proxy has given up on is still in progress while it can send something.
**Rule:** Given an attempt that has not ended, when more requests need a ticket, then the KDC
sees no message of another attempt until the first has ended and can send no more.
**Freedom:** Several packets inside one attempt, including to several KDC addresses. Making
tokens from a held ticket may be concurrent or serial. Requests that arrive during an attempt
may wait for it or be refused at once, see BREAKER-13.
**Broken by:** Two CONNECTs arrive 1 ms apart with no ticket held. The KDC receives two
password proofs before it has answered either.

### BREAKER-2 One successful login serves all the requests that wait for it

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

**Source:** hazard
**Level:** MUST
**Reading:** The RFC permits reuse. The hazard demands it for logins. If each waiting request
logged in again in turn, BREAKER-1 would hold and a burst of 500 would still send 500 logins
one after another. The last client would wait for all of them (H2, H3). The ticket-granting
ticket (TGT) of the first login serves everyone.
**Rule:** Given password mode, no usable ticket and a working KDC, when any number of requests
arrive together, then the KDC grants one login, and every request goes upstream with a token.
No further login happens before 5/6 of the lifetime of that TGT has passed, unless the KDC
refuses the TGT (BREAKER-11).
**Freedom:** The number of TGS exchanges. An implementation may keep the service ticket, and
that is recommended, or ask for one each time. It may log in again at any moment after 5/6 of
the lifetime. The fraction is a product promise.
**Broken by:** Ten requests wait for a login. It succeeds. The other nine log in one by one.

### BREAKER-3 Each upstream request that needs a token gets a token of its own

> [RFC 4120 §3.2.2] Authenticators MUST NOT be re-used and SHOULD be rejected if replayed to a server.

**Source:** RFC
**Level:** MUST
**Reading:** The proxy is the client of the Kerberos AP exchange, and the upstream is the
server. The token carries an AP request, and that contains the authenticator. Waiting requests
share the ticket (BREAKER-2). They must not share the token, or the upstream may reject all
but one as replays.
**Rule:** Given two requests forwarded to the upstream with a token, then the two
`Proxy-Authorization` values differ, whether the requests waited for the same attempt or not.
**Freedom:** Nothing else about the token.
**Broken by:** An attempt succeeds and gives one token string to three waiting requests.

### BREAKER-4 A password that the KDC has rejected is not sent again

> [RFC 4120 §3.1.3] If required to do so, the server pre-authenticates the request, and if the pre-authentication check fails, an error message with the code KDC_ERR_PREAUTH_FAILED is returned.

**Source:** hazard
**Level:** MUST
**Reading:** The same password will fail again, and each repeat costs a failed logon. A
breaker alone does not prevent H1. With `N` = 3 and `C` = 30 s, three proofs go out at once
and one more every 30 s, so the tenth goes out after 210 s. Microsoft's baseline locks at 10
failures, and it forgets failures only after 15 minutes without one:
<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold>
and, in the same folder, `reset-account-lockout-counter-after`. MIT krb5 has the same
mechanism. Its documented example is `-maxfailure 10 -failurecountinterval 180`, where the
interval is the one "between failed attempts", so probes 30 s apart add up there too:
<https://web.mit.edu/kerberos/krb5-latest/doc/admin/lockout.html>. A site may lock at 3 or
fewer. So the least safe number of repeats is zero, whatever `N` is.
The stop is tied to the password value, because that is what the KDC judged.
The judgement is fair only if the proof was built correctly. The KDC names the encryption
type and salt in its `KDC_ERR_PREAUTH_REQUIRED` answer. If a proof built on a guess is
rejected, that says nothing about the password.
**Rule:** Given password mode and a password value P, when the KDC answers a proof made from
P, with the encryption type and salt that the KDC named, with `KDC_ERR_PREAUTH_FAILED`, then
no further proof is sent until the configured password value differs from P. This holds however
many requests arrive, however long it lasts, and whatever state the breaker is in. When the
value has changed, the next request that needs a ticket starts an attempt with the new value,
as soon as BREAKER-7 allows one, with no restart.
**Freedom:** In the same attempt, one more proof to a different KDC of the realm. MIT krb5
documents this (`primary_kdc` in
<https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html>) for a
password change that has not reached the replica. With one KDC there is exactly one rejected
proof. How the proxy notices a change is free, if the first request that arrives 1 s or more
after the change gets the benefit. Trailing CR and LF do not count as part of the value
(product promise). A password typed at a terminal cannot change, so there the stop lasts until
a restart. When no pre-authentication is required, a wrong password shows only as a reply that
the proxy cannot decrypt. The KDC cannot count that, so the stop is allowed but not demanded.
**Broken by:** The password expires on Friday and is changed on the user's desktop. The proxy
probes with the old one every 30 s. The account is locked within four minutes.

### BREAKER-5 A login happens only for a request that needs one

**Source:** hazard
**Level:** MUST
**Reading:** A timer that logs in with nobody waiting spends failed logons at night and tells
no client. It also loads a failing KDC for nobody's benefit (H1, H2). A request that needs no
token must not cause a login either.
**Rule:** Given password mode, when every request that needs a token has had its final response,
then no login starts.
**Freedom:** Renewal of a TGT without the password (the RENEW option) may happen in the
background. Such an attempt obeys BREAKER-1, 6 and 7 like any other. An attempt that a request
started may continue after that request is gone (BREAKER-14).
**Broken by:** A library renews a TGT in the background with the stored password, retries on
its own schedule, and locks the account while no client is connected.

## Counting

### BREAKER-6 Every failed attempt counts once, and nothing else counts

> [RFC 4120 §8.1] If the method is not used in the initial request and the error KDC_ERR_PREAUTH_REQUIRED is returned specifying PA-ENC-TIMESTAMP as an acceptable method, the client SHOULD retry the initial request using the PA-ENC-TIMESTAMP

> [RFC 4120 §7.2.1] the KDC MUST return KRB_ERR_RESPONSE_TOO_BIG, forcing the client to retry the request using the TCP transport.

> [RFC 4120 §7.5.9] KDC_ERR_CLIENT_REVOKED 18 Clients credentials have been revoked

> [RFC 4120 §7.5.9] KDC_ERR_KEY_EXPIRED 23 Password has expired; change password to reset KDC_ERR_PREAUTH_FAILED 24 Pre-authentication information was invalid

> [RFC 4120 §7.5.9] KRB_AP_ERR_SKEW 37 Clock skew too great

**Source:** hazard
**Level:** MUST
**Reading:** The first two quotations name errors that are steps of a normal exchange. They
are not failures. Every other way for an attempt to end without a ticket is a failure:

| End of the attempt | Counts | Stops the password (BREAKER-4) |
| --- | --- | --- |
| KDC not found, not reachable, or silent until `L` | yes | no |
| Rejected password (24) | yes | yes |
| Expired password (23) | yes | no |
| Account locked or disabled (18) | yes | no |
| Clock skew (37) | yes | no |
| Any other KDC error or unusable reply | yes | no |

They all count because a new attempt a moment later would hit the same cause (H2). Only the
rejected password stops for good, because only there does a repeat cost the user something
that waiting does not repair. The others can be cured without a new password value. A clock is
corrected, a lock runs out, an administrator extends an expiry date. A permanent stop would
outlive the cause (H4).
A rejected password counts too, although BREAKER-4 already stops it. Otherwise a file that is
rewritten with one wrong value after another would never open the breaker.
The threshold is promised as a number of failures. So one attempt counts once, however many
packets it used, and one request may not spend several.
**Rule:** Given a closed breaker, when an attempt ends without a ticket, then the count of
consecutive failures rises by exactly one. The count does not change when the proxy refuses a
request, a client leaves or times out while it waits, the upstream answers 407 or cannot be
reached, or a token is made from a held ticket. One request starts at most one attempt.
**Freedom:** A failure without any message to a KDC, such as no credential cache or an
unreadable password file, may count or not. A platform library may hide which it was. When it
does not count, each request may be answered with an error at once.
**Broken by:** `N` = 3 and the KDC is down. Three clients give up after 1 s each while one
attempt is in progress. The proxy counts three failures and opens after one attempt.

### BREAKER-7 After N consecutive failures the KDC is left alone for C

**Source:** hazard
**Level:** MUST
**Reading:** A failing KDC gets no better from more requests (H2). `N` and `C` are product
promises. The harm alone demands only some finite pair. The time runs from the end of the
attempt that failed, because that is when the proxy learns of it. The bound on a burst
follows from this rule and BREAKER-1. In a time `t` without a success, the KDC sees at most
`N` + floor(`t` / `C`) attempts, whatever the clients do. A burst that ends sooner than `C`
causes at most `N`. If the password is rejected, BREAKER-4 lowers this to one.
**Rule:** Given `N` failures in a row with no successful attempt between them, when the last of
them ends, then the KDC sees no message from the proxy for at least `C`. This includes requests
that were already waiting, and it includes a changed password. Given fewer than `N`, then a
new request that needs a ticket starts an attempt without delay, unless BREAKER-4 forbids it.
**Freedom:** After a failure below the threshold, the requests that waited for that attempt may
all receive its failure, or they may start the next attempts, one at a time, until the breaker
opens. The first is recommended because it costs the KDC less. Both keep the bound.
**Broken by:** `N` = 3. Ten requests are queued. The third attempt fails and the breaker opens.
The fourth queued request had passed the check before it was queued, so it logs in anyway.

### BREAKER-8 Only a successful attempt resets the count

**Source:** hazard
**Level:** MUST
**Reading:** The count is a statement about the KDC. A token made from a held ticket says
nothing about the KDC. This matters when a proxy replaces a ticket early. The attempt fails,
the old ticket still works, and the request succeeds. If that reset the count, every request
would send one more attempt to a failing KDC and the breaker would never open (H1, H2).
**Rule:** Given k failures in a row, when an attempt obtains a ticket, then the count is zero
and `N` new failures are needed to open the breaker. When a request succeeds without an
attempt, then the count stays at k.
**Freedom:** None on the count. It does not fade with time: a proxy that forgot failures after
a pause would allow `N` - 1 attempts after each pause, and the bound in BREAKER-7 would fail.
**Broken by:** The TGT is at 90% of its lifetime and the KDC is down. Each request tries a
login, fails, uses the old ticket and resets the count. The KDC gets one login per request.

## Recovery

### BREAKER-9 The first request after the open period starts one probe

**Source:** hazard
**Level:** MUST
**Reading:** This limits H4. When `C` has passed, somebody must try, and the only one who can is
the proxy. It must not wait for more than one request, and refusals must not push the moment
back. A busy client that retries every second would otherwise keep the breaker open for ever.
The clock matters too. Clock skew is itself a cause of failure, and its cure is a step of the
system clock. A period measured on that clock would grow by the size of the step.
**Rule:** Given a breaker that opened at time T, when a request that needs a ticket arrives at
or after T + `C` + allowance, then an attempt starts for it at once, unless BREAKER-4 forbids
it. This holds however many requests were refused in between, and whether the system clock was
stepped forwards or backwards.
**Freedom:** A probe exactly at the end of the period, for a request that chose to wait. A
machine that sleeps may count or not count the time asleep.
**Broken by:** The clock is two hours fast and the KDC reports skew. The breaker opens. The
clock is corrected two hours back. The proxy waits two hours and 30 s.

### BREAKER-10 One probe decides for everybody

**Source:** hazard
**Level:** MUST
**Reading:** BREAKER-1 already limits the probe to one attempt. This rule adds what follows from
it. One failure is enough to open again, because the count was not reset. Demanding `N` new
failures would send `N` attempts per period to a KDC that is still down (H2). One success is
enough to close, because one success proves that the KDC and the password are good. More would
only refuse requests that could be served (H4).
**Rule:** Given a probe, when it succeeds, then the breaker is closed, the count is zero, and
all waiting and later requests are served. When it fails, then the breaker is open for a new
full `C` from that moment, and no waiting request starts another attempt. Every probe ends in
one of these two ways, also when the client that caused it has left.
**Freedom:** Requests that arrive during a probe may wait for its result or be refused at once.
The product text says that they wait. No harm demands it.
**Broken by:** The client that caused the probe disconnects. The proxy cancels the probe but
stays in its probing state. It refuses every later request, although the KDC is well.

### BREAKER-11 A ticket that the KDC refuses is not offered again and again

> [RFC 4120 §7.5.9] KDC_ERR_TGT_REVOKED 20 TGT has been revoked

> [RFC 4120 §7.5.9] KRB_AP_ERR_BAD_INTEGRITY 31 Integrity check on decrypted field failed KRB_AP_ERR_TKT_EXPIRED 32 Ticket expired

**Source:** hazard
**Level:** MUST
**Reading:** A held TGT can become useless before its end time, for example when the realm's
key is replaced. If the proxy keeps it, every probe fails until the TGT would have expired,
often 10 hours. The password is good all the time (H4).
**Rule:** Given password mode and a held TGT, when the KDC answers a TGS request with one of
the errors quoted, then the next attempt that the breaker allows logs in with the password and
does not use that TGT.
**Freedom:** The login may be part of the same attempt or of the next one. Other errors may
also discard the TGT, except that a KDC that cannot be reached is no reason to do so. In
credential cache mode the proxy cannot make a new TGT. There it must read the cache again at
the next attempt, so that a new `kinit` helps.
**Broken by:** The realm key is changed. The proxy gets error 31 on each probe and refuses
all requests until the evening.

## Requests

### BREAKER-12 What needs no attempt is not affected by a failing KDC

> [RFC 9110 §9.3.6] A tunnel is closed when a tunnel intermediary detects that either side has closed its connection

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

**Source:** hazard
**Level:** MUST
**Reading:** The breaker protects the KDC and the account. Work that sends nothing to the KDC
endangers neither, so to stop it is pure loss. For a tunnel the RFC names the reason to close,
and a credential that has run out is not one. The token established the authority to create the
tunnel, and it is not used again. For a held ticket the RFC allows use until it expires.
**Rule:** Given an open breaker, a stopped password or an attempt in progress, then
(a) established tunnels carry data as before, (b) requests already sent upstream are
completed, (c) requests that go direct under `-noproxy` are served, and (d) requests are served
from a service ticket that the KDC granted, until 5/6 of the lifetime of the TGT behind it.
From then until the ticket expires they SHOULD still be served, also when an attempt to
replace it fails.
**Freedom:** When to try the replacement. Up to 5 minutes before expiry a ticket may be
treated as expired, because RFC 4120 §8.2 recommends that much tolerance for clocks.
For lifetimes under 30 minutes this moment comes before 5/6, and then it is the limit in (d). An
implementation that does not keep service tickets is excused from (d) (BREAKER-2).
**Broken by:** The KDC goes down for an hour. The proxy opens its breaker and closes a user's
working SSH tunnel, or refuses requests while it holds a ticket good for eight hours.

### BREAKER-13 Every request gets its answer in bounded time

> [RFC 9110 §15] A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges.

**Source:** hazard
**Level:** MUST
**Reading:** This prevents H3. The proxy is the server towards the client. The RFC demands one
final response, but it gives no time. Two limits are needed. A KDC may accept a connection and
stay silent, so an attempt needs its own end `L`. Otherwise that attempt holds the only
place for ever (BREAKER-1). The wait needs a limit `W` as well. Requests may queue
behind up to `N` attempts, and `N` may be four thousand million.
**Rule:** Given a request that needs a ticket:
(a) When an attempt it waits for succeeds, it is forwarded with a token without delay.
(b) When the breaker is open or opens, or the password is stopped, it is answered with an error
within 1 s. A stop or an opening answers all waiting requests, not only the one whose attempt
failed.
(c) When it has waited `W`, it is answered with an error, and the attempt goes on.
(d) An attempt that has not ended after `L` is a failure, and from then on it sends nothing.
Exactly one final response is sent in each case.
**Freedom:** The values of `L` and `W`, if they are finite. The order in which waiting requests
are served. While an attempt is in progress, a new request may be refused at once. That
answer is an error of the same kind.
**Broken by:** A firewall drops all packets to the KDC. The library waits without limit. Every
client of the proxy hangs, and so does every new one.

### BREAKER-14 A client that leaves does not change the outcome for anyone else

> [RFC 9112 §9.6] Note that a TCP connection that is half-closed by the client does not delimit a request message, nor does it imply that the client is no longer interested in a response.

**Source:** hazard
**Level:** MUST
**Reading:** An attempt serves all waiting requests, so it does not belong to the one that
started it. There is a sharper reason. After a password proof has been sent, only the KDC's
answer tells whether it cost a failed logon. An attempt that is cancelled with its client
throws that answer away. A client with a 1 s timeout that retries against a slow KDC would
then send one rejected proof per second. None would be counted, and the breaker and the stop
would never see one (H1).
A half-closed connection is not a client that has left. It still gets its response.
**Rule:** Given an attempt in progress, when any or all of the clients that wait for it
disconnect, then the attempt runs to its own end and its result has its full effect: on the
count, on the breaker, on the password stop and on the ticket held. The remaining clients see
no difference. The departure itself is not a failure.
**Freedom:** An attempt that has not yet sent a password proof may be cancelled if nobody waits
any more. It then counts as neither success nor failure. If it was a probe, the next request
starts a new one. A queued request whose client has left SHOULD NOT start an attempt, but the
proxy may be unable to know that it has left.
**Broken by:** The KDC takes 2 s and the password is wrong. `curl --max-time 1` runs in a loop.
Each run cancels its login unseen. The account is locked within a minute.

## What the client is told

### BREAKER-15 A credential failure is a 5xx, never a 407, and nothing goes upstream

> [RFC 9110 §15.5.8] The 407 (Proxy Authentication Required) status code is similar to 401 (Unauthorized), but it indicates that the client needs to authenticate itself in order to use a proxy for this request.

> [RFC 9110 §15] 5xx (Server Error): The server failed to fulfill an apparently valid request

> [RFC 9110 §9.3.6] Any response other than a successful response indicates that the tunnel has not yet been formed.

**Source:** RFC
**Level:** MUST
**Reading:** Here the proxy is the server that answers the client. The client's request is valid.
The credential that is missing is the proxy's own, so 407 states something false. It also does
harm. A 407 must carry a challenge (§15.5.8). A browser then asks the user for a password, or
sends its own token to a proxy that has no use for it.
The same follows if the proxy forwards the request without a token. The upstream answers 407,
and that challenge reaches a client that, by the purpose of this product, cannot answer it.
RFC 9110 has no MUST with these words. The level comes from the meaning of the codes together
with this harm.
**Rule:** Given a request that needs a token, when the proxy cannot obtain one, then the final
response has a 5xx status and no `Proxy-Authenticate` field, and the upstream receives no
part of the request. For CONNECT, no tunnel exists.
**Freedom:** Which 5xx (BREAKER-16). The proxy may already have opened a TCP or TLS connection
to the upstream. The client connection may stay open or close, under the usual rules of
HTTP. What the proxy does with a 407 that the upstream sends in answer to a token is outside
this rule (OQ-5).
**Broken by:** The breaker is open. The proxy sends the CONNECT without a token and relays the
upstream's `407` with `Proxy-Authenticate: Negotiate`.

### BREAKER-16 The status and Retry-After say whether waiting helps

> [RFC 9110 §15.6.4] The 503 (Service Unavailable) status code indicates that the server is currently unable to handle the request due to a temporary overload or scheduled maintenance, which will likely be alleviated after some delay.

> [RFC 9110 §15.6.3] The 502 (Bad Gateway) status code indicates that the server, while acting as a gateway or proxy, received an invalid response from an inbound server it accessed while attempting to fulfill the request.

> [RFC 9110 §15.6.5] The 504 (Gateway Timeout) status code indicates that the server, while acting as a gateway or proxy, did not receive a timely response from an upstream server it needed to access in order to complete the request.

> [RFC 9110 §15.6.1] The 500 (Internal Server Error) status code indicates that the server encountered an unexpected condition that prevented it from fulfilling the request.

> [RFC 9110 §10.2.3] When sent with a 503 (Service Unavailable) response, Retry-After indicates how long the service is expected to be unavailable to the client.

**Source:** RFC
**Level:** SHOULD (MUST for the value of a Retry-After that is sent)
**Reading:** 503 fits an open breaker and a failed attempt best. The condition is temporary, and
the proxy knows the delay. 502 fits badly. RFC 9110 §3.7 defines inbound as "toward the
origin server". The KDC does not lie on that route, and a KRB_ERROR is a valid answer. A 502
would blame the upstream, which was not asked. 504 can be defended when the KDC was
silent, if "upstream server it needed to access" includes the KDC. This reading is wider than
§3.7, which ties "upstream" to the message flow. So 504 is accepted for a silent KDC and
503 is preferred. A stopped password is not cured by delay, so 503 fits less well there. See OQ-3.
A Retry-After that is too short makes a polite client return for a sure refusal. One that is
too long prolongs the outage (H4).
**Rule:** Given a password that is not stopped: with an open breaker the status SHOULD be 503,
and after a failed attempt or a wait that reached `W` it SHOULD be 503,
or 504 if the KDC did not answer in time. Sending Retry-After is a MAY. If it is sent while the breaker is open, its value MUST be at least the rest of `C`
rounded up to whole seconds, and at most 1 s more. While the password is stopped, it SHOULD
NOT be sent, because no delay is known to help.
**Freedom:** The body. 500 or 503 for a stopped password. Either form of Retry-After, seconds
or date. Any value from 1 s to `C`, rounded up,
when the breaker is not open.
**Broken by:** The breaker opened 5 s ago with `C` = 30 s. The proxy answers 503 with
`Retry-After: 0`, and the client returns in a tight loop.

### BREAKER-17 Proxy-Status does not blame the upstream

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition.

> [RFC 9209 §2.3.29] The intermediary generated the response itself without attempting to connect to the next hop.

> [RFC 9209 §2.3.30] The intermediary encountered an internal error unrelated to the origin.

> [RFC 9209 §2.3.31] The intermediary encountered an error regarding its configuration.

> [RFC 9209 §2.3.4] The intermediary considers the next hop to be unavailable; e.g., recent attempts to communicate with it may have failed, or a health check may indicate that it is down.

**Source:** RFC
**Level:** SHOULD
**Reading:** The proxy is the intermediary, and the next hop is the upstream proxy. The KDC is
not a hop. So `destination_unavailable` and the `connection_*` types would state a fault that
the upstream does not have, and would send the user to the wrong team. That
`destination_unavailable` recommends 503 is no reason to choose it. Three types are accurate.
`proxy_internal_response` recommends "the most appropriate status code", so it goes with 503
or 504. `proxy_internal_error` and `proxy_configuration_error` recommend 500. The second names a
rejected password best. The RFC makes the field itself optional (§4). The product promises it
on all error responses.
**Rule:** Given an error response for lack of a credential, then it has a `Proxy-Status` field
(product promise), and its `error` SHOULD be one of the three types named, never one that
says the upstream was tried.
**Freedom:** Which of the three. A status that differs from the recommended one, because
§2.1.1 allows that. Other parameters, within BREAKER-18.
**Broken by:** The KDC is down and the client reads `error=connection_timeout`. The user
reports a fault in the upstream proxy, which works.

### BREAKER-18 The error response reveals no secret and no identity

> [RFC 9209 §4] One of the primary security concerns when using Proxy-Status is leaking information that might aid an attacker. For example, information about the intermediary's configuration and backend topology can be exposed

> [RFC 4120 §5.9.1] This field contains additional text to help explain the error code associated with the failed request (for example, it might include a principal name which was unknown).

> [RFC 9110 §15.6] Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition.

**Source:** hazard
**Level:** MUST
**Reading:** Anything that reaches the listener is a client, and that includes other users'
processes on the same machine. They have not shown who they are. The text of a Kerberos error
may hold the principal, so to copy it out is a leak. With an account name, anyone can lock the
account from anywhere (Microsoft says so in the page cited at BREAKER-4). The last quotation
pulls the other way: the client should learn whether waiting helps. Both can be met.
**Rule:** Given any response that the proxy itself makes for lack of a credential, then neither
its header nor its body contains the password, a key, a ticket or a token. It also does not
contain the principal, the realm, the name or address of a KDC, a local file path or the
`e-text` of a KDC error. It SHOULD say whether the condition is temporary or needs action by
the operator.
**Freedom:** The wording and the media type. It may say that the proxy's Kerberos login failed
or was rejected. The details belong in the proxy's log, which is outside these rules.
**Broken by:** The body reads `[Root cause: KDC_Error] for alice@CORP.EXAMPLE at dc1:88`.

## Open questions

**OQ-1. The values of `L` and `W`.** No RFC and no promise gives them. MIT krb5 1.22
has a `request_timeout`. Its default, 0, sets no total limit and ends only after several tries. *Recommendation:* `L` at most 30 s and `W` at
most 60 s, documented for users. Tests use 60 s + 1 s as the upper limit for any answer until
that is decided. A native library call that cannot be cancelled keeps its place until it
returns. If it can hang for ever, it must run where it can be killed. This must be checked on
macOS.

**OQ-2. A rejection that was not the password's fault.** RFC 4120 §5.9 warns that a KRB_ERROR
is not protected and can be forged. Also, a new password may not have reached every KDC. In
both cases BREAKER-4 stops a good password until its value changes or the proxy restarts (H4).
A slow retry, such as one per hour, would repair this, but it spends failed logons on every
stale password. *Recommendation:* keep the strict stop. Lockout harms the user everywhere, and
the stop harms only this proxy. Document that a restart clears it.

**OQ-3. 500 or 503 for a stopped password.** 503 promises that delay helps, and it does not.
500 with `proxy_configuration_error` is what RFC 9209 recommends. *Recommendation:* 500 with
`proxy_configuration_error`, and accept both in tests, because a client treats both as a
server error.

**OQ-4. Proofs that are rejected but whose answer is lost.** If the KDC receives proofs and its
answers are dropped, the proxy sees only silence. A wrong password then costs a failed logon
at each probe, and BREAKER-4 does not apply. *Recommendation:* accept this, and send the
first AS request of each attempt without a proof. If that gets no answer, no proof follows.
This covers all cases except a loss between the two messages. It costs one round trip. Make it
a rule if the three implementations can do it.

**OQ-5. An upstream that answers 407 to a good token.** After its service key is replaced, the
upstream rejects a held service ticket for hours (H4). To log in again on each 407 would let
the upstream cause a flood of logins (H2). *Recommendation:* drop the service ticket but keep
the TGT, at most once per `C`, and do not count it as a failure. The rule belongs with the
rules for the upstream, not here.

**OQ-6. Failures that never reach a KDC.** BREAKER-6 lets an empty credential cache count or
not. If it counts, `kinit` helps only after up to `C`. *Recommendation:* do not count it where
the platform allows the distinction. Tests accept both.

## State and events

The smallest state for these rules:

| Variable | Values | Needed for |
| --- | --- | --- |
| `breaker` | closed(k) with 0 ≤ k < `N`, open(until), probing | 6 to 10 |
| `attempt` | none, running(password value or none, proof sent or not, started at) | 1, 2, 13, 14 |
| `stopped` | none, or the one password value last rejected | 4 |
| `configured` | the password value now in the file | 4 |
| `tgt`, `ticket` | none, valid until a time, refused | 2, 8, 11, 12 |
| `request[i]` | new, waiting(since), forwarded, answered(error), gone | 12 to 16 |
| `tunnel[i]` | up, down | 12 |
| `now` | a clock that only moves forward | 7, 9, 13 |

`probing` always has a running attempt, and an attempt from any other state is an ordinary one.
A model can use N = 2, three requests, two password values and `C` = 2 ticks. History variables
for the checks: the number of attempts, the rejected proofs per password value, and the final
responses per request.

**The environment controls:**

- a request arrives; its client leaves (a half-close is not leaving)
- the KDC grants, rejects the password, returns another error, refuses the TGT, or is silent
- a KDC answer is lost after the KDC has counted the proof (OQ-4)
- the password in the file changes, or is saved again unchanged
- a ticket expires, time passes, the system clock is stepped
- a tunnel ends through its endpoints

**The implementation must do, within the allowance:**

- end an attempt that has run for `L`, and answer a request that has waited for `W`
- answer all waiting requests when the breaker opens or the password is stopped
- forward the waiting requests when an attempt succeeds
- start a probe for the first request after `C`

**The implementation may choose, and a model leaves it open:**

- a request that arrives during an attempt waits or is refused
- after a failure below `N`, the waiting requests share it or start the next attempt
- which waiting request goes next
- when, after 5/6 of its lifetime, a ticket is replaced
- whether a failure without a KDC message counts
- whether an attempt without a proof is cancelled when nobody waits
- which permitted status, error type and Retry-After is sent

**Safety properties:** at most one running attempt; at most one rejected proof per KDC between
changes of the password; no attempt while open or stopped; attempts in a run without success
at most `N` + floor(`t` / `C`); at most one final response per request; no tunnel goes down
because of `breaker`, `stopped` or `attempt`.

**Liveness properties**, given that time passes: every waiting request leaves `waiting`; every
attempt ends; and if the KDC is well, the password is right and not stopped, and requests keep
coming, then a request is served at the latest by the first probe.
