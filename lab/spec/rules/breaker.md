# BREAKER: obtaining Kerberos credentials, and failing to

No RFC defines a circuit breaker. RFC 4120 says what the messages of a KDC mean, and the
HTTP RFCs say what a client may be told. The rest follows from four harms:

- **H1, lockout.** A directory counts wrong passwords and then locks the account. The user
  loses every service, not only this proxy.
- **H2, flood.** Clients retry, and each retry becomes work for a KDC that is already failing.
- **H3, stranding.** A client waits for an answer that cannot come.
- **H4, afterlife.** The cause is gone, but the proxy still refuses.

## Words

Each word is defined here and nowhere else. The rules use only these.

**Modes and tickets**

- **Password mode, cache mode.** In password mode the proxy holds a password. In cache mode it
  uses the credential cache of the platform, and it can make no proof.
- **TGT:** the ticket-granting ticket of the user's own realm. **Service ticket:** a ticket for
  the service of the upstream proxy.
- **Usable:** a ticket is usable from its grant to its own end time, unless BREAKER-7 retires it
  earlier. The proxy may stop using a ticket early, by at most 5 minutes and at most a sixth of
  its lifetime.
- **Replacement time** of a TGT: the moment when 5/6 of its lifetime has passed. Other tickets
  have none.
- **Held:** a ticket is held while the proxy, or in cache mode the cache, keeps it.

**Requests**

- **Request that needs a credential:** a request that goes to the upstream proxy with a token,
  while no usable service ticket is held. It needs one from the moment when the proxy has its
  complete header, until it is forwarded or refused or its client has left.
- **Refused:** the proxy answers the request with an error of its own (BREAKER-12 to 14).
- **Ready:** an answer is ready when nothing but earlier responses on the same connection, or
  the client's own slowness, delays its delivery. The rules bound the readiness, not the
  delivery.

**Attempts**

- **Attempt:** one effort of the proxy to get a service ticket from the KDC. It includes the
  search for a KDC, every AS and TGS exchange, every change of transport and every message that
  is sent again. To make a token from a held service ticket is not an attempt.
- **Admission:** the one step in which the proxy finds that an attempt is allowed and starts it.
- **Refresh:** an attempt that is started while no request needs a credential.
- **Proof:** an AS request with pre-authentication data made from the password. Only a proof can
  cost a failed logon. Copies with identical bytes are one proof, whether they go to one KDC or
  to several. If a method needs several rounds, the messages of one run are one proof. The first
  answer to a proof is its answer. The KDC **accepts** the proof if it grants a TGT, and
  **rejects** it if it answers `KDC_ERR_PREAUTH_FAILED` (24).
- **Login:** the AS exchange of an attempt, with the AS request before the proof if there is one.
- **End:** the one moment from which the attempt can send nothing more. It has one of three
  outcomes.
  - **Success:** in this attempt, the KDC has granted a usable service ticket. A TGT alone is no
    success.
  - **Void:** the attempt has sent no packet to a KDC, and either the proxy has withdrawn it
    because no request was left in it, or it ended for a cause that the proxy knows to lie in its
    own machine, such as a password file that it cannot read or an empty cache.
  - **Failure:** every other end.

**Protection**

- **Stop:** a mark on one password value (BREAKER-5). **The password is stopped** while the
  configured value is the marked one. Trailing CR and LF are not part of a value.
- **Count:** the number of failures since the last success (BREAKER-8).
- **Open:** the state of the breaker that BREAKER-9 begins and ends. At all other times the
  breaker is **closed**.
- **Probe:** an attempt that is admitted while the count is `N` or more.

**Limits.** They are exact and are measured on a clock that only moves forward. Tolerances for
tests appear only under "Undecided".

| Limit | Meaning | Value | From |
| --- | --- | --- | --- |
| `N` | failures that open the breaker | `-cb-threshold`, 1 to 4294967295, default 3 | product promise |
| `C` | how long it stays open | `-cb-timeout`, greater than zero, default 30 s | product promise |
| `L` | longest attempt | 30 s | proposed, the product owner decides |
| `W` | longest time that one request needs a credential | 60 s | proposed, the product owner decides |

All state belongs to one process and is lost when it ends. Two proxies with one account spend
its failed logons separately.

## Attempts

### BREAKER-1 A request that needs a credential joins an attempt, starts one or is refused

> [RFC 4120 §10] Kerberos is vulnerable to many kinds of denial of service attacks: [...] and those by overloading the Kerberos KDC itself with repeated requests.

**Source:** hazard, and the product promise that concurrent callers wait
**Level:** MUST
**Reading:** The proxy is a Kerberos client with one identity and one target service. All its
requests need the same ticket, so a second attempt beside the first gains nothing. With a wrong
password, 20 parallel attempts cost 20 failed logons before the first answer arrives (H1). No
overlap is safe for every `N`, because the outcome that should have prevented an attempt is not
known yet. So there is one place, and whoever finds it taken joins. The four cases below are
complete. They are judged in one step, because a check that is made before a wait is stale after
it.
**Rule:** Given a request that needs a credential, when it arrives, then in one step the first
case that fits applies:

| Case | State | What happens |
| --- | --- | --- |
| 1 | an attempt has not ended | the request joins it |
| 2 | password mode, no usable TGT is held, and the password is stopped | it is refused at once |
| 3 | the breaker is open | it is refused at once |
| 4 | none of these | an attempt is admitted at once, and the request is in it |

A refresh is admitted only in case 4. The password value is read anew in this step. If it cannot
be read, case 2 does not fit.
**Freedom:** How requests wait, and in which order they are served. The proxy may be unable to
know that a client has left, and then its request counts as present. Cases 2 and 3 may be
judged in the other order.
**Broken by:** `N` = 3. Ten requests queue for the place. The third attempt fails and the breaker
opens. The fourth request had passed the check before it queued, so it logs in anyway.
**Undecided:** A request that arrives less than 1 s before or after an end, an opening, a closing
or a change of the password file. Both neighbouring cases are accepted. "At once" is at most 1 s
in a test. Two TGS requests that follow each other may be one attempt or two, unless the record
of ends decides it.

### BREAKER-2 The end of an attempt settles every request in it, and none waits longer than W

> [RFC 9110 §15] A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges.

> [RFC 9112 §9.6] Note that a TCP connection that is half-closed by the client does not delimit a request message, nor does it imply that the client is no longer interested in a response.

**Source:** hazard
**Level:** MUST
**Reading:** The proxy is the server towards the client. The RFC demands one final response and
names no time (H3). One success serves everybody. If each request in turn made its own attempt,
a burst of 500 would send 500 logins one after another (H2). After a failure, a waiting request
is in the same position as one that arrives now. So it needs no rule of its own: BREAKER-1
judges it again. `W` is needed for this case, because `N` may be four thousand million.
A half-closed connection is not a client that has left.
**Rule:** Given the requests that are in an attempt, when it ends, then at once:
(a) after a success, each goes to the upstream with a token made from the ticket granted;
(b) after a void, each is refused;
(c) after a failure, the request that started the attempt is refused, and each other one is
refused or is judged once more by BREAKER-1 as if it arrived now.
Given a request that has needed a credential for `W`, then it is refused, and the attempt goes
on. If a success comes at that same instant, the refusal wins.
Each request gets at most one final response, and exactly one if its client stays.
**Freedom:** The choice in (c), for each request.
**Broken by:** Ten requests wait for a login. It succeeds. The other nine log in one by one.
**Undecided:** A settlement up to 1 s after the end, or up to `W` + 1 s. A success within 1 s of
`W`. Whether a client that closed its connection within 1 s of the end was still served.

### BREAKER-3 An attempt ends through its own result or at L, never because a client left

**Source:** hazard
**Level:** MUST
**Reading:** Two harms meet here. A KDC can accept a connection and stay silent. The attempt then
keeps the only place for ever, so it needs a limit (H3). On the other side, an attempt that dies
with its client throws the answer away. A client with a timeout of 1 s and a KDC that needs 2 s
would send one rejected proof after another, and none would be counted or stopped (H1).
Withdrawal is harmless only while no KDC has seen anything. The place is free only when the old
attempt can send nothing more. If a library call cannot be ended, it must run where the proxy
can end it from outside.
**Rule:** Given an attempt that has not ended when `L` has passed since its admission, then it
ends at that instant as a failure. An answer counts only if the proxy has read it before that
instant. A TGT that was granted before it stays held. After the end of any attempt, the proxy
sends no message for it, and an answer to it changes nothing.
Given an attempt that has sent a packet to a KDC, when any or all of its clients leave, then it
goes on as if they had stayed. Its end has its full effect.
**Freedom:** Whether an attempt that has sent nothing to a KDC, and in which no request is left,
is withdrawn or goes on. A failure may end the attempt earlier than `L`, as soon as the proxy
stops trying. How often a message is sent again.
**Broken by:** The KDC takes 2 s and the password is wrong. `curl --max-time 1` runs in a loop.
Each run cancels its login unseen. The account is locked within a minute.
**Undecided:** An answer that the KDC sends within 1 s of `L`. A message that reaches the KDC up
to 1 s after `L`. The admission itself is hidden. It lies between the arrival of the request and
the first packet to the KDC.

## Protecting the account

### BREAKER-4 An attempt makes one proof, and the KDC has asked for it

> [RFC 4120 §8.1] If the method is not used in the initial request and the error KDC_ERR_PREAUTH_REQUIRED is returned specifying PA-ENC-TIMESTAMP as an acceptable method, the client SHOULD retry the initial request using the PA-ENC-TIMESTAMP

> [RFC 4120 §3.1.2] If a KDC receives a request identical to one it has recently processed successfully, the KDC MUST respond with a KRB_AS_REP message rather than a replay error.

**Source:** hazard
**Level:** MUST for the number of proofs, SHOULD for the AS request without a proof
**Reading:** The breaker counts attempts, so it limits failed logons only if an attempt cannot
hide several (H1). Copies of the same proof are allowed, since UDP loses packets. They are not
free. The second quotation protects copies of a *successful* request only. A KDC may count each
copy of a wrong proof. If the proof goes to several KDCs, each may count it, and where they
share their counts the numbers add up.
MIT krb5 asks the primary KDC when another KDC has rejected a password, "in case the user's
password has just been changed" and has not reached the replica
(`primary_kdc` in <https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html>).
This repairs a real fault for the price of one more logon, so it is the only exception.
An AS request without a proof finds out whether the KDC answers at all, and it brings the salt
and the encryption type. A silent KDC then never receives a proof.
**Rule:** Given an attempt in password mode, then:
(a) it makes at most one proof, from one password value;
(b) if a KDC that is not the primary rejects that proof, it may make one more from the same
value and send it to the primary only;
(c) its first AS request SHOULD carry no proof, and the proof SHOULD follow only when a KDC has
answered that request with `KDC_ERR_PREAUTH_REQUIRED`.
**Freedom:** Whether the exception in (b) is used. How many copies of one proof are sent and to
which KDCs. If the proxy cannot tell that a KDC is not the primary, it does not use (b).
**Broken by:** The KDC rejects the proof for one encryption type. The library builds a new proof
for each of four other types. One request costs five failed logons, and the count rises by one.
**Undecided:** Nothing in (a) and (b), because the test KDC compares the bytes. In (c), a proof
that comes first is reported and is no fault.

### BREAKER-5 A rejected password value is not used again

> [RFC 4120 §3.1.3] If required to do so, the server pre-authenticates the request, and if the pre-authentication check fails, an error message with the code KDC_ERR_PREAUTH_FAILED is returned.

**Source:** hazard, and the product promise about a rejected password
**Level:** MUST
**Reading:** The same value will most likely fail again, and each repeat can cost a failed logon.
A breaker alone does not prevent H1. Take `N` = 3, `C` = 30 s, requests that never stop, attempts
that end at once, and a directory that counts every wrong proof. Three proofs go out together,
then one after each `C`. The tenth follows after 210 s. Microsoft's baseline locks at 10
failures and forgets them after 15 minutes:
<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold>
and, in the same folder, `reset-account-lockout-counter-after`. The example in MIT's manual is
10 failures with at most 180 s between them:
<https://web.mit.edu/kerberos/krb5-latest/doc/admin/lockout.html>. What a real directory counts
depends on its own policy, on its replicas, on the password history and on other clients. A site
may lock at 3. So the least safe number of repeats is zero.
The error does not say why the check failed. Any code 24 in answer to a proof therefore stops
the value, whatever salt the KDC named. RFC 4120 §5.9 warns that errors can be forged and SHOULD
NOT serve security-critical purposes. The stop only forbids, so a forger gains an outage of this
proxy and no access. That price is accepted, because a lockout harms the user everywhere.
The mark must outlive a moment in which the file holds something else. An editor that empties
the file and writes the same password back must not cause a login.
**Rule:** Given a proof made from value P, when a KDC has rejected it and the primary has not
accepted the second proof of BREAKER-4 (b), then P is marked from the end of that attempt. No
proof is made from a marked value, whatever the breaker does. The mark on P ends when a KDC has
accepted or rejected a proof made from another value, or when the proxy restarts. A rejection
moves the mark to that other value.
The mark forbids proofs from P and nothing else. It never applies to another value, also when
the file changed while the proof from P was unanswered.
**Freedom:** How the file is watched between requests. A password that was typed at a terminal
cannot change, so its stop lasts until a restart.
**Broken by:** The password expires on Friday and is changed on the user's desktop. The proxy
sends the old one every 30 s for a browser tab that reloads. The account is locked within four
minutes.
**Undecided:** Which value was read, if the file changes less than 1 s before the first message
of an attempt or during it. The test compares the proof with both values.

### BREAKER-6 A login needs a client and a TGT that is missing or old

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

> [RFC 4120 §2.3] If a renewable ticket is not renewed by its expiration time, the KDC will not renew the ticket.

**Source:** hazard, and the product promise about 5/6 of the lifetime
**Level:** MUST
**Reading:** Each login risks a failed logon and loads the KDC. One that no client asked for
spends that at night for nobody (H1). A TGT that was granted on the way to a failed attempt is
good, so the next attempt uses it. Renewal costs no password, but a proxy that renews in a loop
floods a healthy KDC, and each success would clear the count (H2). So it gets a time and a
number. The only time that the product names is the replacement time.
**Rule:** Given password mode, then:
(a) an AS request is sent only in an attempt that a request started or joined;
(b) while a usable TGT is held and its replacement time has not come, no AS request is sent,
except under BREAKER-7;
(c) a refresh, and a TGS request with the RENEW option, happen only from the replacement time of
the TGT on;
(d) each TGT is presented for renewal at most once, and when the KDC declines, the attempt goes
on with what else it may do;
(e) a refresh that succeeds without a new TGT is the last one for that TGT.
**Freedom:** Whether there is any refresh or renewal, and whether a refresh starts with or
without a request. From the replacement time on, an attempt may renew the TGT, log in, or use the
TGT until its end, and if one of these brings nothing, it may try the others.
**Broken by:** A library renews the TGT in the background, falls back to the stored password, and
retries on its own schedule. The account is locked while no client is connected.
**Undecided:** An AS request within 1 s before the replacement time. In a test the lifetimes are
long enough to keep the 5 minutes of early end and the last sixth apart.

### BREAKER-7 A TGT that the KDC refuses is replaced

> [RFC 4120 §7.5.9] KDC_ERR_TGT_REVOKED 20 TGT has been revoked

> [RFC 4120 §7.5.9] KRB_AP_ERR_BAD_INTEGRITY 31 Integrity check on decrypted field failed KRB_AP_ERR_TKT_EXPIRED 32 Ticket expired

> [RFC 4120 §7.5.9] KRB_AP_ERR_BADKEYVER 44 Specified version of key is not available

**Source:** hazard
**Level:** MUST
**Reading:** A TGT can become useless before its end time, for example when the key of the realm
is replaced. If the proxy keeps offering it, every probe fails for hours, although the password
is good (H4). Errors 20 and 32 are judgements on the ticket. Errors 31 and 44 may also have a
cause that a new TGT does not cure, such as a damaged message. So they allow one try with a new
TGT, and they do not condemn the old one.
**Rule:** Given password mode and a TGS request that presents the held TGT, when the KDC answers
20 or 32, then this TGT is retired: it is no longer usable and is never sent again.
When it answers 31 or 44, then this TGT is not sent again before a login has been tried.
In all four cases the attempt logs in and asks again with the new TGT, if BREAKER-4, 5 and 6 (a)
allow a login. It does so once. If the new TGT meets one of the four errors too, the attempt
ends as a failure.
**Freedom:** The login may be left to the next admitted attempt. This one then ends as a failure.
After error 31 or 44, if the login is forbidden or grants no TGT, the old one may be used again.
A TGT of another realm may be held, if any KDC error about it discards it. In cache mode the
proxy cannot log in. There each attempt reads the cache anew, so that a new `kinit` helps.
**Broken by:** The key of the realm is changed. The proxy meets error 31 on each probe and
refuses all requests until the evening.
**Undecided:** Whether a login belongs to the attempt that met the error or to the next one, if
that attempt could already have been admitted.

## Protecting the KDC

### BREAKER-8 A failure adds one to the count, a success clears it, nothing else touches it

> [RFC 4120 §7.2.1] the KDC MUST return KRB_ERR_RESPONSE_TOO_BIG, forcing the client to retry the request using the TCP transport.

**Source:** hazard
**Level:** MUST
**Reading:** The threshold is promised as a number of consecutive failures. Attempts do not
overlap, so their ends have one order. The count is a statement about the KDC. A request that is
served from a held ticket says nothing about the KDC. If that cleared the count, each request
could send one more attempt to a failing KDC, and the breaker would never open (H2). An error
that only names the next step, such as 25 or 52, does not end an attempt.

| Cause of the end | Outcome | Marks the value (BREAKER-5) |
| --- | --- | --- |
| Service ticket granted | success | no |
| KDC not found, not reachable, or silent until `L` | failure | no |
| Proof rejected (24) | failure, unless the attempt still succeeds with its TGT | yes |
| Password expired (23), account locked (18), clock skew (37) | failure | no |
| TGT granted, but no service ticket | failure | no |
| Any other final KDC error or unusable reply | failure | no |
| Nothing sent, and the cause is known to be local, or the attempt was withdrawn | void | no |

All failures count, because an attempt a moment later would meet the same cause. Only a rejection
marks the value. The other causes can be cured without a new password, and a mark would outlive
the cure (H4).
**Rule:** Given an attempt, when it ends in failure, then the count rises by one. When it ends in
success, the count is zero. A void, a refusal, a client that leaves, an answer of the upstream, a
granted TGT, a changed password and the passing of time leave the count as it is.
**Freedom:** If a platform library reports that an attempt brought nothing but hides the cause,
and no packet went to a KDC, the end may be treated as a void or as a failure. Above `N` the
exact count has no effect and need not be kept.
**Broken by:** `N` = 3 and the TGS refuses the service. Each attempt logs in, gets a TGT, clears
the count, and fails. The breaker never opens.
**Undecided:** The count is hidden. A test sees it only through the attempts that BREAKER-1 admits
or refuses. If the KDC saw no packet, a test does not know whether an attempt took place.

### BREAKER-9 The breaker is open for exactly C after a failure that makes the count N or more

**Source:** hazard, and the product promise about `N` and `C`
**Level:** MUST
**Reading:** A failing KDC does not get better from more requests (H2). The time runs from the end
of the failed attempt, because then the proxy learns of it. Everything about probes follows from
this rule together with BREAKER-1, 2 and 8. The first request after `C` starts a probe, and the
others join it. A failed probe leaves the count at `N` or more, so it opens the breaker for a new `C`.
A successful one clears the count. A void changes nothing, so the next request starts a new probe.
Neither refusals nor the system clock may move the end of the period. A client that retries each
second would keep the breaker open for ever. A period measured on the system clock would grow
when somebody corrects the clock, and a wrong clock is itself a cause of failures (H4).
In a run of failures with no success between them, the start of attempt `N` + j lies at least `C`
after the end of the attempt before it. So in any time t at most `N` + floor(t / `C`) attempts of
the run start.
**Rule:** Given a failure that ends at time T and leaves the count at `N` or more, then the breaker
is open from T until T + `C`. At T + `C` it is closed. No other event opens it, and none closes
it earlier. In particular these do not: a refusal, a new password, a new `kinit`, a client that
leaves, and a step of the system clock.
**Freedom:** Time in which the machine sleeps may count or not.
**Broken by:** The clock is two hours fast and the KDC reports skew. The breaker opens. The clock
is set back by two hours. The proxy refuses for two hours and 30 s.
**Undecided:** The end of an attempt is hidden. A test takes the earliest moment that the record
allows for "too early", with 0.1 s for the resolution of its clocks. It takes the latest one plus
1 s for "too late". A request that arrives in between is accepted in either way. A test uses `C`
of 2 s or more.

### BREAKER-10 What needs no credential from the KDC goes on

> [RFC 9110 §9.3.6] A tunnel is closed when a tunnel intermediary detects that either side has closed its connection

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

**Source:** hazard
**Level:** MUST
**Reading:** The breaker and the stop protect the KDC and the account. Work that sends nothing to
the KDC endangers neither, so to stop it is pure loss. For a tunnel the RFC names the reason to
close, and a credential that has run out is not one. A service ticket has its own end time. A
TGT of ten hours can give a service ticket of one hour, and the age of the TGT says nothing about
it.
**Rule:** Given an open breaker, a stopped password, or an attempt that has not ended, then:
(a) established tunnels carry data as before;
(b) requests that were already forwarded are completed;
(c) requests that go direct under `-noproxy` are served;
(d) a request for the upstream that arrives while a usable service ticket is held is forwarded
with a token at once, and does not wait for a refresh.
The proxy SHOULD hold each service ticket until it is no longer usable.
**Freedom:** An implementation may hold no service ticket at all beyond the attempt that brought
it. Then every request for the upstream needs a credential. The choice is fixed for the whole
life of the process, and (d) has no case.
**Broken by:** The KDC goes down for an hour. The proxy opens its breaker and closes a working SSH
tunnel, or refuses requests while it holds a service ticket for eight more hours.
**Undecided:** A request within 1 s of the end time of the ticket, or in the time by which the
proxy may stop using it early. A tunnel that ends within 1 s of an action of its endpoints.

### BREAKER-11 Each request to the upstream carries a new authenticator

> [RFC 4120 §3.2.2] Authenticators MUST NOT be re-used and SHOULD be rejected if replayed to a server.

> [RFC 4120 §3.2.3] The replay cache will store at least the server name, along with the client name, time, and microsecond fields from the recently-seen authenticators, and if a matching tuple is found, the KRB_AP_ERR_REPEAT error is returned.

**Source:** RFC
**Level:** MUST
**Reading:** The proxy is the client of the Kerberos AP exchange, and the upstream is the server.
Requests share the service ticket. They must not share the authenticator inside the token, or the
upstream may reject all but one. The second quotation says what the server compares: the
names, the time and the microseconds. So two tokens that look different can still be a replay.
**Rule:** Given two messages to the upstream that each carry a token, then their authenticators
differ in the pair of `ctime` and `cusec`. This holds also when one request is sent to the
upstream twice.
**Freedom:** Everything else about the token.
**Broken by:** A success gives one token to three waiting requests. Or three tokens are made in the
same microsecond, from a clock that is too coarse.
**Undecided:** Nothing. The test upstream has the service key and reads the authenticator.

## What the client is told

### BREAKER-12 A missing credential is a 5xx, never a 407, and nothing goes upstream

> [RFC 9110 §15.5.8] The 407 (Proxy Authentication Required) status code is similar to 401 (Unauthorized), but it indicates that the client needs to authenticate itself in order to use a proxy for this request.

> [RFC 9110 §15] 5xx (Server Error): The server failed to fulfill an apparently valid request

> [RFC 9110 §9.3.6] Any response other than a successful response indicates that the tunnel has not yet been formed.

**Source:** hazard, and the product promise to authenticate for clients that cannot
**Level:** MUST
**Reading:** The RFC gives the meaning of the codes, and no MUST for this case. The proxy is the
server that answers the client. The client's request is valid, and the credential that is missing
is the proxy's own. A 407 would state something false. It would also do harm: a browser asks the
user for a password that nobody needs. If the proxy forwarded the request without a token, the
407 of the upstream would reach the client with the same effect.
**Rule:** Given a request that is refused, then its final response has a 5xx status and no
`Proxy-Authenticate` field, and the upstream receives no byte of the request. For CONNECT there
is no tunnel.
**Freedom:** Which 5xx (BREAKER-13). The proxy may already have opened a connection to the
upstream. The client's connection may stay open or close under the usual rules of HTTP. What the
proxy does with a 407 that answers a good token belongs to the rules about the upstream.
**Broken by:** The breaker is open. The proxy sends the CONNECT without a token and relays the
upstream's `407` with `Proxy-Authenticate: Negotiate`.
**Undecided:** Nothing.

### BREAKER-13 The error says truthfully whether waiting helps, and does not blame the upstream

> [RFC 9110 §15.6.4] The 503 (Service Unavailable) status code indicates that the server is currently unable to handle the request due to a temporary overload or scheduled maintenance, which will likely be alleviated after some delay.

> [RFC 9110 §10.2.3] When sent with a 503 (Service Unavailable) response, Retry-After indicates how long the service is expected to be unavailable to the client.

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition.

> [RFC 9209 §2.3.29] The intermediary generated the response itself without attempting to connect to the next hop.

> [RFC 9209 §2.3.30] The intermediary encountered an internal error unrelated to the origin.

> [RFC 9209 §2.3.31] The intermediary encountered an error regarding its configuration.

**Source:** hazard, and the product promise of `Proxy-Status` on all error responses
**Level:** SHOULD for the choice in the table, MUST for the truth of the fields
**Reading:** The RFCs give the meaning of the fields. They know neither a breaker nor its `C`. 503
fits what time will cure. A stopped password is not cured by time, so 500 fits better. 502 fits
nothing here, because a KDC error is a valid answer from a server that is not on the route. 504
can be defended when the KDC was silent.
In `Proxy-Status` the next hop is the upstream proxy. The KDC is no hop. A type such as
`connection_timeout` or `destination_unavailable` sends the user to the wrong team. The type
`proxy_internal_response` says that no connection to the next hop was tried, so it is false if
the proxy connected first.
A `Retry-After` that is too short makes a polite client return in a loop (H2), and one that is too
long prolongs the outage (H4). A date would depend on two clocks, and a wrong clock is one of
the failures that this field reports.
**Rule:** Given a refusal, then the status and the error type SHOULD be those of the first row that
fits at that moment:

| Reason | Status | Error type | `Retry-After` |
| --- | --- | --- | --- |
| The password is stopped | 500, or 503 | `proxy_configuration_error` | SHOULD NOT be sent |
| The breaker is open | 503 | `proxy_internal_response` or `proxy_internal_error` | MAY be sent |
| A void through a local cause | 500 or 503 | `proxy_configuration_error` or `proxy_internal_error` | MAY be sent |
| Any other failure, or `W` has passed | 503, or 504 if the KDC was silent | `proxy_internal_response` or `proxy_internal_error` | MAY be sent |

The response MUST have a `Proxy-Status` field with an `error` that is true. It MUST NOT name a
type that says that the upstream failed, or `proxy_internal_response` after a connection to the
upstream was tried.
If `Retry-After` is sent, it MUST be a number of seconds. While the breaker is open, this is the
rest of `C` when the header is written, rounded up. Otherwise it is from 1 to `C` rounded up.
**Freedom:** The two values in a cell. Other parameters of `Proxy-Status`, within BREAKER-14.
**Broken by:** The KDC is down and the client reads `error=connection_timeout`. The user reports a
fault in the upstream proxy, which works. Or the breaker has 25 s to go, the proxy sends
`Retry-After: 0`, and the client returns in a tight loop.
**Undecided:** `Retry-After` may differ by 1 s from the value that the record gives. Within 1 s of
a change of state both rows are accepted. A departure from a SHOULD is reported and is no fault.

### BREAKER-14 The error reveals no secret and no identity

> [RFC 9209 §4] One of the primary security concerns when using Proxy-Status is leaking information that might aid an attacker. For example, information about the intermediary's configuration and backend topology can be exposed

> [RFC 4120 §5.9.1] This field contains additional text to help explain the error code associated with the failed request (for example, it might include a principal name which was unknown).

> [RFC 9110 §15.6] Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition.

**Source:** hazard
**Level:** MUST for what is kept back, SHOULD for the explanation
**Reading:** Whoever reaches the listener is a client, and that includes other users' processes on
the same machine. The text of a Kerberos error may hold the principal. With an account name,
anyone can lock the account from anywhere (H1). The last quotation pulls the other way, but a
fixed text can say whether waiting helps and give nothing away.
**Rule:** Given a refusal, then no part of the response holds the password, a key, a ticket, a
token, the principal, the realm, the name or address of a KDC, a local file path or the text of a
KDC error, neither plain nor encoded. This covers the reason phrase, the header, the body, the
trailers and interim responses. The body SHOULD say whether the condition is temporary or needs
the operator.
**Freedom:** The wording and the media type. It may say that the proxy's own Kerberos login failed
or was rejected. The log is outside these rules.
**Broken by:** The body reads `[Root cause: KDC_Error] for alice@CORP.EXAMPLE at dc1:88`.
**Undecided:** The test gives each secret and each name a marker that occurs nowhere else, and
looks for it in plain, base64 and percent-encoded form. A leak in another form is not seen.

## What the user must be told

These risks remain with every rule kept. They belong in the README, beside the text on lockout.

- **Lost answers.** If the KDC receives a proof and its answer never arrives, the proxy learns
  only of a failure. A wrong password can then cost a failed logon in each attempt. Below `N`
  failures the attempts are spaced only by `L`, because each waits for its answer. From then on
  they are spaced by `L` and `C` together. With the defaults that is three in the first 90 s and
  then one a minute, for as long as clients ask. A large `-cb-threshold` removes the second bound.
- **Several KDCs.** Copies of one proof may each be counted. One rejected value then costs up to
  one failed logon for each copy, and one more if the primary is asked.
- **Several processes.** Each proxy process spends its own failed logons. A restart forgets the
  stop and the count, so a supervisor that restarts the proxy again and again removes the
  protection.
- **A stop that is not the password's fault.** A forged error, or a new password that has not
  reached the KDC, can stop a good value. A restart clears it.

## Open questions

**OQ-1. The values of `L` and `W`.** 30 s and 60 s are proposals. The README does not mention them.
`W` = 2 `L` lets a request live through two silent attempts. See PROMISE-B1.

**OQ-2. May an implementation throw the service ticket away?** BREAKER-10 permits it. A KDC outage
is then felt at once, although the KDC has granted a ticket for hours. See PROMISE-B4.

**OQ-3. Can a native library call be ended at `L`?** On macOS the call may not be cancellable. If
it can hang for ever, BREAKER-3 demands a separate process or something equal. This has to be tried
on macOS.

**OQ-4. An upstream that answers 407 to a good token.** This moves to the rules about the upstream.
It touches this area in one point: a service ticket that the upstream refuses must be dropped at
some time, and that must not allow the upstream to cause a flood of attempts.

## State and events

#### The state

| Variable | Values | Rules |
| --- | --- | --- |
| `now` | time, only forward | all limits |
| `count` | 0 to `N` (`N` stands for `N` or more) | 8, 9 |
| `openUntil` | none, or a time. The breaker is open while `now` < `openUntil` | 1, 9 |
| `attempt` | none, or a record of the fields below | 1 to 8 |
| `attempt.since` | time of the admission | 3 |
| `attempt.starter` | a request, or none | 2, 6 |
| `attempt.sent` | no, yes: whether a packet went to a KDC | 3 |
| `attempt.value` | none, or the password value in use | 4, 5 |
| `attempt.proof` | none, unanswered, accepted, rejected, unanswered by the primary, rejected by the primary | 4, 5 |
| `attempt.step` | idle, AS sent, proof sent, TGS sent, renewal sent | 4, 6, 7 |
| `configured` | the password value in the file, or unreadable | 1, 5 |
| `marked` | none, or one password value | 1, 5 |
| `tgt` | none, or a record: end time, replacement time, `doubted` (after 31 or 44), `renewed`, `refreshed` | 6, 7 |
| `ticket` | none, or an end time | 1, 10 |
| `request[i]` | absent, in the attempt (since, has started one or not), forwarded, refused, gone | 1, 2, 12 |
| `tunnel[i]` | up, down | 10 |
| `holdsTickets` | constant: yes or no | 10 |

There is no "probing" state. A probe is an attempt with `count` = `N`. A retired TGT is `tgt` =
none. A small model needs `N` = 2, three requests, two password values, one primary KDC and one
other, `C` = 2, `L` = 2 and `W` = 4 ticks.

#### Events of the environment

"Lab" means that the test causes the event itself and so knows its time.

| Event | Seen at | Does the proxy see it? |
| --- | --- | --- |
| A request arrives | client socket | yes |
| A client leaves. A client half-closes | client socket | perhaps, and later |
| The KDC asks for pre-authentication (25) | KDC socket | when it reads the answer |
| The KDC accepts a proof and grants a TGT | KDC socket | when it reads the answer |
| The KDC rejects a proof (24). A primary accepts or rejects the second one | KDC socket | when it reads the answer |
| The KDC grants the service ticket, or refuses it although it has just granted the TGT | KDC socket | when it reads the answer |
| The KDC refuses the TGT (20, 32, 31, 44) or declines a renewal | KDC socket | when it reads the answer |
| The KDC answers with another error | KDC socket | when it reads the answer |
| The KDC stays silent, or holds a connection open for ever | KDC socket, as an absence | only through `L` |
| The KDC judges a proof and its answer is lost | lab | no. It looks like silence |
| An answer comes after `L` | KDC socket | it may, but it has no effect |
| The password file changes, is saved again unchanged, is empty for a moment, or cannot be read | lab | when it reads the file |
| The same during an attempt, before or after the proof | lab | when it reads the file |
| A ticket reaches its end time or its replacement time | lab, which granted the times | yes |
| The system clock is stepped | lab | no rule depends on it, but tickets and authenticators do |
| Time passes | all clocks | yes |
| An endpoint closes a tunnel | client or target socket | yes |

#### Events of the implementation

| Event | Visible or hidden |
| --- | --- |
| A request joins the attempt | hidden. No answer comes, and the KDC sees nothing new |
| Admission of an attempt, a probe or a refresh | hidden. The first packet at the KDC socket follows it |
| AS request without a proof, proof, copy of a proof, proof to the primary | visible at the KDC socket |
| TGS request, renewal | visible at the KDC socket |
| The proxy reads an answer | hidden |
| End in success | hidden. Forwarded requests at the upstream socket follow it |
| End in failure | hidden. Refusals or the next attempt follow it |
| End as a void, withdrawal | hidden |
| The count changes, the breaker opens or closes, a value is marked, a TGT is retired | hidden |
| A request is forwarded with a token | visible at the upstream socket |
| A request is refused | visible at the client socket |
| A request is judged again after a failure | hidden |

#### Safety properties

1. At most one attempt has not ended (1).
2. While the breaker is open, and after the end of an attempt, the KDC gets no packet (1, 3, 9).
3. No proof is made from the marked value. The mark follows a rejection of that same value (5).
4. An attempt makes one proof, or two if a KDC that is not the primary rejected the first (4).
5. An AS request belongs to an attempt that had a request in it or was started by one. A usable
   TGT before its replacement time excludes it, unless the KDC has answered 20, 32, 31 or 44 (6, 7).
6. A TGT that met 20 or 32 is not sent again. Each TGT is presented for renewal once at most (6, 7).
7. `count` changes only at an end in failure or success. An end in success needs a service ticket
   that the KDC granted in that attempt (8).
8. In a run of failures at most `N` + floor(t / `C`) attempts start in any time t (9).
9. No attempt is older than `L`. No request has needed a credential for longer than `W` (2, 3).
10. A void attempt has sent nothing (3, 8).
11. A request reaches the upstream only with a token. A refused one never does. No request gets two
    final responses (2, 12).
12. No two messages to the upstream share an authenticator (11).
13. A tunnel goes down only through its endpoints or its own rules, and never through `attempt`,
    `openUntil` or `marked` (10).

#### Progress properties

"WF" is weak fairness: a step that stays possible is taken in the end. In a model with ticks it is
simplest to forbid a tick while a limit is reached or a request waits for a settlement. Then
the limits are safety properties, and only the fairness below is left.

| Property | Fairness that it needs |
| --- | --- |
| Every attempt ends | WF of the passing of time, WF of the end at `L`. Nothing from the KDC |
| Every request that needs a credential is forwarded or refused, or its client leaves | the same, and WF of the settlement after an end and of the refusal at `W` |
| An open breaker closes | WF of the passing of time |
| If the KDC answers well and in time from some moment on, nothing fails in the proxy's own machine, the configured value is right, is not marked and no longer changes, and again and again a request comes whose client stays, then some such request is forwarded | WF of the passing of time, of the arrival of such requests, of the settlement, of each next message of an attempt, and of the answers of the KDC |
| If a marked value is replaced by the right one, and the rest is as above, then some request is forwarded without a restart | the same |

The clients that stay are a real condition. If each client leaves before the first packet, each
attempt may end as a void, for ever. Strong fairness is not needed: once the breaker has closed and
no attempt runs, the admission stays possible at each arrival until it happens.
The model must reject these faults: a breaker that opens after `N` - 1 failures, one that never
opens, a probe that never ends, a TGT that clears the count, a mark that is set for the
configured value instead of the used one, and a proxy that refuses everything.

## Walks

Default limits, one KDC, password mode, `holdsTickets` = yes and an AS request without a proof
first, unless a walk says otherwise. Each result was derived by hand from the rules named.

- **(a) Ten requests at once with a wrong password.** The first starts an attempt and nine join (1). The KDC gets one proof and rejects it. The count is 1, the value is marked, and all ten are refused at once, those that are judged again by case 2 (2, 5). Cost: one failed logon.
- **(b) The KDC is silent for an hour, and one client retries every second.** Attempts start at about 0, 30 and 60 s, and the breaker opens at 90 s. Then a probe starts every 60 s, 30 s silent and 30 s open. That makes at most 61 attempts in the hour, under the bound of 3 + 120 (3, 9). None sends a proof (4 (c)). Each request is refused at once or within 30 s, and none waits for 60 s unless it is judged again (2).
- **(c) The password file changes from P to Q while the proof from P is unanswered.** If P is rejected, P is marked, the count rises by one, and Q is free (5). The next request, or one that is judged again, logs in with Q, after `C` if the breaker opened (1, 9). If P is accepted, the TGT is good and Q is read at the next login. If the answer is lost, the attempt fails at `L`, and the next one uses Q.
- **(d) The client that caused the probe leaves.** If a packet went to the KDC, the probe goes on and ends in success or failure with full effect (3). If not, it may end as a void. Then the count stays at `N`, the breaker is closed, and the next request starts a new probe (8, 9). If another request had joined, there is no withdrawal.
- **(e) The service ticket is valid, the TGT has passed 5/6, the breaker is open.** A request needs no credential and is forwarded at once (10 (d)). No refresh is admitted before the breaker closes (1). After that one may start and is a probe. If it fails, the breaker opens again, and requests are still forwarded until the service ticket ends. With `holdsTickets` = no, the request is refused.
- **(f) The AS exchange works and the TGS exchange fails three times.** With an error such as 7, attempt 1 logs in and fails, and attempts 2 and 3 use the TGT that is held (6 (b)). There is one login, the count is 3 and the breaker opens, because a TGT clears nothing (8). With error 20, 32, 31 or 44, each attempt logs in once (4 (a), 7), and the breaker opens just the same. The three logins are accepted, so they cost no failed logon.
- **(g) A request arrives in the instant in which an attempt ends.** Arrival and end are single steps, so one of them comes first. If the arrival does, the request is in the attempt and is settled with it. If the end does, BREAKER-1 judges the request by the new state. In neither order does it wait for an attempt that is over. A test accepts both.
- **(h) The attempt reaches `L` while its answer is on the way.** An answer that was read before `L` counts. At `L` the attempt is a failure, and the late answer changes nothing: no TGT is held, and no value is marked (3). A late rejection is thus a failed logon that the proxy does not know of. This is the first risk under "What the user must be told".

## Proposed promises

These are suggestions for the product owner. No rule above depends on them. The new values would
be limits that users can rely on, so a later change to a limit would break a promise.

#### PROMISE-B1 If the Kerberos login fails, every waiting client is told at once, and nobody waits longer than 30 seconds for it

**Today:** BREAKER-2 (c) lets each waiting request try again, up to `W` = 60 s. The README names no
limit for `L` or `W`.
**Gain:** A burst costs one attempt, not up to `N`. That matters when the KDC counts proofs whose
answers get lost (H1). A user knows how long a login can hold a request, and can set client
timeouts above it.
**Cost:** A request that would have succeeded at the second attempt gets an error, and its client
must retry. No flag. It is no breaking change under the contract, because the README has never named
a time. A release note is due, since an answer can come earlier than before.
**Advice:** adopt. `W` then equals `L` and disappears from the rules.

#### PROMISE-B2 The proxy sends a password proof only to a KDC that has just asked for one

**Today:** BREAKER-4 (c) is a SHOULD, and its Freedom leaves open to how many KDCs the proof goes.
**Gain:** An outage of the KDC never costs a failed logon. One wrong value costs one, however many
KDCs the realm has, plus copies on UDP to that one KDC and the one question to the primary.
**Cost:** One more round trip per login, which is about one per TGT lifetime. If that KDC dies
between the two messages, the attempt fails, although another KDC could have answered. A library
that chooses KDCs by itself may have to be configured or changed. No flag, no breaking change.
**Advice:** adopt.

#### PROMISE-B3 After three logins in a row whose answer never came, the proxy waits 16 minutes before it sends the password again

**Today:** The first risk under "What the user must be told". BREAKER-9 allows about one unanswered
proof a minute, without end.
**Gain:** It closes the last known way to a lockout. The baseline cited at BREAKER-5 forgets
failures after 15 minutes without a new one, so proofs 16 minutes apart do not add up there.
**Cost:** After a rare network fault, one that lets the first answer through and loses the second
three times, the proxy refuses for up to 16 minutes with a good password. That differs from
the promised cooldown of `-cb-timeout`, so it needs a flag of its own. A new flag with this
default changes behaviour only in that case. A changed password should end the wait.
**Advice:** adopt with a flag.

#### PROMISE-B4 While the proxy holds a valid ticket for the upstream, a KDC outage does not stop requests

**Today:** BREAKER-10 only recommends to hold the service ticket, and its Freedom permits none.
**Gain:** Users do not notice an outage that is shorter than the rest of the ticket's life. The KDC
gets one TGS request per ticket, not one per request (H2).
**Cost:** A ticket stays in memory until it ends, next to the TGT, which is worth more to a thief. If
the upstream changes its key, a held ticket is refused until it is dropped, so OQ-4 must be
settled first. No flag, no breaking change.
**Advice:** adopt, together with the answer to OQ-4.

#### PROMISE-B5 The error tells you whether to wait or to act

**Today:** BREAKER-13 accepts two statuses in most rows and makes `Retry-After` optional.
**Gain:** 503 with `Retry-After` always means "wait this long". 500 with
`error=proxy_configuration_error` always means "correct the password or the configuration". A
user, a script and a help desk can act without the log.
**Cost:** Status and headers belong to the public contract. If a released version answers
otherwise, this may be a breaking change and must wait for a major version. No flag.
**Advice:** adopt, with the next major version if the check finds a difference.

#### PROMISE-B6 The proxy contacts the KDC only when a client asks for something

**Today:** BREAKER-6 forbids logins without a client but allows a refresh without one. The README
promises only that no login happens without client traffic.
**Gain:** An idle proxy is silent, so its traffic never needs an explanation. A failure in the
background can no longer open the breaker before the first request of the morning.
**Cost:** After a long idle time the first request waits for a login. No flag, no breaking change.
**Advice:** adopt.

#### PROMISE-B7 An active proxy replaces its login ticket before it runs out

**Today:** BREAKER-6 leaves open whether a refresh ever starts.
**Gain:** With a TGT of ten hours, the proxy has 100 minutes to get the next one while the old
tickets still work. A short KDC outage at the wrong moment is not noticed.
**Cost:** Logins come a sixth of a lifetime earlier than they must. The refresh runs beside the
request that starts it, so an implementation with a strictly serial path needs a change. It is of
little use without PROMISE-B4. No flag, no breaking change.
**Advice:** adopt after PROMISE-B4.

#### PROMISE-B8 A missing password file or an empty ticket cache never opens the breaker

**Today:** BREAKER-8 lets a platform library that hides the cause count such a failure.
**Gain:** After `kinit`, or after the file is readable again, the next request works. The user does
not wait up to `C` for a fault that the KDC never saw.
**Cost:** On macOS the proxy must tell "no credentials" from other errors, and it has to be shown
that the library permits this. No flag, no breaking change.
**Advice:** adopt, if a trial on macOS confirms it.

Considered and left free:

- Asking the primary KDC once more: leave free, because it repairs a password change that has not
  reached every KDC, and it costs one logon per value.
- A stop that survives a restart: leave free, because it would need a trace of the password on disk,
  and a restart is the only cure for a stop that was wrong.
- A changed password that ends the cooldown: leave free, because a program that writes one wrong
  value after another would then never meet the breaker.
- An upper bound for `-cb-threshold`: leave free, because a lower maximum is a breaking change and
  PROMISE-B3 removes most of the risk.
- The time that a machine sleeps: leave free, because both answers are harmless.
