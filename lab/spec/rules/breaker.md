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

**Time**

- **At once:** before the clock moves on. Every finite chain of steps that are each due at once is
  done before the clock moves on. The clock always moves on in the end.

**Modes and tickets**

- **Password mode, cache mode.** In password mode the proxy holds a password. In cache mode it
  uses the credential cache of the platform, and it can make no proof. It does not own the
  tickets there, so no rule asks it to forget one.
- **TGT:** the ticket-granting ticket of the user's own realm. **Service ticket:** a ticket for
  the service of the upstream proxy.
- **Usable:** a service grant whose session key cannot be used to make a
  token is a failed service exchange under BREAKER-8. Never install it or
  replace a usable ticket with it. An eligible later attempt can fetch a
  new service ticket. This follows from the hazard of repeatedly refusing
  requests until a worthless grant expires. Otherwise a ticket is usable from its grant to its own end time, unless BREAKER-7 retires it
  earlier. The proxy may stop using a ticket early, by at most 5 minutes and at most a sixth of
  its lifetime.
- **Replacement time** of a TGT: the moment when 5/6 of its lifetime has passed. Other tickets
  have none. **The TGT is due** in password mode while no usable TGT is held, or from the
  replacement time of the held one on. So a proxy that stops using its TGT early does not escape:
  the TGT is due before and after.
- **Held:** a ticket is held while the proxy, or in cache mode the cache, keeps it. A new ticket
  replaces the old one of its kind.

**Requests**

- **Request that needs a token:** every CONNECT to the upstream proxy, and every plain request
  to it except one that uses a connection on which this client session is already authenticated.
  If that connection proves unusable before any byte of the request has been sent, the request
  needs a new connection and a token. All these rules apply as if it had just arrived.
- **Request that needs a credential:** a request that needs a token while no usable service ticket
  is held. That it is refused in the end does not change this. It needs a credential from the
  moment when the proxy has its complete header and it needs a token, until it is sent or refused
  or its client has left. A request whose token the upstream has refused can come to need a
  credential too (BREAKER-16).
- **Send, forward:** the proxy hands the request to the upstream path, with a token if and only
  if it needs one. Each time is one **transmission**. A CONNECT has at most two, any other request
  at most one (BREAKER-16).
- **Refuse:** an error of the proxy's own is ready to be sent (BREAKER-12 to 14).
- **Final outcome:** a request is refused, or the upstream's answer to its last transmission is
  taken. A 407 is no such answer: it leads to a second transmission or to a refusal. Each request has
  exactly one final outcome, or at most one if its client leaves. Delivery to the client, and all
  that the upstream does, belong to other rules.

**Attempts**

- **Attempt:** one effort of the proxy to get a service ticket from the KDC. It includes the
  search for a KDC, every AS and TGS exchange, every change of transport and every message that
  is sent again. To make a token from a held service ticket is not an attempt.
- **Admission:** the one step in which the proxy finds that an attempt is allowed and starts it.
- **Refresh:** an attempt that is admitted while a usable service ticket is held. A request causes
  it, for one of two reasons: the TGT is due (BREAKER-6), or the upstream
  has refused the service ticket (BREAKER-16). In the first case the request that causes it is not in
  it. A refresh exists only in password mode.
- **Login:** the AS requests of an attempt and their answers. It has been **tried** as soon as its
  first request is sent.
- **Proof:** an AS request with pre-authentication data made from the password. Only a proof can
  cost a failed logon. Copies with identical bytes are one proof, whether they go to one KDC or
  to several. If a method needs several rounds, the messages of one run are one proof.
- **Answer** to a proof: the first reply to it that the proxy reads before the end. A reply that
  only names the next step, such as error 25 or 52, is no answer and ends nothing. The KDC
  **accepts** the proof if the answer grants a TGT, and **rejects** it if the answer is
  `KDC_ERR_PREAUTH_FAILED` (24).
- **End:** the one moment from which the attempt can send nothing more. It has one of three
  outcomes.
  - **Success:** in this attempt, the KDC has granted a usable service ticket. A TGT alone is no
    success.
  - **Void:** the attempt has sent no packet to a KDC, and either the proxy has withdrawn it
    after the client of its last request had left, or it ended, also at `L`, for a cause that the proxy
    knows to lie in its own machine. Such causes are a missing or marked value and an empty cache.
  - **Failure:** every other end.
- **Run:** a series of attempts with no success among them, voids left out. An attempt that has
  not ended belongs to it.

**Protection**

- **Value:** the content of the password file, or what was typed at the start, in both cases
  without trailing CR and LF. The value is **missing** if the file is absent, cannot be read, is not
  allowed, or if nothing is left after that. The **configured** value is the one that the file holds
  now, or the typed one.
- **Mark:** at most one value is marked (BREAKER-5). **The password is stopped** while the
  configured value is not missing and is the marked one.
- **Proof count:** the number of sendings that BREAKER-15 counts. **The proofs are used up** while
  this count is `M` or more, unless `M` is 0.
- **Barred:** a login is barred while the value that was read last for the attempt is missing or
  marked. Outside an attempt the configured value counts. It is also barred while the proofs are used
  up and the attempt has not made its proof.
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
| `L` | longest attempt. It may end earlier | 30 s | product promise (PROMISE-B1) |
| `M` | sendings of a proof that the KDC has not accepted, before a wait | `-password-tries`, 0 to 4294967295, default 4, 0 is off | product promise (PROMISE-B2) |
| `Z` | that wait | `-password-pause`, greater than zero, default 17 minutes | product promise (PROMISE-B2) |

The names of the last two flags are adopted until the product owner objects
([DECISIONS.md](../DECISIONS.md)). They follow `-password-file`, and "attempt" is avoided because the
limit counts sendings. A value outside the range is handled like one of `-cb-threshold`: an error, the
usage and exit status 1.

All state belongs to one process and is lost when it ends. Two proxies with one account spend
its failed logons separately.

## Attempts

### BREAKER-1 A request that needs a credential joins an attempt, starts one or is refused

> [RFC 4120 §10] Kerberos is vulnerable to many kinds of denial of service attacks: [...] and those by overloading the Kerberos KDC itself with repeated requests.

**Source:** hazard, and the product promise that concurrent callers wait
**Level:** MUST
**Reading:** The proxy is a Kerberos client with one identity and one target service. All its
requests that need a token can use the same ticket, so a second attempt beside the first gains
nothing. With a wrong password, 20 parallel attempts cost 20 failed logons before the first answer
arrives (H1). So there is one place, and whoever finds it taken joins. The four cases below are
complete. They are judged in one step, because a check made before a wait is stale after it.
**Rule:** Given a request that needs a credential, when it arrives, then in one step the first
case that fits applies:

| Case | State | What happens |
| --- | --- | --- |
| 1 | an attempt has not ended | the request joins it |
| 2 | password mode, no usable TGT is held, and the password is stopped or the proofs are used up | it is refused at once |
| 3 | the breaker is open | it is refused at once |
| 4 | none of these | an attempt is admitted at once, and the request is in it |

The value is read anew in this step. A missing value is not a stopped password. This table admits no
refresh. BREAKER-6 and 16 say when a request causes one.
**Freedom:** How requests wait, and in which order those of one instant are judged. The proxy may
be unable to know that a client has left, and then its request counts as present. Cases 2 and 3
may be judged in the other order, but BREAKER-13 decides which cause the error names.
**Broken by:** `N` = 3. Ten requests queue for the place. The third attempt fails and the breaker
opens. The fourth request had passed the check before it queued, so it logs in anyway.
**Undecided:** A request that arrives less than 1 s before or after an end, an opening, a closing
or a change of the password file. Both neighbouring cases are accepted. "At once" is at most 1 s
in a test. Two TGS requests that follow each other may be one attempt or two, unless the record
of ends decides it.

### BREAKER-2 The end of an attempt settles every request in it at once

> [RFC 9112 §9.6] Note that a TCP connection that is half-closed by the client does not delimit a request message, nor does it imply that the client is no longer interested in a response.

**Source:** hazard, and the product promise that a failed login is told to everybody at once
**Level:** MUST
**Reading:** The proxy is the server towards the client. This area owes each request one outcome
(H3). One success serves everybody. If each request in turn made its own attempt, a burst of 500
would send 500 logins one after another (H2). A failure is told to everybody too. If the waiting
requests went on to a next attempt, a burst would cost up to `N` attempts, and each could cost a
failed logon when the answers of the KDC get lost (H1). A client would then wait for all of them.
Nobody joins an attempt before its admission, so `L` also bounds the wait of each request, and no
second limit is needed. A half-closed connection is not a client that has left.
**Rule:** Given the requests that are in an attempt, when it ends, then at once:
(a) after a success, each is forwarded with a token made from the ticket granted;
(b) after a failure or a void, each is refused, with one exception: a CONNECT that has met a 407 is sent
a second time with a new token from the held service ticket, if that is still usable (BREAKER-16).
No request is in more than one attempt, so none waits longer than `L` for the KDC in all.
Each request gets exactly one final outcome, or at most one if its client leaves. None is left without
an answer.
Given a request in an attempt, when the limit for the set-up of a tunnel refuses it earlier
(TUNNEL-6), then the attempt goes on as if its client had left.
**Freedom:** The order in which the requests of one attempt are settled.
**Broken by:** Ten requests wait for a login. It succeeds, and the other nine log in one by one. Or
it fails, and one of the nine starts the next login at once.
**Undecided:** A settlement up to 1 s after the end. Whether a client that closed its connection
within 1 s of the end was still served. A request that arrives within 1 s of the end may have been
in the attempt or may start the next one.

### BREAKER-3 An attempt ends through its own result or at L, never because a client left

**Source:** hazard
**Level:** MUST
**Reading:** Two harms meet here. A KDC can accept a connection and stay silent. The attempt then
keeps the only place for ever, so it needs a limit (H3). An attempt that gives up although the KDC
answers well would refuse everybody for no reason (H4). On the other side, an attempt that dies
with its client throws the answer away. A client with a timeout of 1 s and a KDC that needs 2 s
would send one rejected proof after another, and none would be counted or stopped (H1).
Withdrawal is harmless only while no KDC has seen anything. The place is free only when the old
attempt can send nothing more. If a library call cannot be ended, it must run where the proxy
can end it from outside.
**Rule:** Given an attempt that has not ended when `L` has passed since its admission, then it
ends at that instant, as a failure or, if the definition fits, as a void. A reply counts only if
the proxy has read it before that instant. After the end of any attempt, the proxy sends no
message for it. A reply that is read after the end grants nothing and marks nothing. What was read
before the end keeps its effect: a TGT stays held as long as it is usable, and BREAKER-5
decides about the mark from the answers that were read.
No input from a KDC ends the proxy process. Treat an unusable reply
as a failure under BREAKER-8 if the attempt ends without a service ticket.
Only a confirmed acceptance refunds a proof under BREAKER-15.
Given an attempt whose KDC has given only good answers and which waits for none, and whose login is not
barred, then it goes on. It does not end as a failure before `L`. A good answer is one that grants, renews,
refers or names the next step.
Given an attempt that has not ended and waits for no answer, neither from a KDC nor in the search for one,
then at once it sends its next message or ends. This holds for its first message too.
Given an attempt that has sent a packet to a KDC, when any or all of its clients leave, then it
goes on as if they had stayed. Its end has its full effect.
Given a refresh in which no request ever was, then it is not withdrawn.
**Freedom:** Whether an attempt that has sent nothing to a KDC, and whose last request has left, is
withdrawn or goes on. An attempt may end in failure earlier than `L`, when no KDC is found, when an
answer does not come for a time that the proxy chooses, or after an answer that is not good, unless
BREAKER-6 (f) names another way that is still open. How often a message is sent again. So the rules
bound attempts and proofs, and no rule bounds the number of packets.
**Broken by:** The KDC takes 2 s and the password is wrong. `curl --max-time 1` runs in a loop.
Each run cancels its login unseen. The account is locked within a minute.
**Undecided:** An answer that the KDC sends within 1 s of `L`. A message that reaches the KDC up
to 1 s after `L`. A message that follows the answer before it, or the admission, by less than 1 s. The
admission itself is hidden. It lies between the arrival of the request and
the first packet to the KDC.

## Protecting the account

### BREAKER-4 An attempt makes one distinct proof, and the KDC has asked for it

> [RFC 4120 §8.1] If the method is not used in the initial request and the error KDC_ERR_PREAUTH_REQUIRED is returned specifying PA-ENC-TIMESTAMP as an acceptable method, the client SHOULD retry the initial request using the PA-ENC-TIMESTAMP

> [RFC 4120 §3.1.2] If a KDC receives a request identical to one it has recently processed successfully, the KDC MUST respond with a KRB_AS_REP message rather than a replay error.

**Source:** hazard
**Level:** MUST for the number of proofs, SHOULD for the AS request without a proof
**Reading:** The breaker counts attempts, so an attempt must not hide several guesses at the password
(H1). Copies of the same proof are allowed, since UDP loses packets. They are not free. The second
quotation protects copies of a *successful* request only. A directory may count every transmission of a
wrong proof, also when the same KDC gets it twice. So this rule limits distinct proofs and gives no
number of failed logons. BREAKER-15 gives one. MIT krb5 asks the primary KDC when another KDC has
rejected a password, "in case the user's password has just been changed" and has not reached the
replica (`primary_kdc` in
<https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html>). This repairs a real
fault for the price of one more distinct proof, so it is the only exception. An AS request without a
proof brings the salt and the encryption type, and as long as no KDC answers, no proof is made. The
file may change between the admission and the proof, so the second reading decides what is sent.
**Rule:** Given an attempt in password mode, then:
(a) it makes at most one proof. Right before that, in one step, it reads the value again, and
it makes the proof only if the login is not barred. The attempt keeps this value to its end,
whatever the file holds later;
(b) if a KDC that is not the primary rejects that proof, and the proofs are not used up, it may make
one more from the same value and send it to the primary only;
(c) its first AS request SHOULD carry no proof, and the proof SHOULD follow only when a KDC has
answered that request with `KDC_ERR_PREAUTH_REQUIRED`.
If the login is barred, the attempt goes on with a TGT that it may still use. If there is none, it
ends at once: as a void if it has sent nothing, otherwise as a failure.
**Freedom:** Whether the exception in (b) is used. How many copies of one proof are sent and to which
KDCs, within BREAKER-15, but a copy of the second proof goes to the primary only. If the proxy cannot
tell that a KDC is not the primary, it does not use (b).
**Broken by:** The KDC rejects the proof for one encryption type. The library builds a new proof
for each of four other types. One request costs five failed logons, and the count rises by one.
**Undecided:** If the file changes less than 1 s before the proof, a proof from either value is
accepted. In (c), a proof that comes first is reported and is no fault.

### BREAKER-5 The last rejected password value is not used again

> [RFC 4120 §3.1.3] If required to do so, the server pre-authenticates the request, and if the pre-authentication check fails, an error message with the code KDC_ERR_PREAUTH_FAILED is returned.

**Source:** hazard, and the product promise about a rejected password
**Level:** MUST
**Reading:** The same value will most likely fail again, and each repeat can cost a failed logon. A
breaker alone does not prevent H1. Take `N` = 3, `C` = 30 s, requests that never stop, attempts that
end at once, and a directory that counts each wrong proof once. Three proofs go out together, then one
after each `C`. The tenth follows after 210 s. Microsoft's baseline locks at 10 failures and forgets
them after 15 minutes:
<https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold>
and, in the same folder, `reset-account-lockout-counter-after`. The example in MIT's manual is 10
failures with at most 180 s between them:
<https://web.mit.edu/kerberos/krb5-latest/doc/admin/lockout.html>. A site may lock at 3, and other
clients spend the same budget. So the only safe number of repeats is zero. The error does not say why
the check failed. Any code 24 in answer to a proof therefore marks the value, whatever salt the KDC
named. RFC 4120 §5.9 warns that errors can be forged and SHOULD NOT serve security-critical purposes.
The mark only forbids, so a forger gains an outage of this proxy and no access. That price is accepted,
because a lockout harms the user everywhere. Whether the attempt succeeds is a separate result. With an
old TGT it can still get a service ticket, and the rejected value is no better for that. The mark must
outlive a moment in which the file holds something else. An editor that empties the file and writes the
same password back must not cause a login.
**Rule:** Given an attempt that made a proof from value P, when it ends, with any outcome, then the
first line that fits applies:
(a) a KDC has rejected a proof, and the primary has not accepted the second one: P is marked, and
no other value is;
(b) a KDC has accepted a proof: no value is marked;
(c) otherwise the mark stays as it is.
So after a rejection, silence or another error from the primary does not save P. Nothing else
moves or ends the mark, except a restart. In particular a TGT that was granted without a proof and
an edit of the file do not.
While a login is barred, the proxy sends no AS request, whatever the breaker does. The mark forbids
nothing else. It never applies to another value, also when the file changed while the proof from P
was unanswered.
**Freedom:** How the file is watched between requests. A password that was typed at a terminal
cannot change, so its stop lasts until a restart.
**Broken by:** The password expires on Friday and is changed on the user's desktop. The proxy
sends the old one every 30 s for a browser tab that reloads. The account is locked within four
minutes.
**Undecided:** An AS request less than 1 s after a change of the file. The mark is hidden. A test
sees it only through the proofs that are made or not made.

### BREAKER-6 Only a request makes the proxy speak to a KDC, and a request replaces an old TGT

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

> [RFC 4120 §2.3] If a renewable ticket is not renewed by its expiration time, the KDC will not renew the ticket.

**Source:** hazard, and the product promises about 5/6 of the lifetime, about a silent idle proxy and
about an early replacement
**Level:** MUST
**Reading:** Each login risks a failed logon and loads the KDC. One that no client asked for spends
that at night for nobody (H1), and it can open the breaker before the first request of the morning
(H4). So the cause of every message to a KDC is a request. A clock is none. A TGT that nobody replaces
runs out at some moment, and an outage of the KDC at that moment stops everybody. The last sixth of its
lifetime is the time to replace it, because the old tickets still serve. So the first request of that
time causes a refresh. It does so whatever the state of the service ticket: without one, it starts an
ordinary attempt, and that replaces the TGT too. The request is served from the held ticket and does
not wait. The login of a refresh is asked for as much as any other, since a request caused it. It needs
no request that waits for it, and no renewable TGT. A refresh can fail again and again while requests
are served, and a success from the old TGT clears the count each time. So the breaker does not bound
it, and it gets a pause of its own (H1, H2). A TGT that was granted on the way to a failed attempt is
good, so the next attempt uses it. Renewal costs no password, but a proxy that renews in a loop floods
a healthy KDC. So it gets a time and a number. The only time that the product names is the replacement
time.
**Rule:** In both modes:
(a) an attempt is admitted only in the step in which a request that needs a token arrives,
or in which the proxy reads a 407 to one (BREAKER-16). Outside an attempt the proxy sends nothing to
a KDC and does not look for one. This holds at the start of the process, when a clock runs
out, and when the password file or the cache changes.
Given password mode, then also:
(b) while a usable TGT is held and its replacement time has not come, no AS request is sent,
except under BREAKER-7;
(c) a TGS request with the RENEW option is sent only from the replacement time of the TGT on;
(d) each TGT is presented for renewal at most once, copies of that one request apart, and when the
KDC declines with an error that BREAKER-7 does not name, the attempt goes on with what else it may do;
(e) given a request that needs a token and arrives while a usable service ticket is held and the TGT is
due, then this request causes a refresh in the same step. It is not in the refresh, and BREAKER-10 (d)
forwards it at once. There are four exceptions:

- an attempt has not ended;
- the breaker is open;
- a refresh has ended less than `C` ago. Without an earlier refresh this does not apply;
- the refresh could replace nothing. That is so if the login is barred (the value is missing, the password
  is stopped, or the proofs are used up) and there is no renewal either (no usable TGT is held, or it
  cannot be renewed, or it has been presented for renewal);

(f) given any attempt that is admitted while the TGT is due, a refresh or not, then it renews the TGT or
logs in. When an answer declines one of them, it MUST try the other in the same attempt, as far as (d) and
BREAKER-4, 5 and 15 allow, and it does not end in failure before that. Only three things end it earlier:
`L`, a KDC that cannot be reached or stays silent, and BREAKER-7.
With the new TGT it asks for the service ticket. It uses the old TGT for that only when renewal and login
have both brought none or were not allowed.
So with a KDC that answers well and a login that is not barred, every success of such an attempt leaves a
new TGT.
**Freedom:** Which of the two comes first. The proxy may ask for a TGT that cannot be renewed. Then it
never renews, and there is only the login. When neither brings a TGT, the attempt may end as a failure or
use the old TGT until its end.
**Broken by:** A library renews the TGT in the background, falls back to the stored password, and
retries on its own schedule. The account is locked while no client is connected. Or the TGT ends at
17:00, the KDC is restarted at 16:59, and a proxy that has been busy all day refuses every request. Or a
proxy with service tickets of ten minutes asks for each new one with the old TGT until that ends. Or the
KDC declines the renewal, and the proxy gives up although the password is good.
**Undecided:** An AS request or a refresh within 1 s of the replacement time, and a refresh within
1 s of the end of the pause. A test cannot tell a KDC message that a clock caused from one that a
request in the same second caused, so it leaves the proxy idle for a while and then looks. A proxy
that gets no request in the last sixth does not replace its TGT, and that is right. A test sees the
replacement at the KDC: an AS exchange, or a renewal that was granted. A TGT with a lifetime below 30
minutes: the early end that "usable" allows can then cover the whole last sixth. A proxy that uses it
fully never holds a usable TGT that is due, so its login can come with a service ticket that has ended
too. A test sees a missing refresh only where the service ticket is clearly younger than its TGT.

### BREAKER-17 The proxy finds the KDCs of the realm within the attempt

> [RFC 4120 §7.2.2] Kerberos servers (KDCs) supporting IP transports MUST accept TCP requests

> [RFC 4120 §7.2.3.2] The Service name for Kerberos is always "kerberos".

> [RFC 2782 §Priority] A client MUST attempt to contact the target host with the lowest-numbered priority it can reach

**Source:** RFC 4120 §§7.2.2 and 7.2.3.2, RFC 2782 and the product promise to honour the realm's
KDC list and an explicit `dns_lookup_kdc` setting.
**Level:** MUST, except for the SHOULD on weight.
**Reading:** The proxy is a Kerberos client. RFC 4120 requires TCP support. It recommends discovery
and requires deployments using SRV to publish both TCP and UDP records for a domain-style realm.
It does not say when a client must consult DNS. The product gives the operator's KDC list precedence
and makes the explicit switch binding. The service record supplies the port as well as the host.
A lookup that takes longer than the attempt would strand callers (H3).
**Rule:** Given an attempt that needs to locate a KDC, the proxy uses the KDCs listed for the realm
in `krb5.conf` if there are any. It needs no SRV query then. With no listed KDC and
`dns_lookup_kdc = true`, it asks for SRV records for `_kerberos._tcp.<REALM>` and uses the
advertised ports. It MUST try the lowest numbered priority it can reach. Within one priority it
SHOULD select by weight as in RFC 2782. A sole target of `.` means there is no service.
With `dns_lookup_kdc = false` it sends no KDC SRV query.
Discovery is part of the attempt. It never runs outside one (BREAKER-6 (a)) and ends by that
attempt's limit `L` (BREAKER-3). Finding no KDC counts as a failure just like an unreachable KDC
(BREAKER-8).
**Freedom:** With the setting absent the port chooses the default and names it in its README.
A port may use its library's choice among equal priorities. For example, MIT Kerberos orders by
priority alone. It may also use UDP or a KDC proxy.
**Broken by:** The operator enables discovery and lists no KDC. A proxy refuses every login
without asking DNS. Or a resolver that never answers keeps an attempt alive past `L`.
**Undecided:** A wire test cannot tell a cached answer from a missing lookup. The native check
uses a scripted resolver and judges priority, never the order among equal priorities.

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
TGT, and they do not condemn the old one. A new TGT that is refused as well shows that a login
does not help. This limit goes with the TGT and not with the attempt, or a login that is left to
the next attempt would start the series anew.
**Rule:** Given password mode and a TGS request that presents the held TGT, also for renewal, when
the KDC answers 20 or 32, then this TGT is retired: it is no longer usable and is never sent again.
When it answers 31 or 44, then this TGT is in doubt, in later attempts too: it is not sent again until
a login has been tried after that answer. While the login is barred, it may be sent again, and the
doubt stays.
What follows in this attempt depends on the TGT:
(a) if a service ticket has been granted for it before, directly or through a referral, the attempt
logs in and asks again with the new TGT. If the login is barred and no other ticket helps, the
attempt ends as a failure;
(b) if none has, the attempt ends as a failure, whatever else it could do. The login is left to the
next one.
**Freedom:** The login in (a) may be left to the next attempt too. This one then ends as a failure.
After error 31 or 44, if the login grants no TGT, the old one may be used again.
A TGT of another realm may be held, if any KDC error about it discards it. In cache mode the
proxy cannot log in. There each attempt reads the cache anew, so that a new `kinit` helps, and it
uses what the cache supplies.
**Broken by:** The key of the realm is changed. The proxy meets error 31 on each probe and
refuses all requests until the evening.
**Undecided:** Whether a login belongs to the attempt that met the error or to the next one, if
that attempt could already have been admitted.

### BREAKER-15 After four sendings of a proof that the KDC did not accept, the proxy waits 17 minutes

> [RFC 4120 §3.1.2] If a KDC receives a request identical to one it has recently processed successfully, the KDC MUST respond with a KRB_AS_REP message rather than a replay error.

**Source:** hazard, and the product promise about a limit on password proofs
**Level:** MUST
**Reading:** The breaker counts attempts, and the mark needs an answer that was read. Between them
an account can still be locked: by a wrong password whose rejections get lost, by two wrong values
that alternate in the file, by copies, or by a KDC that lags behind (H1). All these have one thing in
common, a sending of a proof. So the sendings are counted, whatever value they hold. An acceptance
that was read takes off one, because that one did no harm. The quotation protects copies of a
successful request only at the KDC that knows it, so the other copies stay on the count. The wait
is longer than the 15 minutes in which a common directory forgets (BREAKER-5). It
starts at the end of the attempt, because a proof can reach the KDC until then.
The count is separate from that of BREAKER-8. A success, a new password and the mark do not touch it.
**Rule:** Given password mode and `M` greater than 0, then:
(a) every sending of a proof adds one to the proof count: the first one, each copy to any KDC, and the
one to the primary. When the proxy reads that the KDC accepts a proof, the proof count falls by one;
(b) while the proofs are used up, the proxy sends no proof and no copy, whatever value the file holds.
The proof that an attempt has made still gets its answer;
(c) the proof count returns to zero as soon as no attempt is in progress and `Z` has passed since the
end of the last attempt that raised it. An attempt raises it if it has added more than it has taken
off. Nothing else clears it, except a restart.
With `M` = 0 nothing is counted and nobody waits.
**Freedom:** How the copies are spread. A proxy that sends each proof once, over TCP, has `M` logins
before the wait, and one that sends each proof four times over UDP has one.
**Broken by:** A script writes two wrong passwords by turns. Each is new when it is read, so the mark
never stops the login, and the account is locked. Or the count is cleared by each accepted proof,
while a KDC that lags behind rejects the copies.
**Undecided:** A proof within 1 s of the end of the wait. The end of an attempt is hidden, as in
BREAKER-9, so a test judges a proof as too early from the earliest possible end, and as too late from
the latest one. It uses a `Z` of 5 s or more. A test on the wire sees a sending that TCP repeats as
one. Whether the directory counts a sending is not seen at the proxy.

The model [Budget.tla](../model/Budget.tla) checks what follows for the directory: with the defaults,
one process never causes more than four failed logons that the directory remembers at the same time.
The conditions for this are listed under "What the user must be told".

## Protecting the KDC

### BREAKER-8 A failure adds one to the count, a success clears it, nothing else touches it

> [RFC 4120 §7.2.1] the KDC MUST return KRB_ERR_RESPONSE_TOO_BIG, forcing the client to retry the request using the TCP transport.

**Source:** hazard
**Level:** MUST
**Reading:** The threshold is promised as a number of consecutive failures. Attempts do not
overlap, so their ends have one order. The count is a statement about the KDC. A request that is
served from a held ticket says nothing about the KDC. If that cleared the count, each request
could send one more attempt to a failing KDC, and the breaker would never open (H2).

The first row that fits applies.

| What happened in the attempt | Outcome |
| --- | --- |
| Service ticket granted, also from an old TGT after a rejected proof | success |
| Nothing sent, and it was withdrawn or the cause is known to be local | void |
| KDC not found, not reachable, or silent until the end | failure |
| TGT granted or held, but no service ticket | failure |
| Any final KDC error, such as 24, or 18 (locked), 23 (expired), 37 (clock skew) | failure |
| Unusable reply, or a local cause after a packet was sent | failure |

All failures count, because an attempt a moment later would meet the same cause. Whether a value
is marked is a second result, and BREAKER-5 alone decides it. Only a rejection marks. The other
causes can be cured without a new password, and a mark would outlive the cure (H4).
**Rule:** Given an attempt, when it ends in failure, then the count rises by one. When it ends in
success, the count is zero. A void, a refusal, a client that leaves, an answer of the upstream, a
granted TGT, a mark, a changed password and the passing of time leave the count as it is.
Given an attempt for which the value is missing at its admission and no usable TGT is held, then it
ends as a void. So a missing local credential alone never adds a failure, and never opens the breaker.
With a usable TGT the attempt goes on without the password. A KDC exchange that fails there is counted,
because the KDC failed and not the file.
**Freedom:** On macOS the library may report that an attempt brought nothing and hide the cause. If no
packet went to a KDC, the end may then be treated as a void or as a failure. This freedom ends when a
trial has shown that the library can tell an empty cache from other causes. From then on, an attempt
that finds no usable ticket in the cache is a void there too. Above `N` the
exact count has no effect and need not be kept.
**Broken by:** `N` = 3 and the TGS refuses the service. Each attempt logs in, gets a TGT, clears
the count, and fails. The breaker never opens.
**Undecided:** The count is hidden. A test sees it only through the attempts that BREAKER-1 admits or
refuses. If the KDC saw no packet, a test does not know whether an attempt took place. To see that a
missing file does not count, it sends more than `N` requests while the file is missing, restores the
file, and sends the next request before `C` has passed.

### BREAKER-9 The breaker is open for exactly C after a failure that makes the count N or more

**Source:** hazard, and the product promise about `N` and `C`
**Level:** MUST
**Reading:** A failing KDC does not get better from more requests (H2). The time runs from the end
of the failed attempt, because then the proxy learns of it. Everything about probes follows from
this rule together with BREAKER-1, 2 and 8. The first request after `C` starts a probe, and the
others join it. A failed probe leaves the count at `N` or more, so it opens the breaker for a new `C`.
A successful one clears the count. A void changes nothing, so the next request starts a new probe.
A refresh is an attempt like the others, so its failure can open the breaker, while requests go on
with the held ticket (BREAKER-10).
Neither refusals nor the system clock may move the end of the period. A client that retries each
second would keep the breaker open for ever. A period measured on the system clock would grow
when somebody corrects the clock, and a wrong clock is itself a cause of failures (H4).
The rule bounds attempts, not packets: one attempt can send a message again as often as BREAKER-3
allows. What a KDC gets is bounded by one attempt at a time, of at most `L` each.
In a run, attempt `N` + j starts at least `C` after the end of the attempt before it. So in any
time t within a run at most `N` + floor(t / `C`) of its attempts start. The first `N` may
start as fast as attempts can fail, because `L` is only the longest time that one takes.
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

**Source:** hazard, and the product promise that a KDC outage does not stop requests
**Level:** MUST
**Reading:** The breaker, the mark and the proof count protect the KDC and the account. Work that sends
nothing to the KDC endangers none of them, so to stop it is pure loss. That needs a service ticket that
is kept. A proxy that throws it away feels each outage at once, and asks the KDC once for each request
(H2). For a tunnel the RFC names the reason to close, and a credential that has run out is not one. A
service ticket has its own end time. It never ends after the TGT that it came from, but it can end much
earlier: a TGT of ten hours can give a service ticket of one hour.
**Rule:** The proxy holds each service ticket until it is no longer usable or a newer one replaces it.
A 407 is no reason to drop it (BREAKER-16).
Given an open breaker, a stopped password, proofs that are used up, or an attempt that has not ended,
then none of them delays, changes or ends:
(a) an established tunnel;
(b) a request that was already forwarded. For a CONNECT that ends when its 407 has been read. From then on
BREAKER-16 decides, and the request can wait for an attempt. Other requests keep this protection;
(c) a request that goes direct under `-noproxy`;
(d) a request that needs a token and arrives while a usable service ticket is held. It is forwarded
with a token at once, and does not wait for a refresh;
(e) a plain request on a connection on which this client session is already authenticated. It is
forwarded on that connection at once, without a token, even after the ticket has ended. Nothing in
BREAKER delays or refuses it. It causes no attempt and no refresh. Neither (d) nor BREAKER-6 (e)
applies to it.
**Freedom:** Where the ticket is kept, but never outside the memory of the process in password mode.
The early end that "usable" allows.
**Broken by:** The KDC goes down for an hour. The proxy opens its breaker and closes a working SSH
tunnel, or refuses requests while it holds a service ticket for eight more hours.
**Undecided:** A request within 1 s of the end time of the ticket, or in the time by which the proxy
may stop using it early. In that time a KDC message proves nothing. A tunnel that ends within 1 s of an
action of its endpoints.

### BREAKER-11 Each token for the upstream carries a new authenticator

> [RFC 4120 §3.2.2] Authenticators MUST NOT be re-used and SHOULD be rejected if replayed to a server.

> [RFC 4120 §3.2.3] The replay cache will store at least the server name, along with the client name, time, and microsecond fields from the recently-seen authenticators, and if a matching tuple is found, the KRB_AP_ERR_REPEAT error is returned.

**Source:** RFC
**Level:** MUST
**Reading:** The proxy is the client of the Kerberos AP exchange, and the upstream is the server.
A later plain request on an authenticated connection carries no token (STD-B2).
Every CONNECT to the upstream carries one, including the second after a 407 (TUNNEL-7).
Tokens can share the service ticket. They must not share an authenticator, or the
upstream may reject all but one. The second quotation says what the server compares: the
names, the time and the microseconds. So two tokens that look different can still be a replay.
**Rule:** Given two messages that one process sends to the upstream, each with a token, then their
authenticators differ in the pair of `ctime` and `cusec`. This holds also when one request is sent
twice after a 407, and after the system clock was set back.
By product decision, use the current wall time again after a forward
step followed by a correction. A high water mark in the future would
leave the upstream rejecting fresh authenticators for clock skew.
Distinct pairs need not increase. With a frozen test clock that returns
to a previously used second, choose unused microseconds in that second.
The cooldown still uses elapsed time under BREAKER-9.
**Freedom:** Everything else about the token.
**Broken by:** A success gives one token to three waiting requests. Or three tokens are made in the
same microsecond, from a clock that is too coarse.
**Undecided:** Nothing. The test upstream has the service key and reads the authenticator.

### BREAKER-16 A 407 from the upstream may replace the service ticket, at most once in C

> [RFC 9110 §15.5.8] The client MAY repeat the request with a new or replaced Proxy-Authorization header field (Section 11.7.2).

> [RFC 4120 §3.2.2] The client MAY re-use any tickets it holds until they expire.

**Source:** hazard, and the product promise of exactly one more try after a 407 (TUNNEL-7)
**Level:** MUST
**Reading:** The key of the upstream's service can change. Then the held ticket is worthless before
its end time, and every request fails until the evening (H4). Only a 407 shows that. But a 407 proves
nothing: the upstream may refuse one target, one user or everything. If each 407 led to the KDC, the
upstream could cause as much KDC traffic as it likes (H2). So it gets what a failing KDC gets: one
attempt, and then a wait of `C`.
The ticket is not dropped. A dropped ticket would let one 407 stop all requests as soon as the KDC is
down, against BREAKER-10. It stays in use until the KDC has granted another.
A ticket that was granted while this same request waited is as new as a ticket can be. Another one
helps nothing, and the client would wait for a second login. So the request tries again with a new
token from the same ticket. That takes a new authenticator and no KDC (BREAKER-11).
The second try is promised for every CONNECT. A KDC that is down must not take it away, so a refresh
that brings nothing leaves the request with the old ticket and a new token.
The replacement is a refresh, so it has no rights of its own. While a usable TGT is held that is not due
and not in doubt, it needs a TGS exchange and no login (BREAKER-6 (b)). If it needs a login, that one
stands under the mark, the breaker and the proof count.
**Rule:** The method decides first.
Given a request that is not a CONNECT, when the proxy has read the header section of a 407 to it, then it
is refused at once, with 502 and `error=proxy_internal_error; received-status=407`, as the public contract
says. It is never sent again, whatever tickets are held. If it carried a token and case 4 below is
the first that fits it, it causes the refresh in the same step, without being in it. A request
that carried no token causes no refresh.
Given the first 407 to a CONNECT, whose token was made from service ticket T, when the proxy
has read the header section of the 407, then in one step the first case that fits applies:

| Case | State | What happens |
| --- | --- | --- |
| 1 | no usable service ticket is held | if the request was in an attempt, it is refused. Otherwise BREAKER-1 judges it as if it arrived now |
| 2 | the request was in an attempt, or the held ticket is not T | it gets a new token from the held ticket at once |
| 3 | an attempt has not ended | it joins the attempt |
| 4 | the breaker is closed, no refresh has ended less than `C` ago, and (a usable TGT is held or the login is not barred) | a refresh is admitted at once, and the request is in it |
| 5 | none of these | it gets a new token from T at once |

The refresh of case 4 asks the KDC for a new service ticket, and BREAKER-6 (f) applies to it if the TGT is
due. When the attempt of case 1, 3 or 4 ends, each CONNECT in it that has met a 407 gets a new token: from
the new ticket after a success, and otherwise from the held ticket if that is still usable. It is refused
only if no usable service ticket is held then. It waits for at most `L`, and for no longer than the limit
for the set-up of a tunnel (TUNNEL-6).
A second 407 to the same CONNECT leads to a refusal and to nothing else.
In cache mode cases 3 and 4 do not fit, because the proxy cannot make the cache replace a ticket. The
new token comes from what the cache supplies then.
So in any time t at most 1 + floor(t / `C`) refreshes start, whatever the upstream and the clients do.
Ordinary attempts come on top: one starts whenever a request needs a credential and BREAKER-1 admits it.
This bounds attempts, not packets.
**Freedom:** Whether the second message uses the same connection (TUNNEL-7).
**Broken by:** The upstream's key is changed at noon, and the proxy offers the old ticket until the
evening. Or the upstream refuses everybody, and the proxy fetches a new ticket for each of 500 requests
in a minute. Or the KDC is down, and a CONNECT that met a 407 is refused without a second try, although
its ticket is good for eight more hours. Or the proxy sends a POST a second time. Or the proxy drops
the ticket on a 407 for one forbidden target while the KDC is down, and nobody can work.
**Undecided:** A 407 within 1 s of the end of an attempt, of the wait, or of a ticket. A test
names the ticket of a token by its session key, which it reads with the service key. What a cache
does on its own is outside these rules.

## What the client is told

### BREAKER-12 A refusal is a 5xx, never a 407, and nothing goes upstream after it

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
**Rule:** Given a request that is refused, then its error has a 5xx status and no
`Proxy-Authenticate` field, and after the refusal the proxy hands no further byte of the request to the
transport of the upstream connection. What it handed over before may still arrive. The upstream never
receives a request that needed a token and got none. A later plain request on an
authenticated connection needs no token (BREAKER-10 (e)). For a refused CONNECT there is no tunnel.
A request refused after a 407 reached the upstream once or twice before the refusal.
**Freedom:** Which 5xx (BREAKER-13). The proxy may already have opened a connection to the
upstream. HTTP-14 decides whether the client connection stays open. What the
proxy does with a 407 is said in BREAKER-16 and TUNNEL-7.
**Broken by:** The breaker is open. The proxy sends the CONNECT without a token and relays the
upstream's `407` with `Proxy-Authenticate: Negotiate`.
**Undecided:** Nothing.

### BREAKER-13 The error says whether to wait or to act, and does not blame the upstream

> [RFC 9110 §15.6.4] The 503 (Service Unavailable) status code indicates that the server is currently unable to handle the request due to a temporary overload or scheduled maintenance, which will likely be alleviated after some delay.

> [RFC 9110 §10.2.3] When sent with a 503 (Service Unavailable) response, Retry-After indicates how long the service is expected to be unavailable to the client.

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition.

> [RFC 9209 §2.3.29] The intermediary generated the response itself without attempting to connect to the next hop.

> [RFC 9209 §2.3.30] The intermediary encountered an internal error unrelated to the origin.

> [RFC 9209 §2.3.31] The intermediary encountered an error regarding its configuration.

> [RFC 4120 §7.5.9] KDC_ERR_C_PRINCIPAL_UNKNOWN 6 Client not found in Kerberos database

> [RFC 4120 §7.5.9] KDC_ERR_S_PRINCIPAL_UNKNOWN 7 Server not found in Kerberos database

> [RFC 4120 §7.5.9] KDC_ERR_KEY_EXPIRED 23 Password has expired; change password to reset

**Source:** hazard, and the product promises of `Proxy-Status` on all error responses and of an error that
tells the user whether to wait or to act
**Level:** MUST
**Reading:** The RFCs give the meaning of the fields. They know neither a breaker nor its `C`. The user, a
script and the help desk have one question, and it has two answers. Either time can cure the fault, or
somebody has to correct something. 503 is the first answer, and its `Retry-After` says when the next try
can end differently. 500 with `proxy_configuration_error` is the second.
A stopped password is not cured by time. But a stop prevents nothing while a usable TGT is held, and an
error that names it then sends the user to the wrong cure. The KDC can name a wrong configuration too:
error 6 (`-user` is unknown), 7 (the service in `-spn` or the realm in `-realm` is unknown) and 23 (the
password has expired). Without a row for them the proxy would tell a user with a typing error in `-user`
to wait. Error 18 can be a lock that ends by itself, and 37 ends when the clock is right, so
they say "wait". An open breaker says it too, whatever opened it. The proxy does not ask the KDC then, so
it does not know whether the fault is still there. 502 fits nothing here, because a KDC error is a valid
answer from a server that is not on the route. 504 can be defended when the KDC was silent, but it would
be a third answer with the cure of the first.
In `Proxy-Status` the next hop is the upstream proxy. The KDC is no hop. A type such as
`connection_timeout` or `destination_unavailable` sends the user to the wrong team. The type
`proxy_internal_response` says that no connection to the next hop was tried, so it is false in a proxy
that connects first. `proxy_internal_error` is true in each case. RFC 9209 recommends the status 500 with
it. That is a SHOULD, and this rule departs from it, because only 503 gives `Retry-After` its meaning.
A `Retry-After` that is too short makes a polite client return in a loop (H2), and one that is too
long prolongs the outage (H4). A date would depend on two clocks, and a wrong clock is one of
the failures that this field reports. After a failure with the breaker closed no clock bars the next
request. So the value is 1, the shortest wait that is no loop, and the breaker bounds how often that can
happen.
**Rule:** Given a refusal, then the first row that fits, as things stand when the refusal becomes ready,
gives the status, the error type and `Retry-After`:

| | State | Status | Error type | `Retry-After` |
| --- | --- | --- | --- | --- |
| 1 | password mode, no usable TGT is held, and the value that was read last for this request is missing or marked | 500 | `proxy_configuration_error` | none |
| 2 | cache mode, and the library has reported to this attempt that the cache holds no usable TGT | 500 | `proxy_configuration_error` | none |
| 3 | the last message of this request's attempt was answered with error 6, 7 or 23 | 500 | `proxy_configuration_error` | none |
| 4 | the breaker is open | 503 | `proxy_internal_error` | the rest of `C`, or the rest of `Z` if row 5 fits too and that is longer |
| 5 | no usable TGT is held, and the proofs are used up | 503 | `proxy_internal_error` | the rest of `Z` |
| 6 | anything else, such as a silent KDC, another error of it, or none found | 503 | `proxy_internal_error` | 1 |

`Retry-After` is a number of seconds. It is computed when the header is written, and a rest is rounded up.
If the wait of row 4 or 5 has ended by then, the value is 1. "None" means that the field is absent. So a
client that waits for that time meets no wait of this proxy that was running when it was refused.
The response has one `Proxy-Status` member of this proxy, with that `error`. No refusal of these rules
has another status, with two exceptions that belong to other causes. After a 407 this table does not
apply: TUNNEL-6 has a row for a CONNECT, and BREAKER-16 gives the same 502 to any other request. A CONNECT
whose set-up limit passes while it waits for a token gets the 504 of TUNNEL-6.
**Freedom:** Other parameters of `Proxy-Status`, within BREAKER-14. As long as no trial has shown that the
library on macOS can tell an empty cache from other causes, row 6 is right in place of row 2.
**Broken by:** The KDC is down and the client reads `error=connection_timeout`. The user reports a
fault in the upstream proxy, which works. Or the breaker has 25 s to go, the proxy sends `Retry-After:
0`, and the client returns in a tight loop. Or the breaker opens for 30 s while the proofs are used up
for 17 minutes, and the proxy tells the client to return after 30 s. Or the password is stopped, and the
503 makes a script wait for ever.
**Undecided:** `Retry-After` may differ by 1 s from the value that the record gives. Within 1 s of
a change of state both rows are accepted. A KDC that answers copies of one message differently: the test
does not know which answer was read first.

### BREAKER-14 The error is built from public text only

> [RFC 9209 §4] One of the primary security concerns when using Proxy-Status is leaking information that might aid an attacker. For example, information about the intermediary's configuration and backend topology can be exposed

> [RFC 4120 §5.9.1] This field contains additional text to help explain the error code associated with the failed request (for example, it might include a principal name which was unknown).

> [RFC 9110 §15.6] Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition.

**Source:** hazard
**Level:** MUST for what is kept back, SHOULD for the explanation
**Reading:** Whoever reaches the listener is a client, and that includes other users' processes on
the same machine. The text of a Kerberos error may hold the principal. With an account name,
anyone can lock the account from anywhere (H1). The last quotation pulls the other way, but a
fixed text can say whether waiting helps and give nothing away. The rule speaks of where the text
comes from and not of what it may resemble, because a password can be `503`.
**Rule:** Given a refusal, then the whole response, from the reason phrase to the trailers, and
every interim response, is built only from these: text that is fixed in the program and public,
the status, the cause and error type of BREAKER-13, the allowed times (`Retry-After` and `Date`),
and what HTTP needs to frame it. Nothing is put in that comes from the password, a key, a ticket, a
token, the principal, the realm, a KDC's name, address or error text, or a local file path, neither
plain nor transformed. The body SHOULD say whether the condition is temporary or needs the
operator.
**Freedom:** The wording and the media type. It may say that the proxy's own Kerberos login failed
or was rejected. The log is outside these rules.
**Broken by:** The body reads `[Root cause: KDC_Error] for alice@CORP.EXAMPLE at dc1:88`.
**Undecided:** A test looks for a breach with markers. It gives each secret and each name a value
that occurs nowhere else, and searches for it in plain, base64 and percent-encoded form. A leak in
another form is not seen.

### BREAKER-18 Wait for the next complete password file value

**Source:** Product decision and the README promise to read again before
each login and password proof.
**Level:** MUST for the product.
**Reading:** A pipe writer closes to signal a complete value. A short
gap before the next writer opens is normal. Using partial input risks
a failed proof against the account.
**Rule:** After startup each login and refresh read waits up to the
port's documented read limit for a pipe writer to supply a complete
value and close. Accept a value complete within 100 ms of the read
starting. At the limit discard incomplete input and treat the value
as unavailable. An empty regular file is unavailable immediately.
The existing L and shutdown limits still apply. The brief 10 ms check
during an open breaker or password pause is exempt.
**Freedom:** The documented limits are 5 s for Go, 500 ms for Rust and
250 ms for Blood. The number of reads can vary.
**Broken by:** Treating the gap between successive writers as an empty file.
**Undecided:** A scheduling delay that obscures whether the writer
finished in time.

## What the user must be told

These risks remain with every rule kept. They belong in the README, beside the text on lockout.

- **Failed logons.** With the defaults, one proxy process causes at most four failed logons before each
  pause of 17 minutes (BREAKER-15). A directory that locks at 10 failures and forgets them after 15
  minutes never locks because of this process alone. This holds under four conditions:
  - The directory counts each sending at most once, and never the one that was accepted. The failure is
    counted within a minute of the end of the attempt, or never.
  - The directory forgets after 15 quiet minutes. For a longer time, `-password-pause` must be that
    time plus 2 minutes. For a lock at four failures or fewer, `-password-tries` must be lower than
    that.
  - The proxy is not restarted, and no second one uses the account. Each restart and each further
    process adds up to `M`.
  - The directory's counter is clear when the proxy starts, and nobody else fails to log in. Failures
    from elsewhere add to the four. One that falls into the pause also keeps the directory from
    forgetting them.
- **With `-password-tries 0`** no such number exists. If the answers of the KDC get lost, a wrong
  password can cost failed logons in each attempt. The first `N` can follow each other as fast as they
  fail, and after them one can start each `C`: up to 33 attempts in 15 minutes. Two wrong values that
  alternate in the file can then lock the account.
- **A wait with a good password.** Whoever saves four wrong passwords in a row and then the right one
  must wait or restart the proxy. The same happens after four logins whose answers were lost, and
  sooner if a proof is sent several times over UDP.
- **Logins beside traffic.** The proxy logs in when 5/6 of the lifetime of its TGT have passed, while
  requests go on. A wrong password can therefore be reported while everything still works.
- **Tickets in memory.** The proxy holds the TGT and the service ticket until they end. Whoever can
  read the memory of the process can use them until then.
- **An upstream that refuses everything** causes at most one refresh in each `-cb-timeout`, as long as
  clients ask. That comes on top of the attempts that get a ticket when none is held, at the start and
  after each ticket has ended. An attempt can take several messages, and up to 30 seconds. On macOS the
  proxy cannot replace a refused ticket in the cache. That takes a new `kinit`.
- **Several processes.** Each proxy process spends its own failed logons. A restart forgets the
  mark and the count, so a supervisor that restarts the proxy again and again removes the
  protection.
- **500 or 503.** 500 with `proxy_configuration_error` means that somebody has to correct the password,
  its file, `-user`, `-realm` or `-spn`. 503 with `Retry-After` means that the proxy tries again after that
  time. It does not promise that the KDC is back then. With a wrong `-user` the answers change between
  the two, because an open breaker hides the cause for `-cb-timeout`.
- **A stop that is not the password's fault.** A forged error, or a new password that has not
  reached the KDC, can stop a good value. A restart clears it.

## Open questions

**OQ-1 is settled.** PROMISE-B1 fixes `L` at 30 s.

**OQ-2 is settled.** PROMISE-B4 forbids to throw the service ticket away (BREAKER-10).

**OQ-3. Can a native library call be ended at `L`?** On macOS the call may not be cancellable. If
it can hang for ever, BREAKER-3 demands a separate process or something equal. This has to be tried
on macOS.

**OQ-4 is settled** by BREAKER-16.

**OQ-5 is settled.** A request other than CONNECT gets no second try after a 407 (BREAKER-16). A GET
that meets a ticket which became invalid fails once, and the refused GET causes the refresh, if
BREAKER-16 allows one. Later requests work as soon as that refresh has brought a new ticket.

## State and events

The breaker models and the invariants below cover requests that need a token. A plain request
on an already authenticated connection does not enter this model. If that connection fails
before the first byte, the request enters at arrival as defined above.

#### The state

| Variable | Values | Rules |
| --- | --- | --- |
| `now` | time, only forward | all limits |
| `count` | 0 to `N` (`N` stands for `N` or more) | 8, 9 |
| `openUntil` | none, or a time. The breaker is open while `now` < `openUntil` | 1, 9 |
| `attempt` | none, or a record of the fields below | 1 to 8 |
| `attempt.since` | time of the admission | 3 |
| `attempt.starter` | a request, or none in a refresh for an old TGT | 2, 6 |
| `attempt.refresh` | no, yes: admitted while a usable service ticket was held | 6, 16 |
| `attempt.due` | no, yes: the TGT was due at the admission | 6 |
| `attempt.trouble` | no, yes: an answer was not good. With it, whether the login has brought none | 3, 6 |
| `attempt.had` | no, yes: whether a request is or was in it | 3 |
| `attempt.mine` | sendings of proofs that it has added to `proofs`, less those that it has taken off | 15 |
| `attempt.sent` | no, yes: whether a packet went to a KDC | 3, 8 |
| `attempt.asked` | no, yes: whether a login has been tried | 7 |
| `attempt.value` | the value read last for it, or missing. Fixed from the first proof on | 1, 4, 5 |
| `attempt.proof` | none, unanswered, accepted, rejected, other error, and the last four again for the second proof | 4, 5 |
| `attempt.step` | idle, AS sent, proof sent, TGS sent, renewal sent | 4, 6, 7 |
| `attempt.grant` | no, yes: whether a service ticket was granted in it | 2, 8 |
| `configured` | the value in the file, or missing | 1, 4, 5 |
| `marked` | none, or one value. It changes only at an end | 1, 5 |
| `tgt` | none, or a record: end time, replacement time, `doubted` (after 31 or 44), `renewed`, `served` (a service ticket has been granted for it) | 6, 7 |
| `ticket` | none, or an end time and a number that tells it from the one before | 1, 10, 16 |
| `resume` | none, or a time. No refresh is admitted before it | 6, 16 |
| `proofs` | 0 and up: the proof count | 15 |
| `free` | none, or the time from which `proofs` may return to zero | 15 |
| `request[i]` | absent, in the attempt (since), forwarded, met by a 407, refused, gone | 1, 2, 12, 16 |
| `request[i].was`, `.used` | whether it was in an attempt; the number of the ticket of its token | 16 |
| `request[i].method` | connect, plain. Fixed before the arrival | 16 |
| `request[i].sent` | transmissions: 0, 1, 2 | 2, 16 |
| `tunnel[i]` | up, down | 10 |

There is no "probing" state. A probe is an attempt with `count` = `N`. A retired TGT is `tgt` =
none. The model writes `a` for `attempt` and `r` for `request`.

#### Events of the environment

The names are those of the model. "Lab" means that the test causes the event itself and so knows
its time. The proxy learns of a KDC event only when it reads the reply.

| Name | Event | Seen at |
| --- | --- | --- |
| `Arrive`, `Direct` | the header of a request is complete, for the upstream or for a direct target | client socket |
| `Leave`, `HalfClose` | a client leaves, or closes one half. The proxy may notice the first late or never | client socket |
| `Challenge`, `Plain407` | the upstream answers 407 to a CONNECT, or to a request that is not sent again | upstream socket |
| `Preauth` | the KDC asks for pre-authentication (25) | KDC socket |
| `Accept`, `Reject` | the KDC accepts a proof, or rejects it (24) | KDC socket |
| `GrantAS` | the KDC grants a TGT without a proof | KDC socket |
| `GrantService`, `Referral` | the KDC grants the service ticket, or a TGT of another realm | KDC socket |
| `RefuseTGT` | the KDC refuses the TGT (20, 32, 31, 44) | KDC socket |
| `Renewed`, `Decline` | the KDC renews the TGT, or declines with another error | KDC socket |
| `OtherError` | another error, also from the TGS just after it has granted the TGT | KDC socket |
| `Silence` | the KDC does not answer, or holds a connection open for ever | KDC socket, as an absence |
| `Lost` | the KDC judges a proof and its answer is lost. To the proxy it is silence | lab |
| `Late` | a reply comes after the end. It has no effect | KDC socket |
| `File` | the password file changes, is saved again unchanged, or its value is missing for a while, before or during an attempt | lab |
| `Kinit` | the cache changes | lab |
| `ClockStep` | the system clock is stepped. No limit depends on it, but tickets and authenticators do | lab |
| `Tick`, `Sleep` | time passes. A ticket reaches its end time or replacement time | all clocks |
| `EndpointClose` | an endpoint closes a tunnel | client or target socket |

#### Events of the implementation

| Name | Event | Visible or hidden |
| --- | --- | --- |
| `Join` | a request joins the attempt, on arrival or after a 407 | hidden |
| `Admission`, `Probe` | an attempt is admitted, and the value is read | hidden. The first packet at the KDC socket follows it |
| `Refresh`, `Replace` | a refresh is admitted, for an old TGT or for a refused service ticket | hidden, as above. The request that causes it is at the upstream socket |
| `AS` | AS request without a proof | KDC socket |
| `Proof` | the value is read again, the bar is checked, and the first proof is sent, in one step | KDC socket |
| `Copy`, `PrimaryProof` | a copy of a proof. The second proof, to the primary | KDC socket |
| `TGS`, `ForeignTGS`, `Renew`, `Resend` | TGS request, renewal, or one of them sent again | KDC socket |
| `Read` | the proxy reads a reply. A TGT may be retired or doubted | hidden |
| `Notice` | the proxy notices that a client has left | hidden |
| `Success` | end in success | hidden. Requests at the upstream socket follow it |
| `Failure`, `Timeout` | end in failure, early or at `L`. The breaker may open | hidden. The refusals follow it |
| `Void`, `Withdrawal` | end as a void, also at `L` | hidden |
| `Forward`, `ResendUpstream` | a request goes to the upstream with a token | upstream socket |
| `Refuse` | a request is refused | client socket |
| `EarlyTGT`, `EarlyTicket` | the proxy stops using a ticket early | hidden |

#### Safety properties

1. At most one attempt has not ended (1).
2. While the breaker is open, the proxy sends no packet to a KDC. After the end of an attempt it sends
   none for that attempt (1, 3, 9). A packet counts from its sending, not from its arrival.
3. No proof is made from the marked value or a missing one, and no login starts while it is barred.
   The mark changes only at an end, by the three lines of BREAKER-5 (4, 5).
4. An attempt makes at most one distinct proof, or two if a KDC that is not the primary rejected the
   first. Both hold the same value (4).
5. Every attempt is admitted in the step in which a request arrives or a 407 to one is read. A usable
   TGT before its replacement time excludes an AS request, unless the KDC has answered that TGT with 31
   or 44 (6, 7).
6. In password mode, a TGT that met 20 or 32 is not sent again. Each TGT is presented for renewal
   once at most (6, 7).
7. `count` changes only at an end in failure or success. An end in success needs a service ticket
   that the KDC granted in that attempt (8).
8. In any time t within a run, at most `N` + floor(t / `C`) of its attempts start (9).
9. No attempt is older than `L`. No request is in two attempts, so none waits longer than `L` (2, 3, 16).
10. A void attempt has sent nothing (3, 8).
11. Every transmission in this model carries a token. No byte is handed over after a refusal. A
    CONNECT is sent at most twice, and the second time only after a 407. Any other request is sent at
    most once. No request has two final outcomes (2, 12, 16).
12. No two messages of one process to the upstream share an authenticator (11).
13. A tunnel goes down only through its endpoints or its own rules, and never through `attempt`,
    `openUntil`, `marked` or `proofs` (10).
14. While a usable service ticket is held, a request that arrives is forwarded in the same step (10).
15. No proof and no copy is sent while `proofs` is `M` or more, for `M` > 0 (15).
16. A refresh starts at least `C` after the end of the one before (6, 16).
17. A request that arrives while a refresh under BREAKER-6 (e) is due causes it (6).
18. If an attempt that was admitted while the TGT was due ends in success, it has a new TGT, unless the
    login failed or was barred and the renewal failed or was not possible. If it ends in failure after an
    answer that declined one way to a new TGT, and it waits for none, then the other way was tried or not
    open, or BREAKER-7 ended it. With a new TGT it can still fail, if the KDC refuses the service ticket (6,
    7, 8).
19. An attempt that got only good answers and waits for none does not end as a failure before `L`, unless
    its login is barred (3).
20. Every request that is in an attempt when it fails is refused, or is sent a second time under
    BREAKER-16. None is lost (2).
21. A usable service ticket is held until it ends, at the early end that BREAKER-10 allows at the
    soonest, or until a newer one replaces it (10).
22. A refusal has status 500 with `proxy_configuration_error` and no `Retry-After` exactly if row 1, 2 or
    3 of BREAKER-13 fits, and else 503 with `proxy_internal_error` and the longest wait that bars the
    request, or 1. After a 407 it is 502 (13, 16).

#### Progress properties

They rest on the definition of "at once": the clock always moves on, and never past a step that is
due. A model forbids a tick while a limit is reached or an outcome is due.

- Every attempt ends. This needs nothing, not even from the KDC.
- Every request that needs a credential gets its final outcome, or its client leaves.
- An open breaker closes.
- Some request is forwarded, if these four conditions hold from some moment on:
  1. The KDC answers well, and nothing fails in the proxy's own machine.
  2. The value in the file is right, is not marked and no longer changes, and the proofs are not used up.
  3. Again and again a request comes whose client stays.
  4. In at least one attempt that is admitted from then on, the proxy takes every step up to the
     reading of the service ticket and does not give up. All of this is done before `L`, while a request
     whose client stays is in it.
- If a marked value is replaced by the right one and the same four hold from then on, some request
  is forwarded without a restart.
- Proofs that are used up become free again.
- Some request is forwarded, if requests keep coming, the KDC answers everything well before the clock
  moves, and from then on the value is right, unmarked and readable and the proofs are not used up. Here
  nothing is assumed of the proxy. A right value that is marked stays marked (5), so nothing is promised
  for it.

Condition 4 binds the proxy itself. Prompt answers alone are not enough: a proxy that spends `L`
between two messages, or gives up early, fails each time. In a test the KDC answers at once and
clients stay, so a proxy that forwards nothing there has failed.
If each client leaves before the first packet, each attempt may end as a void, for ever.
The model must reject these faults: a breaker that opens after `N` - 1 failures, one that never
opens, a probe that never ends, a TGT that clears the count, a mark that is set for the
value in the file instead of the used one, a proxy that refuses everything, one that starts a refresh
from a clock, one that never starts a refresh, one whose refresh replaces nothing, one that gives up
although the KDC answers well, one that loses a waiting request, one that drops the service ticket on a
407, one that refuses a CONNECT after a 407 although a ticket is held, one that sends a plain request
twice, one that forgets to count a copy of a proof, and one whose pause never ends.

## Walks

Default limits, one KDC, password mode, service tickets that last as long as the TGT, an AS request
without a proof first and each proof sent once, unless a walk says otherwise. Each result was derived
by hand from the rules named.

- **(a) Ten requests at once with a wrong password.** The first starts an attempt and nine join (1).
  The KDC gets one proof and rejects it. The count is 1, the value is marked, and all ten are refused
  at once, with 500 and no `Retry-After` (2, 5, 13). Cost: one failed logon, or one for each copy if the
  proof is sent more than once (4).
- **(b) The KDC is silent for an hour, and one client retries every second.** If each attempt lasts
  `L`, attempts start at about 0, 30 and 60 s, the breaker opens at 90 s, and then a probe starts every
  60 s. That makes 61 attempts in the hour. If each attempt gives up at once, they start at 0, 1, 2,
  32, 62 s and so on, which makes 122. Both are under the bound of 3 + 120 (9). None sends a proof if
  the proxy follows 4 (c). Every request is refused within 30 s of its arrival (2), with 503. If
  instead only the answers to the proofs are lost, each of the first four attempts sends one proof (4).
  Then the proofs are used up. Each request is refused at once by case 2, with 503 and the rest of the
  wait, until 17 minutes after the end of the fourth attempt (13, 15).
- **(c) The password file changes from P to Q.** Before the proof: the second reading finds Q, and the
  proof is made from Q (4 (a)). If it finds a marked or missing value, no proof is made. Without a
  usable TGT the attempt then ends, as a failure because the AS request has gone out. While the proof
  from P is unanswered: if P is rejected, P is marked at the end, the count rises by one, and Q is free
  (5). The next request logs in with Q, after `C` if the breaker opened (1, 9). If P is accepted, the
  TGT is good and Q is read at the next login. If the answer is lost, the attempt fails at `L` or
  earlier, nothing is marked, the proof count is one, and the next one uses Q (15).
- **(d) The client that caused the probe leaves.** If a packet went to the KDC, the probe goes on and
  ends in success or failure with full effect (3). If not, it may end as a void, because its last
  request has left. Then the count stays at `N`, the breaker is closed, and the next request starts a
  new probe (8, 9). While a request that joined is still there, there is no withdrawal.
- **(e) The service ticket is valid, the TGT has passed 5/6, the breaker is open.** A request needs no
  credential and is forwarded at once (10 (d)). No refresh is admitted before the breaker closes (6
  (e)). Then the next request is forwarded too, and causes a refresh, which is a probe. If it fails,
  the breaker opens again, and requests are still forwarded until the service ticket ends. After that
  they are refused by case 3, with 503 and the rest of `C`, also when the password is stopped, as long
  as the TGT is usable (13).
- **(f) The AS exchange works and the TGS exchange fails three times.** With an error such as 7,
  attempt 1 logs in and fails, and attempts 2 and 3 use the TGT that is held (6 (b)). There is one
  login, the count is 3 and the breaker opens, because a TGT clears nothing (8). The three refusals are
  500, because error 7 names the service. The next request meets the open breaker and gets 503 with the
  rest of `C` (13). With error 20, 32, 31 or 44, no service ticket was ever granted for the new TGT, so
  each attempt ends and leaves the login to the next (7 (b)). That makes three logins, one in each
  attempt, and the breaker opens just the same. Their proofs are accepted, so they cost no failed logon.
  The first two refusals are 503 with `Retry-After: 1`, and the third has the rest of `C`.
- **(g) A request that needs a credential arrives in the instant in which an attempt ends.** Arrival
  and end are single steps, so one of them comes first. If the arrival does, the request is in the
  attempt and is settled with it, also when it fails. If the end does, BREAKER-1 judges the request by
  the new state. In neither order does it wait for an attempt that is over. A test accepts both.
- **(h) The attempt reaches `L` while a reply is on the way.** What was read before `L` counts. At `L`
  the attempt is a failure, and the late reply grants nothing and marks nothing (3). A TGT that was
  read earlier in this attempt is still held, and the next attempt uses it while it is usable.
  BREAKER-5 looks only at the answers that were read before `L`. If the late reply is a rejection, the
  directory has counted a failed logon that the proxy does not know of. This is the first risk under
  "What the user must be told".
- **(i) The TGT is past 5/6 and the password was changed in the directory.** A request that needs a
  credential starts an attempt, and this one tries a login. The TGT cannot be renewed. The proof from P
  is rejected. The attempt goes on with the old TGT and gets a service ticket (6). It ends in success,
  the request is forwarded, the count is zero and P is marked (5, 8). Later attempts use the old TGT
  and send no AS request. When it ends, a request that needs a credential is refused by case 2, with
  500 and the configuration error (1, 13). A service ticket that is still held goes on to work (10).
- **(j) Two KDCs. A replica rejects P, and the primary does not answer.** The proxy waits, and the
  attempt fails at `L`. The rejection was read, so P is marked (5 (a)). Cost: up to two failed logons.
  If the primary accepts in time, P is not marked, and an earlier mark on another value ends (5 (b)).
- **(k) The upstream changes its key while two clients work.** Both CONNECTs carry tokens from ticket T
  and get 407. The first has never been in an attempt, so it causes a refresh, and the second joins
  (16, cases 4 and 3). That is one attempt, with a TGS exchange and no login. Both CONNECTs go out
  again with tokens from the new ticket and succeed. Neither client notices more than a delay.
- **(l) The upstream answers 407 to everything.** The first request after a start waits for its login,
  gets 407, tries again with a new token from the same ticket, and is refused (16, case 2). The next
  one causes a refresh and is refused after its second 407. For `C` after the end of that refresh, each
  request sends two CONNECTs and nothing goes to the KDC (case 5, or case 2 if the ticket is newer than
  its token). With the defaults that is at most one refresh in 30 s, after the attempt of the start, and no
  failed logon while the password is good.
- **(m) The upstream answers 407 to one forbidden target while the KDC is down.** The CONNECT causes a
  refresh and waits for at most `L`. The refresh fails. Ticket T is still held, so the CONNECT goes out a
  second time with a new token from T, gets its second 407 and is refused (16). Requests for other
  targets are forwarded all the time (10). After `N` such failures the breaker opens. A 407 then
  leads at once to the second CONNECT (case 5).
- **(n) The TGT passes 5/6 in a busy proxy, and the KDC is down for ten minutes.** The next request is
  forwarded and causes a refresh, which fails. Another one starts at most every `C`, and each failure
  counts. After the KDC is back, the next refresh that is admitted brings a new TGT and a new service
  ticket. No client has noticed (6, 9, 10).
- **(o) Service tickets last ten minutes, and the TGT passes 5/6.** The held service ticket has just ended.
  The next request starts an ordinary attempt, which renews the TGT or logs in, and then asks for the
  service ticket (6 (f)). The request waits for it. If the KDC refuses both, the old TGT still serves.
- **(p) A POST gets 407 after the service ticket has ended.** It is refused at once and never sent
  again (16). Case 4 needs a held ticket, so no refresh starts. The next request starts an ordinary
  attempt.

## Proposed promises

The product owner has decided on these ([DECISIONS.md](../DECISIONS.md)). An adopted promise is a rule
now, and only the pointer is left here.

- **PROMISE-B1, adopted.** *If the Kerberos login fails, every waiting client is told at once, and
  nobody waits longer than 30 seconds for it.* BREAKER-2 carries it, with `L` in the table of limits.
  A burst costs one attempt, and a user can set client timeouts above a known number.
- **PROMISE-B2, adopted with two flags.** *After four password proofs that the KDC did not accept, the
  proxy waits 17 minutes before the next one.* BREAKER-15 carries it, with a row in BREAKER-13. It is
  the only rule that gives a number of failed logons.
- **PROMISE-B4, adopted.** *While the proxy holds a valid ticket for the upstream, a KDC outage does not
  stop requests.* BREAKER-10 carries it. BREAKER-16 says what happens when the upstream no longer
  accepts the ticket.
- **PROMISE-B5, adopted.** *503 with `Retry-After` means "wait this long". 500 with
  `error=proxy_configuration_error` means "correct the password or the configuration".* BREAKER-13 carries
  it. A user, a script and a help desk can act without the log. It changes a status that a released version
  sends, so it comes with a major version.
- **PROMISE-B6, adopted.** *The proxy contacts the KDC only when a client asks for something.* BREAKER-6
  (a) carries it. An idle proxy is silent, and nothing fails in the background overnight.
- **PROMISE-B7, adopted.** *An active proxy replaces its login ticket before it runs out.* BREAKER-6 (e)
  and (f) carry it. A short outage of the KDC at the wrong moment is not noticed.
- **PROMISE-B8, adopted in part.** *A password file or ticket cache that is missing when a request
  arrives never opens the breaker.* BREAKER-8 carries it for the password file: the missing file alone
  adds no failure, but a KDC exchange that fails is counted. For the cache on macOS it waits for a trial
  that shows whether the library can tell the cause.

PROMISE-B3 and B9 of an earlier draft are withdrawn. B3 made the proxy wait after three lost logins with
one value, and B9 made it remember every rejected value. The model found ways round both. BREAKER-15
counts the proofs instead of the values, and needs neither.

Considered and left free:

- Asking the primary KDC once more: leave free, because it repairs a password change that has not
  reached every KDC, and BREAKER-15 counts it.
- A mark that survives a restart: leave free, because it would need a trace of the password on disk,
  and a restart is the only sure cure for a stop that was wrong.
- A changed password that ends the cooldown: leave free, because a program that writes one wrong
  value after another would then never meet the breaker.
- An upper bound for `-cb-threshold`: leave free, because a lower maximum is a breaking change and
  BREAKER-15 bounds the proofs whatever the threshold is.
- The time that a machine sleeps: leave free, because both answers are harmless.
