# Behaviour inherited from libraries

These rules cover the two routes, the TLS client on the upstream route
and the Kerberos client in password mode. The proxy host is the host in
`-proxy`. The service host is the host in the service principal. By
default it is the proxy host. An explicit `-spn` can name another host.

### LIBRARY-1 Verify the server certificate

> [RFC 5280 §6.1.3] The certificate validity period includes the current time.

> [RFC 5280 §4.2.1.12] MUST only be used for one of the purposes indicated.

> [RFC 9525 §2] The Common Name RDN MUST NOT be used to identify a service

> [RFC 9525 §6.3] A wildcard in a presented identifier can only match one label

**Source:** RFC and product choice.
**Level:** MUST. The product makes the [SHOULD for an automated client to
terminate on mismatch](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.6) binding.
**Reading:** [Path validation](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.3)
and [purpose](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.12)
do not establish [identity](https://www.rfc-editor.org/rfc/rfc9525.html#section-2).
**Rule:** With verification on, require a trusted chain, valid now for server use.
Accept a valid path through an intermediate supplied by the server. Match
the proxy host against subject alternative names. For [DNS](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3)
accept a wildcard as the complete leftmost label for exactly one label.
For an [IP literal](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.4)
require the same address in an IP alternative name. Reject before sending
the request if verification fails. TUNNEL-6 and HTTP-6 give the error.
**Freedom:** Revocation checking. Each port states its policy in its README.
**Broken by:** A matching common name alone suffices. A client-only leaf passes.
**Undecided:** A validity boundary crossed during the observation.

### LIBRARY-2 A custom CA bundle replaces the default roots

> [RFC 5280 §6.1] The trust anchor is an input

**Source:** Product choice. [RFC 5280 §6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1)
leaves the choice of anchors to the application.
**Level:** MUST for the product.
**Reading:** A site can restrict trust to the issuers it lists.
**Rule:** With `-upstream-ca`, use all the CAs in the PEM bundle as the
trust store for upstream verification. Exclude default roots outside it.
By product choice, an issuing CA listed alone is a trust anchor even
when it is not self-signed.
**Freedom:** Source of the default roots, order of the bundle.
**Broken by:** A chain valid under a default root still passes with an unrelated bundle.
**Undecided:** If the test cannot first establish default trust it cannot judge replacement.

### LIBRARY-3 Send SNI for a DNS name

> [RFC 6066 §3] It is RECOMMENDED that clients include an extension of type "server_name"

> [RFC 6066 §3] Literal IPv4 and IPv6 addresses are not permitted in "HostName".

**Source:** RFC and product choice.
**Level:** The product makes the [recommendation](https://www.rfc-editor.org/rfc/rfc6066.html#section-3)
binding, including with verification off.
**Reading:** SNI selects the virtual server before certificate verification.
**Rule:** For upstream TLS send the DNS proxy host in SNI without a final dot,
even with `-upstream-tls-insecure`. Omit SNI for an IP literal.
**Freedom:** Other ClientHello layout.
**Broken by:** Disabling verification also selects the default virtual server.
**Undecided:** Nothing.

### LIBRARY-4 Try another listed KDC on connection failure

> [RFC 4120 §3.3.1] contacts one of them

**Source:** Product choice. [RFC 4120 §3.3.1](https://www.rfc-editor.org/rfc/rfc4120.html#section-3.3.1)
describes contacting a server. It does not require this failover policy.
**Level:** MUST for the product.
**Reading:** BREAKER-17 chooses the list. One dead server need not disable the realm.
**Rule:** On a connection failure, try another untried listed KDC if one
remains and the attempt still permits it. Keep the original deadline L
(BREAKER-3), proof budget (BREAKER-15) and attempt count (BREAKER-8).
Each sending of a proof counts. A KDC error reply is no connection failure.
**Freedom:** Order, shuffle and time per server within L.
**Broken by:** One refused TCP connection opens the breaker despite a working second KDC.
**Undecided:** The timing tolerance of BREAKER-3 applies. An AS request
without a proof to a named primary after error 6 is outside this ruling.
Timed copies already on their way when an error arrives are allowed.

### LIBRARY-5 Honour explicit encryption type lists

> [RFC 4120 §3.1.3] etype field from the AS request is used

**Source:** Product choice. [RFC 4120 §5.4.1](https://www.rfc-editor.org/rfc/rfc4120.html#section-5.4.1)
defines the request field. [Section 3.1.3](https://www.rfc-editor.org/rfc/rfc4120.html#section-3.1.3)
describes selection by the KDC. Neither prescribes these file settings.
**Level:** MUST for the product.
**Reading:** An empty login list leaves no possible login. An empty service
list can still leave a useful TGT. A successful login does not use up the
account's allowance of failed logins. Repeating it needlessly puts that
account at risk if the password changes.
**Rule:** For AS and TGS requests respectively use explicit
`default_tkt_enctypes` and `default_tgs_enctypes` in preference order,
restricted to the supported policy. Never substitute a type outside the list.
When the intersection is empty, give an explicit local diagnostic identifying
the type problem. Either exit 1 at startup or log it and refuse under
BREAKER-14. Send no token. For an empty login list send no AS request and
no proof. If only the service list is empty, one successful password proof
is allowed. Later requests send no further proof while that TGT is usable.
**Freedom:** Defaults and supported types. State in the port README whether
and how `permitted_enctypes` applies. The wording of the diagnostic is free.
**Broken by:** A port falls back to defaults or reports only that the breaker opened.
**Undecided:** A supported local list that the KDC rejects belongs to the
ordinary KDC error rules. Its rejection alone says nothing about local support.

### LIBRARY-6 Apply the configured clock skew to KDC replies

> [RFC 4120 §8.2] Acceptable clock skew 5 minutes

**Source:** Product choice. [RFC 4120 §8.2](https://www.rfc-editor.org/rfc/rfc4120.html#section-8.2)
recommends a value. [Section 3.1.5](https://www.rfc-editor.org/rfc/rfc4120.html#section-3.1.5)
describes the KDC time in an AS reply.
**Level:** MUST for the explicit setting. The recommendation remains a recommendation.
**Reading:** A site may have much closer clocks.
**Rule:** For an ordinary AS or TGS grant, judge the difference between the
new ticket's start time and local time against explicit `clockskew`. Accept
the time within tolerance and reject the reply beyond it. Neither extend a
ticket past its end nor adjust the breaker or transport clocks.
**Freedom:** Default tolerance and method of reading the clock.
**Broken by:** A site sets five seconds and a grant 90 seconds ahead passes.
**Undecided:** A measurement that straddles the tolerance boundary.

### LIBRARY-7 Honour the service host's realm mapping

> [RFC 4120 §3.3.1] MUST determine in which realm

**Source:** RFC and product choice.
**Level:** [RFC 4120 §3.3.1](https://www.rfc-editor.org/rfc/rfc4120.html#section-3.3.1)
requires realm selection. The product requires this use of configuration.
**Reading:** The service and the user can belong to different realms.
**Rule:** Honour explicit `[domain_realm]` entries for the service host.
An exact host entry wins over a matching domain suffix with a leading dot.
For a suffix match use the most specific matching suffix. Keep the login realm.
**Freedom:** Referrals and realm discovery in the absence of a mapping.
**Broken by:** The proxy asks only the login realm, which has no such service.
**Undecided:** A referral can mask an ignored mapping. Test without one.

### LIBRARY-8 Resolve names and try alternative addresses on both routes

> [RFC 1123 §6.1.4.3] There MUST be some convention for denoting that a name is already complete

> [RFC 1123 §2.3] SHOULD be prepared to try multiple addresses from the list

> [RFC 8305 §5] connection attempts SHOULD NOT be made simultaneously.

> [RFC 8305 §5] a subsequent connection MUST NOT be started within 10 milliseconds of the previous attempt.

**Source:** RFC and product choice.
**Level:** MUST for the product. It makes the [multiple address SHOULD](https://www.rfc-editor.org/rfc/rfc1123.html#section-2.3)
binding as specified below. A [local host table](https://www.rfc-editor.org/rfc/rfc1123.html#section-6.1.1)
is optional in the RFC.
**Reading:** The product chooses a final dot as the [absolute name convention](https://www.rfc-editor.org/rfc/rfc1123.html#section-6.1.4.3).
A single unavailable address can hide a working destination. Starting
every address together adds needless connections to healthy servers.
[Happy Eyeballs v2](https://www.rfc-editor.org/rfc/rfc8305.html#section-5)
states no exception to the 10 ms floor after refusal. The product does
not require that algorithm. It adopts the floor for overlapping attempts
and allows immediate sequential fallback as a product choice. After a
refusal with nothing pending, waiting only delays the next attempt.
[Go's `net.Dialer`](https://go.dev/src/net/dial.go#L741) also starts
the fallback immediately if the primary attempts fail before the timer fires.
**Rule:** On the direct route resolve the target. On the upstream route
resolve the proxy. Honour hosts entries and the configured search list
for short names. Never append a search suffix to an absolute name.
After an immediate connection failure try the next available address.
While an attempt is pending, start the next attempt for this dial at
least 10 ms after the previous start. Once one succeeds, start no more.
If both families are available, give the other family a chance even if
the first stalls. Lookup and all attempts share one C under TUNNEL-6 and
HTTP-6. This applies before TCP connects. A later TLS or HTTP failure is
outside this rule.
**Freedom:** Resolver, cache, local order and address order. Try addresses
sequentially or overlap them within the limit above. After a refusal
with nothing pending, the next attempt may start at once.
**Broken by:** The first address refuses TCP and the second never gets a chance.
**Undecided:** Two accepts alone cannot establish the gap between starts.
TUNNEL-6 covers mixed failures and timing tolerance.
