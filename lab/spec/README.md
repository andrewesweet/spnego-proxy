# The specification, from first principles

These rules say what any implementation of the proxy must do. They are derived from
published standards and from the product's purpose, never from the source code of an
implementation. The models in this directory are written from the rules, and the tests of
all three ports are generated from the models.

See [library behaviour](rules/library.md) for the rules added in contract v2.3.

The rules in `rules/` are drafts until a second reader has challenged them.

## Where a rule may come from

In this order:

1. **An RFC.** Quote it word for word, then interpret it. `check-quotes.py` compares each
   quotation with the RFC's text.
2. **A hazard.** Where no RFC speaks, name the harm to a user, a server or an account, and
   show why the rule is the least that prevents it. A hazard may also narrow a choice that an
   RFC leaves open. It may not contradict an RFC's MUST.
3. **A product promise.** A flag, default or limit that the root `README.md` promises to
   users. It fixes a number or a name. It is not a reason for behaviour that an RFC or a
   hazard contradicts.

An implementation's behaviour is never a source. Neither is a test, the older models in
`formal/`, nor the lab's contract in `lab/contract/`, because these were written from the Go
code. The rules are compared with the contract only after they are written.

## Which RFC speaks

An exact quotation can still prove nothing, because the text is replaced, is only
informational, or addresses another role.

| RFC | Status | Use here |
| --- | --- | --- |
| 9110, 9112 | Internet Standard | HTTP. Say whether the words address a client, a server, a proxy or a tunnel. |
| 6585 | Proposed Standard | 431 for excessive request fields |
| 7239 | Proposed Standard | Forwarded field lines |
| 9931 | Proposed Standard, updates 9112 | Refused CONNECT, data sent early |
| 9209, 9457 | Proposed Standard | `Proxy-Status`, problem details. Optional fields: a rule needs a product promise too. |
| 9293 | Internet Standard | TCP. It replaces the TCP requirements of 1122, so do not quote 1122 for TCP. |
| 1122 | Internet Standard | Only what is not about TCP |
| 8305 | Proposed Standard | LIBRARY-8 adopts the minimum spacing for overlapping TCP attempts. |
| 4120, 4178 | Proposed Standard | Kerberos, SPNEGO. Thirteen RFCs update 4120. Those that change what a client sees are 6112, 6113 and 6806. Look there before use. |
| 4559 | Informational | Negotiate over HTTP. §6 says that it "is not used for HTTP authentication to HTTP proxies". Its use with `Proxy-Authorization` is a convention, so a rule that rests on 4559 alone is never an RFC MUST. |
| 3986, 8446 | Internet Standard, Proposed Standard | URI syntax, TLS 1.3. RFC 9846 replaces 8446, so quote 9846. |

Look at the errata too: <https://www.rfc-editor.org/errata_search.php>.

## The form of a rule

    ### TUNNEL-4 One short sentence that states the rule

    > [RFC 9110 §9.3.6] Exact words of the RFC. [...] marks words left out.

    **Source:** RFC | hazard | product promise
    **Level:** MUST | SHOULD | MAY
    **Reading:** What the words mean for this proxy, step by step. Say which role the proxy
    has here (client, server, proxy, tunnel, TCP endpoint). Say where the words are unclear,
    which readings are possible, and why this one was chosen.
    **Rule:** Given ..., when ..., then .... Only what a client, a server or the KDC can see.
    **Freedom:** What an implementation may decide for itself. A test must accept all of it.
    **Broken by:** One concrete sequence of events that a wrong implementation would allow.
    **Undecided:** The timings or views in which a test cannot tell right from wrong.

`Level` is the level of the RFC's own keyword as it applies to this role. A rule from a
hazard says MUST only when harm follows without it. Two readings that both survive go under
`## Open questions`, with a recommendation, and no rule pretends that the matter is settled.

Check the form and the quotations:

    lab/spec/fetch-rfcs.sh && python3 lab/spec/check-quotes.py

The script cannot see whether the reading follows from the words. That needs a second reader.

## From a rule to a verdict

A rule becomes a test only when these are written down beside the model:

- **Events:** which messages at which socket show it, and how they are matched to each other.
  "Waiting" and "login in progress" are not events. A request, a KDC message, a response, a
  FIN and a RST are.
- **Progress:** what must happen if time passes, not only what must never happen. A proxy that
  does nothing may not pass.
- **Undecided:** the timings in which a correct proxy and a wrong one look the same. A run
  like that counts for neither, and too many of them fail the test itself.
- **Witness:** one run that a too strict test would reject, and one that shows that the
  interesting state was reached.

## The tools

One model for each area, in TLA+. TLC decides before a version is frozen, and everystate
gives the quick answers between. Each model is also checked with faults put in: it must reject
a breaker that opens too early, one that never opens and one that never finishes.

The lab stands around the real proxy as client, upstream, target and KDC. It takes from the
model only what the environment does, records what it sees with the time of each event, and
asks the checker whether some behaviour of the model, with hidden steps, explains the record.

spock 0.20.0 was tried first and dropped as the driver. In its `drive` mode a program that
answers every step with `"outcome":"took"` and an empty state passed 60 of 60 runs with
`coverage = strict`. It also expects a program to finish one step before the next, which a
proxy seen through sockets does not do.
