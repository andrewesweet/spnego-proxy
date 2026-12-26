# The specification, from first principles

These rules say what any implementation of the proxy must do. They are derived from
published standards and from the product's purpose, never from the source code of an
implementation. The models in this directory are written from the rules, and the tests of
all three ports are generated from the models.

## Where a rule may come from

In this order:

1. **An RFC.** Quote it word for word, then interpret it. `check-quotes.py` compares each
   quotation with the RFC's text.
2. **A hazard.** Where no RFC speaks, name the harm to a user, a server or an account, and
   show why the rule is the least that prevents it.
3. **A product promise.** A flag, default or limit that the root `README.md` promises to
   users. It fixes a number or a name. It is not a reason for behaviour that an RFC or a
   hazard contradicts.

An implementation's behaviour is never a source. Neither is a test, the older models in
`formal/`, nor the lab's contract in `lab/contract/`, because these were written from the Go
code. The rules are compared with the contract only after they are written.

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

`Level` is the level of the RFC's own keyword as it applies to this role. A rule from a
hazard says MUST only when harm follows without it. Two readings that both survive go under
`## Open questions`, with a recommendation, and no rule pretends that the matter is settled.

Check the quotations:

    lab/spec/fetch-rfcs.sh && python3 lab/spec/check-quotes.py
