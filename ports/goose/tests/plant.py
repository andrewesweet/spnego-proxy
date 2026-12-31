#!/usr/bin/env python3
"""Changes a copy of the sources for one test: plant.py DIR NAME...

Some plants are faults that a check must survive or find. Others give a test a
clock or a sight of something hidden. src/ has none of them, so neither has a build
of the proxy. Each old text must occur exactly once, so that no plant gets lost.
"""
import sys

# Fails once for each time that the test makes the file $PLANT.
TRIGGER = """
extern "libc.so.6" { fn unlink(path: const u8&) -> i32; }
fn planted() -> bool {
    var path: u8[>..] = [];
    env("PLANT", path);
    path.push(0);
    return unlink(path[0]) == 0;
}
"""

# The same with a file for each place in the sources: $PLANT and the name.
TRIGGERS = TRIGGER.replace("fn planted()", "fn planted(name: const u8[:])").replace("    path.push(0);", "    path.append(name);\n    path.push(0);")

# Hands each client to the other loop.
HANDED = ("shared.goose", "    var best = me;\n", "    if h.loops > 1 { return (me + 1) % h.loops; }\n    var best = me;\n")

PLANTS = {
    # ---- failed checks
    # In the step of a connection, when a tunnel to burst.test has got 5000 bytes.
    "loop": [("tunnel.goose", "    let moved = part ||",
              "    if conn::host() == \"burst.test\" { assert(conn::cur.client.got < 5000); }\n    let moved = part ||"),
             # In the start of the next worker, when it takes over a connection to adopt.test.
             ("events.goose", "fn watch_again(k: i64) {\n    run_marker(k);\n",
                  "fn watch_again(k: i64) {\n    run_marker(k);\n    assert(conn::host() != \"adopt.test\");\n")],
    # In the login thread, between the login and the ticket request.
    "login": [("attempt.goose", "// Asks for the service ticket with the held TGT.\nfn service(h: shared::Hub&) -> Got {\n",
               TRIGGER + "fn service(h: shared::Hub&) -> Got {\n    assert(!planted());\n")],
    # The same while the thread holds the mutex of the shared state.
    "login-locked": [("attempt.goose", "// Asks for the service ticket with the held TGT.\nfn service(h: shared::Hub&) -> Got {\n",
                      TRIGGER + "fn service(h: shared::Hub&) -> Got {\n    if planted() { shared::with(h) { h.state.count = 77; assert(false); }; }\n")],

    # The loop that gets a client is late with it, or fails before it has registered it.
    "guest-late": [HANDED, ("events.goose", "fn woken() {\n", TRIGGER + "fn woken() {\n    if planted() { sleep_ms(1000); net::now = clock_ns(); }\n")],
    "guest-lost": [HANDED, ("events.goose", "fn welcome(", TRIGGER + "fn welcome("),
                   ("events.goose", "    conn::cur.tags[conn::CLIENT] = conn::watch(", "    assert(!planted());\n    conn::cur.tags[conn::CLIENT] = conn::watch(")],

    # A loop fails between two states of the same client: a guest that is sent and not yet woken for,
    # a place that is taken or given back and not yet noted, and a client that is in no slot.
    "places": [HANDED, ("events.goose", "fn pass_on(", TRIGGERS + "fn pass_on("),
               ("events.goose", "        shared::set(shared::me, shared::TAKING, shared::NOBODY);\n    };\n    if host", "        assert(!planted(\"sent\"));\n        shared::set(shared::me, shared::TAKING, shared::NOBODY);\n    };\n    if host"),
               ("events.goose", "    release(conn::cur.place);\n", "    release(conn::cur.place);\n    assert(!planted(\"given\"));\n"),
               ("events.goose", "place: conn::Place, since: i64) {\n", "place: conn::Place, since: i64) {\n    assert(!planted(\"new\"));\n"),
               ("client.goose", "// Takes a free place.", TRIGGERS + "// Takes a free place."),
               ("client.goose", "    if taken { conn::cur.place", "    assert(!taken || !planted(\"taken\"));\n    if taken { conn::cur.place")],

    # ---- each event of a server waits before it is handled
    "pause": [("events.goose", "    step(k);\n}\n\nfn visit", "    if tag == conn::cur.tags[conn::SERVER] { sleep_ms(60); }\n    step(k);\n}\n\nfn visit")],

    # ---- a grant that makes no token
    "grant": [("attempt.goose", "fn grant(h: shared::Hub&, creds: krb::Creds&) -> Got {\n",
               TRIGGER + "fn grant(h: shared::Hub&, creds: krb::Creds&) -> Got {\n    if planted() { creds.key.enctype = 9999; }\n")],

    # ---- a count of the calls that close the source
    "closing": [("source.goose", "fn close(h: shared::Hub&) -> u8[>..] {\n", "fn close(h: shared::Hub&) -> u8[>..] {\n    log::info(\"planted: the source is closed\");\n"),
                ("source.goose", "import shared;\n", "import shared;\nimport log;\n")],

    # ---- a clock that a test sets
    "clock": [("ticket.goose", "fn wall() -> i64 { time_ns() / 1000000000 }", "var shift = 0;\nfn wall() -> i64 { 1800000000 + shift }")],

    # ---- faults that a test must find
    "high-water": [("ticket.goose", "fn wall() -> i64 { 1800000000 + shift }",
                    "var top = 0;\nfn wall() -> i64 { top = max(top, 1800000000 + shift); return top; }")],
    "same-micros": [("ticket.goose", "number % 1000000", "0")],
    "keep-typed": [("shared.goose", "    h.typed_len = -1;\n    h.marked_len = -1;\n}", "    h.marked_len = -1;\n}")],
    "accept-grant": [("attempt.goose", "    if code != 0 { local(code); krb::krb5_free_creds(ctx, fresh); return Got.Refused; }\n", "")],
    "void-grant": [("attempt.goose", "    if service(h) == Got.Ticket { return breaker::Outcome.Success; }\n",
                    "    if service(h) == Got.Ticket { return breaker::Outcome.Success; }\n    if error == 0 { return breaker::Outcome.Void; }\n")],
    "one-suffix": [("rules.goose", "ends_with(name, p.name) || name == p.name[1..]", "ends_with(name, p.name[1..])")],
    "mapped": [("rules.goose", "    if n.four || n.bits < 96 ||", "    if true || n.bits < 96 ||")],
    "mark-any": [("attempt.goose", "answer == PREAUTH_FAILED && proved", "answer > 0 && proved")],
    "no-join": [("breaker.goose", "    if s.attempt != 0 { return Way.Join, false, none; }\n    if usable(s.tgt, wall) && is_open",
                 "    if s.attempt != 0 { return Way.Refuse, false, none; }\n    if usable(s.tgt, wall) && is_open")],
    "close-twice": [("main.goose", "    let problem = source::close(h);\n", "    source::close(h);\n    let problem = source::close(h);\n")],
    "late-look": [("attempt.goose", "searching = breaker::may_send(h.state, id, clock_ns());", "searching = true;")],
    "whole-records": [("net.goose", "else if wire != s.wire { s.part = now; }", "")],
    "any-record": [("net.goose", "if !tls::in_record(s.ssl) { s.part = 0; } else if", "if")],
    "no-header": [("tls.goose", "SSL_has_pending(ssl) == 1 || ffi::bytes(SSL_rstate_string(ssl), 2) == \"RB\"", "SSL_has_pending(ssl) == 1")],
    "slow-ticket": [("net.goose", "if !tls::in_record(s.ssl) { s.part = 0; } else if", "if tls::in_record(s.ssl) &&")],
    "bare-end": [("net.goose", "== tls::ERROR_WANT_WRITE {", "== -1 {")],
    "early-end": [("tunnel.goose", "conn::cur.server) && !conn::cur.server.old_tls {", "conn::cur.server) {")],
    "no-write-clock": [("tunnel.goose", "    if first || second { finish(", "    if false { finish("),
                       ("tunnel.goose", "    return first || second;\n", "    return false;\n")],
    "no-idle-clock": [("tunnel.goose", "let idle = max(conn::cur.idle, conn::cur.server.part) +", "let idle = net::now +")],
    "generous": [("main.goose", "        sys::set_option(fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT, net::UNSENT);\n", "")],
    "no-hold": [("exchange.goose", "    net::keep_still(conn::cur.server, !conn::cur.quick);\n", "")],
    "hold-always": [("exchange.goose", "    conn::cur.quick = conn::cur.pauses == 2 || conn::cur.client.passed >= conn::cur.taken + QUICK;", "    conn::cur.quick = conn::cur.pauses == 2;")],
    "hold-far": [("exchange.goose", "conn::cur.pauses == 2 || ", "")],
    "stingy": [("tunnel.goose", "        if f.bulk { net::spare_no_more(to); }\n", "")],
    "stingy-kept": [("tunnel.goose", "        if f.bulk { net::spare_no_more(to); }\n", ""),
                    ("tunnel.goose", "{ f.bulk = true; }", "{ f.bulk = true; net::spare_no_more(to); }")],
    "unrelenting": [("events.goose", "    if net::relent(conn::cur.client) { return true; }\n", ""),
                    ("events.goose", "conn::cur.watch.looks == LOOKS", "conn::cur.watch.looks == 100")],
    "impatient": [("events.goose", "conn::cur.watch.looks == LOOKS", "conn::cur.watch.looks == 0")],
    "patient": [("events.goose", "conn::cur.watch.looks == LOOKS", "conn::cur.watch.looks == 100")],
    "last-write": [("events.goose", "conn::cur.client.passed - sys::unacknowledged(conn::cur.client.fd)", "conn::cur.client.passed")],
    "late-answer": [("exchange.goose", "    conn::hurry(until - config::v.response, until);\n", "")],
    "late-tunnel": [("tunnel.goose", "    if conn::cur.asked { conn::hurry(idle - config::v.idle, idle); }\n", "")],
    "late-connect": [("tunnel.goose", "    if conn::cur.setup > 0 { conn::hurry(conn::cur.setup - config::v.setup, conn::cur.setup); }\n", "")],
    "late-shake": [("dial.goose", "        if deadline() > 0 { conn::hurry(conn::cur.dialled, deadline()); }\n", "")],
    "unheard": [("events.goose", "    if news { ease_all(); }\n", "")],
    "sits-on": [("events.goose", " || (hub.crowded > net::now && ends_soon())", "")],
    "sits-on-read": [("events.goose", "        || (config::v.read > 0 && config::v.read <= conn::PLACE_WAIT / 2);", ";")],
    "cut-drain": [("events.goose", "    if client::stop_at > 0 || hub.pressed", "    if hub.pressed"),
                  ("client.goose", "    if net::held(conn::cur.client) > 0 { net::ease(conn::cur.client); net::flush(conn::cur.client); }\n", "")],
    "cut-next": [("serve.goose", "if net::held(conn::cur.client) > 0 && !conn::client_gone() { client::linger(conn::DRAIN); }", "")],
    "guest-anew": [("events.goose", "    conn::cur.since = since;\n", "    conn::cur.since = net::now;\n")],
    "guest-admitted": [("events.goose", "    // Nothing that this client sends after the signal is served.\n    client::stop_at = hub.stop_at;\n", "")],
    "guest-unseen": [("events.goose", "    if again { count_anew(served); }\n", "    if again { count_anew(served + (if lost >= 0 { 1 } else { 0 })); }\n")],
    "cut-last": [("client.goose", "    if net::held(conn::cur.client) > 0 { net::ease(conn::cur.client); net::flush(conn::cur.client); }\n", "")],
    "cut-refusal": [("tunnel.goose", "        net::ease(conn::cur.client);\n", "")],
    "hold-on": [("events.goose", "        conn::cur.quick = true;\n        net::keep_still(conn::cur.server, false);\n        net::make_wide(conn::cur.server);\n", "")],
    "relenting": [("net.goose", "    if n > 0 { ease(s);", "    if n != 0 { ease(s);")],
    "short-pipe": [("pipe.goose", "if n > 0 { f.held = n as! i32; from.got += n;", "if n > 0 { f.held = (n - 1) as! i32; from.got += n;")],
    "small-pieces": [("pipe.goose", "0, room as u64, SPLICE)", "0, 4096, SPLICE)")],
    "crowd": [("shared.goose", "    for k in h.loops {\n        let n = clients", "    for k in 0 {\n        let n = clients")],
    "near-even": [("shared.goose", "    var least = clients(me);\n", "    var least = clients(me) - 1;\n")],
    "lost-count": [("events.goose", "        shared::change(shared::me, shared::kind(place == conn::Place.Served), -1);\n", "")],
    "lost-guest": [("events.goose", "    if host != shared::me { sys::wake(hub.wake[host]); }\n", "")],
    "lost-place": [("events.goose", "    if again { count_anew(served); }\n", "")],
    "lost-turn": [("shared.goose", "    if n == GUESTS || h.stop_at != 0 { return false; }", "    if !g.served { return true; }")],
    "left-open": [("events.goose", "    if conn::header.fresh >= 0 { sys::close_with_reset(conn::header.fresh); }\n", "")],
    "unwoken": [("events.goose", "        hub.deaf = false;\n    };\n    shared::wake_all(hub);\n", "        hub.deaf = false;\n    };\n")],
    "lost-mutex": [("shared.goose", "mutexattr_setrobust(attr[0], 1);", "mutexattr_setrobust(attr[0], 0);")],
    "late-stop": [("events.goose", "        hub.deaf = false;\n    };\n    shared::wake_all(hub);\n", "        hub.deaf = false;\n    };\n")],
    "any-interim": [("exchange.goose", "!conn::cur.up_begun && !conn::cur.told;", "!conn::cur.up_begun && !conn::cur.started;")],
    "sixteen": [("lookup.goose", "    while p != 0 {", "    while p != 0 && out.len < 16 {")],
    "side-of-all": [("http.goose", "            c.side = 0;\n", "")],
    "dropped-date": [("http.goose", "it.kind == name && !it.dropped", "it.kind == name")],
    "short-hops": [("request.goose", "let number = http::is_digits(digits);", "let number = http::is_digits(digits) && digits.len < 19;")],
    "short-time": [("config.goose", "const HALF: u64 = 9223372036854775808;", "const HALF: u64 = 9000000000000000000;")],
    "early-refresh": [("breaker.goose", "6 * (wall - s.tgt.start) >= 5 * (s.tgt.ends - s.tgt.start)", "wall >= s.tgt.start + (s.tgt.ends - s.tgt.start) * 5 / 6")],
    "no-refresh": [("breaker.goose", "let refresh = due(s, wall) && may_refresh(s, now, wall);", "let refresh = false;")],
    "wrong-reason": [("events.goose", "tunnel::finish(conn::Reason.Shutdown)", "tunnel::finish(conn::Reason.Completed)")],
    "changed-byte": [("tunnel.goose", "        if n > 0 { net::give(", "        if n > 0 { net::wire[0] ^= 1; net::give(")],
    "small-entry": [("rules.goose", "{ bypasses[k].entry }", "{ bypasses[k].name }")],
    "open-refusal": [("client.goose", "    if own || !conn::cur.up_done || ", "    if own || ")],
    "busy-clock": [("events.goose", "/ 1000000, 0, 1000000) as! i32;", "/ 1000000, 0, 30) as! i32;")],
    "left-password": [("password.goose", "    defer sys::wipe(buffer[0], LIMIT + 1);\n", "")],
    "left-key": [("attempt.goose", "    defer krb::krb5_kt_close(ctx, keys);\n", "")],
    "late-token": [("krb.goose", "    if seconds > maker.ends { return TICKET_EXPIRED; }\n", "")],
    "old-name": [("attempt.goose", "if known && !moved {", "if known {"),
                 ("attempt.goose", "                else { code = krb::krb5_init_creds_set_password(ctx, icc, typed[0]); }\n", "")],
    "trust-short": [("exchange.goose", "    net::doubt(conn::cur.server);\n", "")],
    "refusal-as-tunnel": [("tunnel.goose", "if conn::cur.mode == conn::Mode.Plain { conn::cur.mode", "if conn::cur.mode != conn::Mode.Refusal { conn::cur.mode")],
    "blank-gap": [("pattern.goose", "http::is_blank(s[from]) || http::is_blank(s[i - 1])", "http::is_blank(s[from])")],
    "any-octet": [("pattern.goose", "    while i < s.len && http::TEXT[s[i]] {", "    while i < s.len && s[i] != '\\r' {")],
    "zero-length": [("pattern.goose", " || s[from] == '0'", "")],
    "free-fields": [("pattern.goose", "_ => Rule.Fixed", "_ => Rule.Value")],
    "keep-407": [("response.goose", "    if r.status == 407 { return; }\n", "")],
    "no-gaps": [("pattern.goose", "open == GAPS {", "open == 0 {")],
    "case-host": [("request.goose", "name.push(http::lower(c));", "name.push(c);")],
}


def main():
    folder, names = sys.argv[1], sys.argv[2:]
    for name in names:
        for file, old, new in PLANTS[name]:
            path = f"{folder}/{file}"
            with open(path) as f:
                text = f.read()
            if text.count(old) != 1:
                sys.exit(f"plant {name}: {file} has its place {text.count(old)} times")
            with open(path, "w") as f:
                f.write(text.replace(old, new))


main()
