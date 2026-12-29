// When the proxy may speak to a KDC, and what each request that needs a token
// gets. Pure: the state goes in and out, and time is an argument. now counts
// monotonic nanoseconds, wall counts seconds since 1970. Tickets end by the wall.
import std;
namespace breaker;

// The longest attempt.
const LONGEST = 30 * 1000000000;

// The proxy knows of a value of the password: nothing, that it is good to try,
// that it is missing, or that a KDC has rejected it.
enum Value { Unread, Fit, Missing, Marked }
enum Shown { Closed, Open, HalfOpen }
enum Outcome { Success, Failure, Void }

struct Limits { threshold: i64, timeout: i64, tries: i64, pause: i64 }

struct Ticket {
    held:    bool,
    start:   i64,
    ends:    i64,
    doubted: bool,      // a KDC answered 31 or 44 to it, and no login was tried since
    served:  bool,      // a service ticket was granted for it
}

// How an attempt ended, for the requests that were in it.
struct End { id: i64, outcome: Outcome, value: Value, error: i32 }

struct State {
    limits:     Limits,
    count:      i64,
    open_until: i64,
    shown:      Shown,
    // The attempt that has not ended, 0 for none, and what it has done.
    attempt:    i64,
    since:      i64,
    refresh:    bool,
    sent:       bool,       // it has turned to the KDC, or looked for one
    mine:       i64,        // proofs added to the count, less those taken off
    last:       i64,        // the number of the newest attempt
    pause_from: i64,        // end of the last refresh, 0 without one
    proofs:     i64,
    free_at:    i64,        // when proofs may return to zero, 0 for never
    tgt:        Ticket,
    service:    Ticket,
    serial:     i64,        // of the service ticket
}

const RING = 32;
struct Ends { at: End[RING] }

struct Change { from: Shown, to: Shown }

// A ticket is not used in its last seconds, so that it still holds on arrival.
fn early(t: const Ticket&) -> i64 { min(5, (t.ends - t.start) / 6) }
fn usable(t: const Ticket&, wall: i64) -> bool { t.held && wall < t.ends - early(t) }

fn due(s: const State&, wall: i64) -> bool {
    !usable(s.tgt, wall) || 6 * (wall - s.tgt.start) >= 5 * (s.tgt.ends - s.tgt.start)
}

fn is_open(s: const State&, now: i64) -> bool { now < s.open_until }

fn used_up(s: const State&) -> bool { s.limits.tries > 0 && s.proofs >= s.limits.tries }

// The proof count returns to zero by time alone.
fn settle(s: State&, now: i64) {
    if s.attempt == 0 && s.free_at > 0 && now >= s.free_at { s.proofs = 0; s.free_at = 0; }
}

fn change(s: State&, to: Shown) -> Change {
    let from = s.shown;
    s.shown = to;
    return Change { from, to };
}

fn admit(s: State&, now: i64, refresh: bool) -> Change {
    s.last += 1;
    s.attempt = s.last;
    s.since = now;
    s.refresh = refresh;
    s.sent = false;
    s.mine = 0;
    return change(s, if s.shown == Shown.Open { Shown.HalfOpen } else { s.shown });
}

enum Way {
    Serve,      // with a token from the held ticket
    Join,       // wait for the attempt that runs
    Start,      // wait for an attempt that the caller has to start
    Look,       // as Start, but the breaker is open: only the password is read
    Refuse,
}

// A request that needs a token has arrived. The second result asks the caller to
// start a refresh beside it.
fn arrive(s: State&, now: i64, wall: i64) -> Way, bool, Change {
    settle(s, now);
    let none = Change { s.shown, s.shown };
    if usable(s.service, wall) {
        let refresh = due(s, wall) && may_refresh(s, now, wall);
        if refresh { let c = admit(s, now, true); return Way.Serve, true, c; }
        return Way.Serve, false, none;
    }
    if s.attempt != 0 { return Way.Join, false, none; }
    if usable(s.tgt, wall) && is_open(s, now) { return Way.Refuse, false, none; }
    // Without a TGT the refusal has to name a missing or rejected password, and
    // reading it can block. So a thread does it, and other requests join.
    if is_open(s, now) || (!usable(s.tgt, wall) && used_up(s)) {
        let shown = s.shown;
        let c = admit(s, now, false);
        s.shown = shown;
        return Way.Look, false, none;
    }
    let c = admit(s, now, false);
    return Way.Start, false, c;
}

fn may_refresh(s: const State&, now: i64, wall: i64) -> bool {
    s.attempt == 0 && !is_open(s, now) && !used_up(s)
        && (s.pause_from == 0 || now >= s.pause_from + s.limits.timeout)
}

// The first 407 to a request whose token came from the ticket with that serial.
// waited says that the request was in an attempt.
fn challenged(s: State&, now: i64, wall: i64, serial: i64, waited: bool, again: bool) -> Way, bool, Change {
    settle(s, now);
    let none = Change { s.shown, s.shown };
    if !usable(s.service, wall) {
        if waited || !again { return Way.Refuse, false, none; }
        let way, refresh, c = arrive(s, now, wall);
        return way, refresh, c;
    }
    if waited || s.serial != serial { return Way.Serve, false, none; }
    if s.attempt != 0 { return Way.Join, false, none; }
    let paused = s.pause_from != 0 && now < s.pause_from + s.limits.timeout;
    let source = usable(s.tgt, wall) || !used_up(s);
    if is_open(s, now) || paused || !source { return Way.Serve, false, none; }
    let c = admit(s, now, true);
    return Way.Start, false, c;
}

// ---- called by the attempt itself. Each is refused once the attempt has ended.

fn running(s: const State&, id: i64) -> bool { s.attempt == id }

// Before the search for a KDC, and before each packet to one.
fn may_send(s: State&, id: i64, now: i64) -> bool {
    if !running(s, id) || now >= s.since + LONGEST { return false; }
    s.sent = true;
    return true;
}

// Before each sending of a proof, copies too.
fn may_prove(s: State&, id: i64, now: i64) -> bool {
    if used_up(s) || !may_send(s, id, now) { return false; }
    if s.limits.tries > 0 { s.proofs += 1; s.mine += 1; }
    return true;
}

fn accepted(s: State&, id: i64) {
    if running(s, id) && s.limits.tries > 0 { s.proofs -= 1; s.mine -= 1; }
}

fn end(s: State&, ends: Ends&, id: i64, now: i64, outcome: Outcome, value: Value, error: i32) -> Change {
    let none = Change { s.shown, s.shown };
    if !running(s, id) { return none; }
    ends.at[id % RING] = End { id, outcome, value, error };
    if s.mine > 0 { s.free_at = now + s.limits.pause; }
    if s.refresh && outcome != Outcome.Void { s.pause_from = now; }
    s.attempt = 0;
    match outcome {
        Void => { return none; },
        Success => {
            s.count = 0;
            return change(s, Shown.Closed);
        },
        Failure => {
            s.count = min(s.count + 1, s.limits.threshold);
            if s.count < s.limits.threshold { return none; }
            s.open_until = now + s.limits.timeout;
            return change(s, Shown.Open);
        },
    }
}

// Ends an attempt that has lasted too long, whoever runs it.
fn expire(s: State&, ends: Ends&, now: i64) -> bool, Change {
    if s.attempt == 0 || now < s.since + LONGEST { return false, Change { s.shown, s.shown }; }
    let sent = s.sent;
    let id = s.attempt;
    let c = end(s, ends, id, s.since + LONGEST, if sent { Outcome.Failure } else { Outcome.Void },
                if sent { Value.Unread } else { Value.Missing }, 0);
    return true, c;
}

// The end of an attempt that a request was in. An end that nobody remembers was a failure.
fn end_of(ends: const Ends&, id: i64) -> End {
    let e = ends.at[id % RING];
    return if e.id == id { e } else { End { id, Outcome.Failure, Value.Unread, 0 } };
}

enum Why { Credentials, Service, Open, Other }

fn rest(until: i64, now: i64) -> i64 { max(1, (until - now + 999999999) / 1000000000) }

// What a refused request is told, and the seconds to wait, 0 for none.
fn refusal(s: State&, now: i64, wall: i64, value: Value, error: i32) -> Why, i64 {
    settle(s, now);
    let without = !usable(s.tgt, wall);
    let pause = if without && used_up(s) { rest(s.free_at, now) } else { 0 };
    if without && (value == Value.Missing || value == Value.Marked) { return Why.Credentials, 0; }
    // With a TGT in hand it was the service that the KDC did not accept.
    if error == 6 || error == 7 || error == 23 { return if without { Why.Credentials } else { Why.Service }, 0; }
    if is_open(s, now) { return Why.Open, max(rest(s.open_until, now), pause); }
    return Why.Other, max(pause, 1);
}
