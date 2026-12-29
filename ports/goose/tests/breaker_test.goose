// Walks at random through the states of the breaker and compares each one with a
// model that keeps the history instead of counters: the outcomes since the last
// success, and the moment of every proof.
import std;
import os;
import breaker;

const WALKS = 400;
const STEPS = 400;
const SECOND = 1000000000;

var dice = rng { 7 };
fn roll(n: i64) -> i64 { rand_int(dice, n) }

// A ticket by its two ends, in seconds of the wall clock.
struct Life { from: i64, to: i64 }

// Usable until 5 s before its end, or until a sixth of its life is left if that is less.
fn good(t: const Life&) -> bool { t.to > m.wall && t.to - m.wall > 5 || (t.to > m.wall && (t.to - m.wall) > (t.to - t.from) / 6) }
// A sixth of the life is left, or less.
fn old(t: const Life&) -> bool { 6 * (m.wall - t.from) >= 5 * (t.to - t.from) }

struct Model {
    now:      i64,
    wall:     i64,
    failures: i64,          // since the last success
    opened:   i64,          // when the breaker opened last, -1 for never
    attempt:  i64,
    begun:    i64,
    earlier:  i64,          // proofs before this attempt
    look:     bool,         // the attempt only reads the password
    beside:   bool,         // the attempt is a refresh
    paused:   i64,          // end of the last refresh that did not end void, -1 for never
    tgt:      Life,
    service:  Life,
    sent:     bool,
}

var limits = breaker::Limits { .. };
var s = breaker::State { .. };
var ends = breaker::Ends { .. };
var m = Model { .. };
var proofs: i64[>..<] = [];     // moments of proofs that no KDC has confirmed
var starts = 0;
var opens = 0;
var refreshes = 0;

fn open() -> bool { m.opened >= 0 && m.now < m.opened + limits.timeout }

fn begin_walk() {
    limits = breaker::Limits { threshold: 1 + roll(4), timeout: (1 + roll(20)) * SECOND, tries: roll(4),
                               pause: (10 + roll(60)) * SECOND };
    s = breaker::State { limits: limits, .. };
    ends = breaker::Ends { .. };
    m = Model { now: SECOND, wall: 1000000, opened: -1, paused: -1, .. };
    proofs.clear();
}

fn pass_time() {
    let steps = [1, SECOND / 3, SECOND, 5 * SECOND, 31 * SECOND, 90 * SECOND];
    let d = steps[roll(steps.len)];
    m.now += d;
    m.wall += d / SECOND;
}

// Proofs are forgotten together, one pause after the end of the last attempt that made one.
var forget_at = 0;
fn forget() { if m.attempt == 0 && proofs.len > 0 && forget_at > 0 && m.now >= forget_at { proofs.clear(); forget_at = 0; } }

fn full() -> bool { limits.tries > 0 && proofs.len >= limits.tries }

fn begun(look: bool, beside: bool) {
    assert(m.attempt == 0);
    starts += 1;
    m.attempt = s.attempt;
    m.begun = m.now;
    m.earlier = proofs.len;
    m.look = look;
    m.beside = beside;
    m.sent = false;
    assert(m.attempt > 0);
}

fn arrive() {
    forget();
    let had = m.attempt;
    let served = good(m.service);
    let login = good(m.tgt);
    let wanted = (!login || old(m.tgt)) && had == 0 && !open() && !full()
        && (m.paused < 0 || m.now >= m.paused + limits.timeout);
    let way, refresh, change = breaker::arrive(s, m.now, m.wall);
    match way {
        Serve => {
            assert(served);
            if refresh != wanted { abort(str("a refresh ", if wanted { "was due" } else { "came too early" })); }
            if refresh { refreshes += 1; begun(false, true); }
        },
        Join => assert(had != 0 && s.attempt == had && !served),
        Start => {
            assert(had == 0 && !open() && !served);
            assert(login || !full());
            begun(false, false);
            assert(s.shown == (if m.failures >= limits.threshold { breaker::Shown.HalfOpen } else { breaker::Shown.Closed }));
        },
        Look => {
            assert(had == 0 && !served && !login && (open() || full()));
            begun(true, false);
        },
        Refuse => {
            assert(had == 0 && open());
            let why, seconds = breaker::refusal(s, m.now, m.wall, breaker::Value.Unread, 0);
            let rest = (m.opened + limits.timeout - m.now + SECOND - 1) / SECOND;
            assert(why == breaker::Why.Open && seconds >= rest && seconds >= 1);
        },
    }
}

fn send() {
    if m.attempt == 0 || m.look { return; }
    let proof = roll(3) == 0;
    let in_time = m.now < m.begun + breaker::LONGEST;
    let room = !full();
    let allowed = if proof { breaker::may_prove(s, m.attempt, m.now) } else { breaker::may_send(s, m.attempt, m.now) };
    assert(allowed == (in_time && (!proof || room)));
    if !allowed { return; }
    m.sent = true;
    if proof && limits.tries > 0 { proofs.push(m.now); }
    if proof && roll(3) == 0 {
        breaker::accepted(s, m.attempt);
        if limits.tries > 0 { proofs.pop(); }
    }
}

fn ended(outcome: breaker::Outcome, at: i64) {
    if proofs.len > m.earlier { forget_at = at + limits.pause; }
    m.attempt = 0;
    if m.beside && outcome != breaker::Outcome.Void { m.paused = at; }
    if outcome == breaker::Outcome.Success { m.failures = 0; }
    if outcome == breaker::Outcome.Failure {
        m.failures += 1;
        if m.failures >= limits.threshold { m.opened = at; opens += 1; }
    }
    assert(s.attempt == 0);
    let want = if outcome == breaker::Outcome.Success { breaker::Shown.Closed }
        else if m.failures >= limits.threshold && outcome == breaker::Outcome.Failure { breaker::Shown.Open } else { s.shown };
    assert(s.shown == want);
}

fn finish() {
    if m.attempt == 0 { return; }
    let outcomes = [breaker::Outcome.Success, breaker::Outcome.Failure, breaker::Outcome.Failure, breaker::Outcome.Void];
    let outcome = if m.look { breaker::Outcome.Void } else { outcomes[roll(4)] };
    if outcome == breaker::Outcome.Success {
        let life = 10 + roll(300);
        m.tgt = Life { m.wall, m.wall + life };
        m.service = Life { m.wall, m.wall + min(life, 5 + roll(300)) };
        s.tgt = breaker::Ticket { held: true, start: m.tgt.from, ends: m.tgt.to, .. };
        s.service = breaker::Ticket { held: true, start: m.service.from, ends: m.service.to, .. };
        s.serial += 1;
    }
    let id = m.attempt;
    breaker::end(s, ends, id, m.now, outcome, breaker::Value.Fit, 0);
    ended(outcome, m.now);
    assert(breaker::end_of(ends, id).outcome == outcome);
    // The end of an attempt that is over does nothing.
    let before = s.count;
    breaker::end(s, ends, id, m.now, breaker::Outcome.Failure, breaker::Value.Fit, 0);
    assert(s.count == before && !breaker::may_send(s, id, m.now));
}

fn expire() {
    let late = m.attempt != 0 && m.now >= m.begun + breaker::LONGEST;
    let expired, change = breaker::expire(s, ends, m.now);
    assert(expired == late);
    if expired { ended(if m.sent { breaker::Outcome.Failure } else { breaker::Outcome.Void }, m.begun + breaker::LONGEST); }
}

fn invariants() {
    assert(breaker::is_open(s, m.now) == open());
    assert(s.proofs == proofs.len || (forget_at > 0 && m.now >= forget_at));
    assert(limits.tries == 0 || s.proofs <= limits.tries);
    assert(s.attempt == m.attempt);
}

fn main() {
    for walk in WALKS {
        begin_walk();
        forget_at = 0;
        for step in STEPS {
            match roll(6) {
                0 => pass_time(),
                1, 2 => arrive(),
                3 => send(),
                4 => finish(),
                _ => expire(),
            }
            invariants();
        }
    }
    assert(opens > 1000 && starts > 10000 && refreshes > 100);
    print("breaker: ", WALKS * STEPS, " steps, ", starts, " attempts, ", refreshes, " of them refreshes, opened ", opens, " times");
}
