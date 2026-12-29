// What a request does to get a token: ask the breaker, wait for an attempt, and
// make the token from the held service ticket.
import std;
import os;
import base64;
import krb;
import net;
import conn;
import shared;
import breaker;
import attempt;
import source;
import answer;
namespace ticket;

var hub = shared::Hub { .. };
// This thread's own copy of the service ticket.
var ctx:    u64 = 0;
var creds:  u64 = 0;
var serial: i64 = 0;
// Why the last request was refused, for the log.
var detail: u8[>..<] = [];

fn wall() -> i64 { time_ns() / 1000000000 }

fn create() { krb::krb5_init_context(ctx); }

fn destroy() {
    krb::krb5_free_creds(ctx, creds);
    krb::krb5_free_context(ctx);
}

fn because(text: const u8[:]) { detail.clear(); detail.append(text); }

// Asks the breaker, and starts the attempt that it admits.
fn judge(after_challenge: bool, again: bool) -> breaker::Way {
    var way = breaker::Way.Refuse;
    var refresh = false;
    var late = false;
    var first = breaker::Change { .. };
    var second = breaker::Change { .. };
    shared::with(hub) {
        let expired, a = breaker::expire(hub.state, hub.ends, net::now);
        late = expired;
        first = a;
        if hub.closed {
            way = breaker::Way.Refuse;
        } else if after_challenge {
            let w, r, b = breaker::challenged(hub.state, net::now, wall(), conn::cur.serial, conn::cur.waited, again);
            way = w;
            refresh = r;
            second = b;
        } else {
            let w, r, b = breaker::arrive(hub.state, net::now, wall());
            way = w;
            refresh = r;
            second = b;
        }
    };
    shared::tell(first);
    shared::tell(second);
    if late { shared::wake_all(hub); }
    let look = way == breaker::Way.Look;
    if refresh || look || way == breaker::Way.Start {
        thread_spawn(attempt::guardian, hub.state.attempt, look);
    }
    return way;
}

// The attempt has ended, by itself or by its time limit.
fn over() -> bool {
    var late = false;
    var change = breaker::Change { .. };
    shared::with(hub) {
        let expired, c = breaker::expire(hub.state, hub.ends, net::now);
        late = expired;
        change = c;
    };
    shared::tell(change);
    if late { shared::wake_all(hub); }
    return !breaker::running(hub.state, conn::cur.attempt);
}

coro fn wait() -> answer::Cause {
    conn::cur.waited = true;
    conn::cur.attempt = hub.state.attempt;
    loop {
        if over() { return answer::Cause.None; }
        if conn::client_gone() { return answer::Cause.ClientGone; }
        if conn::cur.setup > 0 && net::now >= conn::cur.setup {
            because("the time for the setup of the tunnel is over");
            return answer::Cause.TokenTimeout;
        }
        conn::cur.sleep = conn::Sleep.Attempt;
        conn::cur.limit = conn::earlier(hub.state.since + breaker::LONGEST, conn::cur.setup);
        yield;
    }
}

fn refuse(value: breaker::Value, error: i32) -> answer::Cause {
    var why = breaker::Why.Other;
    var seconds = 0;
    shared::with(hub) {
        let w, s = breaker::refusal(hub.state, net::now, wall(), value, error);
        why = w;
        seconds = s;
    };
    conn::cur.retry = seconds;
    return match why {
        Credentials => answer::Cause.Credentials,
        Service => answer::Cause.NegotiationFinal,
        Open => answer::Cause.BreakerOpen,
        Other => if error > 0 { answer::Cause.Negotiation } else { answer::Cause.TokenOther },
    };
}

// Lets the request go on when a service ticket is held. Else gives why not.
coro fn credential() -> answer::Cause {
    conn::cur.waited = false;
    let way = judge(false, false);
    if way == breaker::Way.Serve { return answer::Cause.None; }
    if hub.closed { because(source::CLOSED); return answer::Cause.Credentials; }
    if way == breaker::Way.Refuse { because("the circuit breaker is open"); return refuse(breaker::Value.Unread, 0); }
    let waited = wait();
    if waited != answer::Cause.None { return waited; }
    let e = breaker::end_of(hub.ends, conn::cur.attempt);
    if e.outcome == breaker::Outcome.Success { return answer::Cause.None; }
    because(shared::why(conn::cur.attempt));
    return refuse(e.value, e.error);
}

// The same after the first 407 to a CONNECT.
coro fn replacement() -> answer::Cause {
    let way = judge(true, true);
    if way == breaker::Way.Serve { return answer::Cause.None; }
    if way == breaker::Way.Refuse { return answer::Cause.Challenged; }
    let waited = wait();
    if waited != answer::Cause.None { return waited; }
    return if breaker::usable(hub.state.service, wall()) { answer::Cause.None } else { answer::Cause.Challenged };
}

// Appends the value of Proxy-Authorization. No two tokens have the same time and
// microseconds, because the second part counts the tokens of the process.
fn write(out: u8[>..<]&) -> bool {
    var code: i32 = 0;
    var number = 0;
    shared::with(hub) {
        hub.tokens += 1;
        number = hub.tokens;
        conn::cur.serial = hub.state.serial;
        if hub.state.serial != serial && hub.service != 0 {
            krb::krb5_free_creds(ctx, creds);
            creds = 0;
            code = krb::krb5_copy_creds(ctx, hub.service, creds);
            serial = if code == 0 { hub.state.serial } else { 0 };
        }
    };
    if code != 0 || creds == 0 { because("no service ticket"); return false; }
    var raw: u8[>..] = [];
    code = krb::token(ctx, creds, wall(), number % 1000000, raw);
    if code != 0 { because(krb::message(ctx, code)); return false; }
    var text: u8[>..] = [];
    base64::encode(text, raw);
    out.append("Negotiate ");
    out.append(text);
    return true;
}
