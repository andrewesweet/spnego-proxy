// One attempt to get a service ticket (lab/spec/rules/breaker.md). It blocks, so
// it has a thread of its own. The breaker decides about every packet it sends.
import std;
import os;
import ffi;
import sys;
import log;
import config;
import breaker;
import shared;
import krb;
import kdc;
import der;
import password;
namespace attempt;

const PREAUTH_FAILED = 24;
const PREAUTH_REQUIRED = 25;
const WRONG_REALM = 68;
const MORE_PREAUTH = 91;
// The first code of the Kerberos table of com_err.
const KDC_ERRORS = -1765328384;

enum Got { Ticket, Refused, Barred, Silent }

var ctx:    u64            = 0;
var id:     i64            = 0;
var limit:  i64            = 0;
var value:  breaker::Value = breaker::Value.Unread;
var secret: u8[..4096]     = [];
// The last error of a KDC, 0 if its last message was none, and what the log gets.
var error: i64      = 0;
var why:   u8[>..<] = [];
// The last cause lies in this machine, and not in a KDC.
var own: bool = false;

var servers:       kdc::Server[>..<] = [];
var servers_realm: u8[>..<]          = [];

fn wall() -> i64 { time_ns() / 1000000000 }

fn because(text: const u8[:]) { own = false; why.clear(); why.append(text); }
fn local(code: i32) { because(krb::message(ctx, code)); own = true; }

// Reads the password anew and compares it with the rejected one.
fn read_password(h: shared::Hub&) {
    let problem = password::current(password::PIPE_WAIT, secret);
    if problem.len > 0 { because(problem); value = breaker::Value.Missing; return; }
    var resumed = false;
    var warned = false;
    shared::with(h) {
        let marked = shared::is_marked(h, secret);
        value = if marked { breaker::Value.Marked } else { breaker::Value.Fit };
        resumed = h.marked_len >= 0 && !marked && h.warned_at != 0;
        warned = marked && h.warned_at == 0;
        if resumed { h.warned_at = 0; }
        if warned { h.warned_at = clock_ns(); }
    };
    if resumed { shared::tell_resumed(); }
    if warned { shared::tell_rejected(); }
    if value == breaker::Value.Marked { because("the KDC has rejected this password before"); }
}

fn find_servers(realm: const u8[:]) {
    if servers.len > 0 && servers_realm == realm { return; }
    var found: kdc::Server[>..] = [];
    kdc::servers(ctx, realm, found);
    servers.clear();
    for s in found { servers.push(s); }
    servers_realm.clear();
    servers_realm.append(realm);
}

// What the messages of a login or of a ticket request have in common: the next
// one goes out, and its reply comes back.
fn exchange(h: shared::Hub&, request: const krb::Data&, realm: const krb::Data&, proof: bool, copies: bool, for_login: bool,
            reply: u8[>..]&) -> Got {
    var name: u8[>..] = [];
    ffi::bytes(realm.data, realm.length, name);
    var searching = false;
    shared::with(h) { searching = breaker::may_send(h.state, id, clock_ns()); };
    if !searching { because("the limit of time is reached"); return Got.Barred; }
    find_servers(name);
    if servers.len == 0 { error = 0; because(str("no KDC found for the realm ", name)); return Got.Silent; }
    var message: u8[>..] = [];
    ffi::bytes(request.data, request.length, message);
    var first = true;
    let sent = kdc::ask(servers, message, limit, reply) {
        let counted = proof || (copies && !first);
        first = false;
        let now = clock_ns();
        var allowed = false;
        shared::with(h) {
            allowed = if counted { breaker::may_prove(h.state, id, now) } else { breaker::may_send(h.state, id, now) };
            // A login that is tried ends the doubt, whatever comes of it (BREAKER-7).
            if allowed && for_login { h.state.tgt.doubted = false; }
        };
        allowed
    };
    match sent {
        Reply => { return Got.Ticket; },
        Unreachable => { error = 0; because("no KDC of the realm answered"); return Got.Silent; },
        Barred => { because("the limit of password proofs or of time is reached"); return Got.Barred; },
    }
}

// Notes an error message of a KDC. Gives its code, -1 for another reply.
fn judge(reply: const u8[:]) -> i64 {
    let code = der::krb_error(reply);
    error = max(code, 0);
    if code >= 0 { because(krb::message(ctx, (KDC_ERRORS + code) as! i32)); }
    return code;
}

// The ticket is as old as the difference of the clocks, and it ends by the clock
// of this host.
fn untimely(c: const krb::Creds&) -> bool {
    var tolerance: i32     = 300;
    var text:      u8[>..] = [];
    if krb::setting(ctx, ["libdefaults", "clockskew"], text) > 0 {
        let one, rest, more = split_once(text, '\n');
        let z = krb::z(one);
        var given: i32 = 0;
        if krb::krb5_string_to_deltat(z[0], given) == 0 { tolerance = given; }
    }
    let start = if c.starttime != 0 { c.starttime } else { c.authtime };
    if abs(wall() - start) > tolerance {
        because("clock skew too great between this host and the KDC");
        return true;
    }
    if c.endtime > wall() { return false; }
    because("the KDC has granted a ticket that is already over");
    return true;
}

fn ticket(c: const krb::Creds&) -> breaker::Ticket {
    breaker::Ticket {
        held: true, start: if c.starttime != 0 { c.starttime } else { c.authtime }, ends: c.endtime, ..
    }
}

fn principal(name: const u8[:], realm: const u8[:], out: u64&) -> i32 {
    var full: u8[>..] = [];
    for c in name { if c == '@' || c == '\\' { full.push('\\'); } full.push(c); }
    full.push('@');
    full.append(realm);
    full.push(0);
    return krb::krb5_parse_name(ctx, full[0], out);
}

fn reply_data(reply: const u8[:]) -> krb::Data {
    krb::Data { magic: 0, length: reply.len as! u32, data: if reply.len > 0 { sys::address_of(reply[0]) } else { 0 } }
}

// Logs in with the password. A new TGT goes into the hub.
fn login(h: shared::Hub&) -> Got {
    var client: u64 = 0;
    var code = principal(config::v.user, config::v.realm, client);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_free_principal(ctx, client);
    var opt: u64 = 0;
    code = krb::krb5_get_init_creds_opt_alloc(ctx, opt);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_get_init_creds_opt_free(ctx, opt);
    krb::krb5_get_init_creds_opt_set_renew_life(opt, 0);
    krb::krb5_get_init_creds_opt_set_forwardable(opt, 0);
    krb::krb5_get_init_creds_opt_set_proxiable(opt, 0);
    var icc: u64 = 0;
    code = krb::krb5_init_creds_init(ctx, client, 0, 0, 0, opt, icc);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_init_creds_free(ctx, icc);
    return converse(h, icc);
}

fn converse(h: shared::Hub&, icc: u64) -> Got {
    // The library wants a zero at the end.
    var typed: u8[..4097] = [];
    defer sys::wipe(typed[0], 4097);
    typed.append(secret);
    typed.push(0);
    var code = krb::krb5_init_creds_set_password(ctx, icc, typed[0]);
    if code != 0 { local(code); return Got.Refused; }
    var reply: u8[>..] = [];
    var proving = false;        // the next message is the first one of the proof
    var proved = false;
    loop {
        var request = krb::Data { .. };
        var realm = krb::Data { .. };
        var flags: u32 = 0;
        let had = reply_data(reply);
        code = krb::krb5_init_creds_step(ctx, icc, had, request, realm, flags);
        defer krb::krb5_free_data_contents(ctx, request);
        defer krb::krb5_free_data_contents(ctx, realm);
        if code != 0 { local(code); return Got.Refused; }
        if (flags & krb::STEP_CONTINUE) == 0 { break; }
        let sent = exchange(h, request, realm, proving, proved, true, reply);
        if sent != Got.Ticket { return sent; }
        proved = proved || proving;
        proving = false;
        let answer = judge(reply);
        if answer == PREAUTH_REQUIRED && !proved {
            read_password(h);
            if value != breaker::Value.Fit { return Got.Barred; }
            typed.clear();
            typed.append(secret);
            typed.push(0);
            code = krb::krb5_init_creds_set_password(ctx, icc, typed[0]);
            if code != 0 { local(code); return Got.Refused; }
            proving = true;
        } else if answer == PREAUTH_FAILED && proved {
            reject(h);
            return Got.Refused;
        } else if answer >= 0 && answer != WRONG_REALM && !(answer == MORE_PREAUTH && proved) {
            return Got.Refused;
        }
    }
    var creds = krb::Creds { .. };
    code = krb::krb5_init_creds_get_creds(ctx, icc, creds);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_free_cred_contents(ctx, creds);
    let good = !untimely(creds);
    var fresh: u64 = 0;
    if good {
        code = krb::copy_creds_of(ctx, creds, fresh);
        if code != 0 { local(code); return Got.Refused; }
    }
    var old: u64 = fresh;
    shared::with(h) {
        // A reply that came after the end of the attempt grants nothing.
        if breaker::may_send(h.state, id, clock_ns()) {
            if proved { breaker::accepted(h.state, id); h.marked_len = -1; h.warned_at = 0; }
            if good { old = h.tgt; h.tgt = fresh; h.state.tgt = ticket(creds); }
        }
    };
    krb::krb5_free_creds(ctx, old);
    if !good { return Got.Refused; }
    return if old == fresh { Got.Barred } else { Got.Ticket };
}

// The KDC has rejected a proof from this password.
fn reject(h: shared::Hub&) {
    shared::with(h) {
        if !h.closed {
            shared::mark(h, secret);
            h.warned_at = clock_ns();
        }
    };
    value = breaker::Value.Marked;
    shared::tell_rejected();
}

// Asks for the service ticket with the held TGT.
fn service(h: shared::Hub&) -> Got {
    var tgt:  u64 = 0;
    var code: i32 = 0;
    shared::with(h) { if h.tgt != 0 { code = krb::krb5_copy_creds(ctx, h.tgt, tgt); } };
    if code != 0 || tgt == 0 { local(code); return Got.Refused; }
    defer krb::krb5_free_creds(ctx, tgt);
    var held = krb::Creds { .. };
    krb::read_creds(held, tgt, krb::CREDS);

    var cache: u64 = 0;
    let kind = "MEMORY\0";
    code = krb::krb5_cc_new_unique(ctx, kind[0], 0, cache);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_cc_destroy(ctx, cache);
    code = krb::krb5_cc_initialize(ctx, cache, held.client);
    if code == 0 { code = krb::krb5_cc_store_cred(ctx, cache, tgt); }
    var server: u64 = 0;
    if code == 0 {
        let name, realm = service_name();
        code = principal(name, realm, server);
    }
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_free_principal(ctx, server);
    let want = krb::Creds { client: held.client, server: server, .. };
    var tcc: u64 = 0;
    code = krb::krb5_tkt_creds_init(ctx, cache, want, 0, tcc);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_tkt_creds_free(ctx, tcc);

    var reply: u8[>..] = [];
    loop {
        var request = krb::Data { .. };
        var realm = krb::Data { .. };
        var flags: u32 = 0;
        let had = reply_data(reply);
        code = krb::krb5_tkt_creds_step(ctx, tcc, had, request, realm, flags);
        defer krb::krb5_free_data_contents(ctx, request);
        defer krb::krb5_free_data_contents(ctx, realm);
        if code != 0 { if error == 0 { local(code); } return Got.Refused; }
        if (flags & krb::STEP_CONTINUE) == 0 { break; }
        let sent = exchange(h, request, realm, false, false, false, reply);
        if sent != Got.Ticket { return sent; }
        let answer = judge(reply);
        let home = ffi::bytes(realm.data, realm.length) == config::v.realm;
        if home && (answer == 20 || answer == 32) {
            shared::with(h) { h.state.tgt.held = false; };
            return Got.Refused;
        }
        if home && (answer == 31 || answer == 44) {
            shared::with(h) { h.state.tgt.doubted = true; };
            return Got.Refused;
        }
    }
    var creds = krb::Creds { .. };
    code = krb::krb5_tkt_creds_get_creds(ctx, tcc, creds);
    if code != 0 { local(code); return Got.Refused; }
    defer krb::krb5_free_cred_contents(ctx, creds);
    return grant(h, creds);
}

fn grant(h: shared::Hub&, creds: krb::Creds&) -> Got {
    if untimely(creds) { return Got.Refused; }
    var fresh: u64 = 0;
    var code = krb::copy_creds_of(ctx, creds, fresh);
    if code != 0 { local(code); return Got.Refused; }
    // A ticket whose key makes no token must not replace one that works.
    var trial: u8[>..] = [];
    var maker = krb::Maker { .. };
    code = krb::prepare(ctx, fresh, maker);
    if code == 0 { code = krb::token(ctx, maker, wall(), 0, trial); }
    krb::forget(ctx, maker);
    if code != 0 { local(code); krb::krb5_free_creds(ctx, fresh); return Got.Refused; }
    var old: u64 = fresh;
    shared::with(h) {
        if breaker::may_send(h.state, id, clock_ns()) {
            old = h.service;
            h.service = fresh;
            h.state.service = ticket(creds);
            h.state.serial += 1;
            h.state.tgt.served = true;
            h.state.tgt.doubted = false;
        }
    };
    krb::krb5_free_creds(ctx, old);
    return if old == fresh { Got.Barred } else { Got.Ticket };
}

// The service and the realm of its host. A realm behind an @ of -spn wins.
fn service_name() -> u8[>..], u8[>..] {
    var name:  u8[>..] = [];
    var realm: u8[>..] = [];
    let given, own, explicit = split_once(config::v.spn, '@');
    name.append(given);
    if explicit { realm.append(own); }
    let slash = position(given, '/');
    if realm.len == 0 && slash >= 0 { realm.append(krb::realm_of(ctx, given[slash + 1..])); }
    if realm.len == 0 { realm.append(config::v.realm); }
    return name, realm;
}

// Gives how the attempt ends.
fn work(h: shared::Hub&, look: bool) -> breaker::Outcome {
    shared::with(h) {};
    limit = h.state.since + breaker::LONGEST;
    if look { read_password(h); return breaker::Outcome.Void; }

    var logged_in = false;
    if breaker::due(h.state, wall()) || h.state.tgt.doubted {
        read_password(h);
        let usable = breaker::usable(h.state.tgt, wall());
        if value == breaker::Value.Fit && !breaker::used_up(h.state) {
            logged_in = true;
            let got = login(h);
            if got == Got.Silent || (got != Got.Ticket && !usable) { return breaker::Outcome.Failure; }
        } else if !usable {
            return breaker::Outcome.Void;
        }
    }
    let served = h.state.tgt.served;
    if service(h) == Got.Ticket { return breaker::Outcome.Success; }
    shared::with(h) {};
    let discarded = !h.state.tgt.held || h.state.tgt.doubted;
    if !discarded || !served || logged_in || breaker::used_up(h.state) { return breaker::Outcome.Failure; }
    read_password(h);
    if value != breaker::Value.Fit || login(h) != Got.Ticket { return breaker::Outcome.Failure; }
    return if service(h) == Got.Ticket { breaker::Outcome.Success } else { breaker::Outcome.Failure };
}

fn finish(h: shared::Hub&, outcome: breaker::Outcome) {
    var change = breaker::Change { .. };
    shared::with(h) {
        let real = if outcome == breaker::Outcome.Failure && own && !h.state.sent { breaker::Outcome.Void }
            else { outcome };
        if breaker::running(h.state, id) { shared::put_why(id, why); }
        change = breaker::end(h.state, h.ends, id, clock_ns(), real, value, error as! i32);
    };
    shared::tell(change);
    shared::wake_all(h);
}

thread_fn worker(attempt: i64, look: bool) {
    id = attempt;
    var h = shared::Hub { .. };
    let code = krb::krb5_init_context(ctx);
    if code != 0 { because("krb5.conf cannot be used"); finish(h, breaker::Outcome.Void); return; }
    finish(h, work(h, look));
    if secret.len > 0 { sys::wipe(secret[0], 4096); }
    krb::krb5_free_context(ctx);
}

// Waits for the attempt, so that a failed check in it ends it at once.
thread_fn guardian(attempt: i64, look: bool) {
    let known = thread_spawn_contained(worker, attempt, look);
    var message: u8[>..] = [];
    if thread_wait(known, message) { return; }
    log::begin("ERROR", "Kerberos attempt lost");
    log::text("error", message);
    log::end();
    id = attempt;
    because("the attempt was lost");
    var h = shared::Hub { .. };
    finish(h, breaker::Outcome.Failure);
}
