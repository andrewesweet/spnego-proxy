// What the threads share. It lives outside every worker, behind one mutex that
// survives the loss of its owner. A worker copies a part in, works on its copy and
// copies it back, so a failed check leaves the old state.
import std;
import ffi;
import sys;
import config;
import blob;
import breaker;
import log;
namespace shared;

const MUTEX = 0;
const HUB = 64;
const MAX_LOOPS = 64;
const LOOKUPS = 64;
const VALUE = 4096;
// What the log gets about each of the last attempts.
const TEXT = 256;
const TEXTS = breaker::RING * TEXT;

// The things that are small and change often.
struct Hub {
    state:       breaker::State,
    ends:        breaker::Ends,
    tgt:         u64,           // krb5_creds of the login, owned here
    service:     u64,           // krb5_creds for the upstream proxy, owned here
    tokens:      i64,           // tokens made so far
    typed_len:   i64,           // of the password from the terminal, -1 for none
    marked_len:  i64,           // of the rejected password, -1 for none
    warned_at:   i64,           // last warning about it
    stop_at:     i64,           // the stop signal came, 0 before
    loops:       i64,
    loops_left:  i64,
    told:        i64,           // loops that know of the stop
    closed:      bool,          // the credentials are gone
    forced:      bool,          // the drain time was over before the work
    deaf:        bool,          // a loop has stopped to listen for want of a place
    retry_at:    i64,           // after a failed accept, 0 without one
    retry_after: i64,
    pressed:     i64,           // until then no limit for slow clients holds an answer back
    crowded:     i64,           // the same for clients that would soon be gone without it
    wake:        i32[MAX_LOOPS],
}

// A client that a loop has accepted for another one.
struct Guest { fd: i32, served: bool, from: sys::Addr, since: i64 }
const GUESTS = 32;

enum Stage { Free, Asked, Ready, Left }

// A name lookup. The thread that does it may outlive the request that asked. route
// has the addresses, and belongs to the place until the request takes it.
struct Lookup { stage: Stage, efd: i32, code: i32, route: blob::Blob }

extern "libc.so.6" {
    fn mutexattr_init(a: u8&) -> i32 = "pthread_mutexattr_init";
    fn mutexattr_setrobust(a: u8&, kind: i32) -> i32 = "pthread_mutexattr_setrobust";
    fn mutex_init(m: u64, a: u8&) -> i32 = "pthread_mutex_init";
    fn mutex_lock(m: u64) -> i32 = "pthread_mutex_lock";
    fn mutex_unlock(m: u64) -> i32 = "pthread_mutex_unlock";
    fn mutex_consistent(m: u64) -> i32 = "pthread_mutex_consistent";
    fn get_hub(to: Hub&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_hub(to: u64, from: const Hub&, n: u64) -> u64 = "memcpy";
    fn get_lookup(to: Lookup&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_lookup(to: u64, from: const Lookup&, n: u64) -> u64 = "memcpy";
    fn get_guest(to: Guest&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_guest(to: u64, from: const Guest&, n: u64) -> u64 = "memcpy";
}

let hub_size = size_of_hub();
let lookup_size = size_of_lookup();
fn size_of_hub() -> i64 { let one: Hub[>..] = [Hub { .. }]; return bytes_of(one).len; }
let guest_size = size_of_guest();
fn size_of_guest() -> i64 { let one: Guest[>..] = [Guest { .. }]; return bytes_of(one).len; }
fn size_of_lookup() -> i64 { let one: Lookup[>..] = [Lookup { .. }]; return bytes_of(one).len; }

// The address of the shared memory, set in main before any worker starts.
var base: u64 = 0;
// The number of the loop that this thread runs.
var me: i64 = 0;

fn value_at() -> u64 { base + (HUB + hub_size) as u64 }
fn typed_at() -> u64 { value_at() + VALUE }
fn why_at(id: i64) -> u64 { value_at() + (2 * VALUE + id % breaker::RING * TEXT) as u64 }
fn lookup_at(k: i64) -> u64 { value_at() + (2 * VALUE + TEXTS + k * lookup_size) as u64 }

// For each loop four numbers, and its guests.
fn loop_at(k: i64) -> u64 { lookup_at(LOOKUPS) + (k * (16 + GUESTS * guest_size)) as u64 }
fn guest_at(k: i64, g: i64) -> u64 { loop_at(k) + (16 + g * guest_size) as u64 }

fn create() {
    base = sys::shared_memory(HUB + hub_size + 2 * VALUE + TEXTS + LOOKUPS * lookup_size + MAX_LOOPS * (16 + GUESTS * guest_size));
    var attr: u8[16] = [0; 16];
    mutexattr_init(attr[0]);
    mutexattr_setrobust(attr[0], 1);
    sys::check(mutex_init(base, attr[0]) == 0, "pthread_mutex_init");
    var h = Hub { .. };
    h.typed_len = -1;
    h.marked_len = -1;
    put_hub(base + HUB, h, hub_size as u64);
}

fn lock() { if mutex_lock(base) == sys::EOWNERDEAD { mutex_consistent(base); } }
fn unlock() { mutex_unlock(base); }

fn load(h: Hub&) { get_hub(h, base + HUB, hub_size as u64); }
fn save(h: const Hub&) { put_hub(base + HUB, h, hub_size as u64); }

// Runs the block on the hub with the mutex held, and keeps what it changed.
fn with<F>(h: Hub&) {
    lock();
    load(h);
    F();
    save(h);
    unlock();
}

fn wake_all(h: const Hub&) { for k in h.loops { sys::wake(h.wake[k]); } }

// ---- the connections of each loop. All of these need the mutex.

// The worker that takes a loop over sets the first three anew from what it finds.
const SERVED = 0;       // its connections that have a place
const WAITING = 4;      // those that wait for one or are being refused
const TAKING = 8;       // the place for a client that it accepts now
const QUEUED = 12;      // its guests

fn number(k: i64, which: i64) -> i64 { sys::peek_i32(loop_at(k) + which as u64) }
fn set(k: i64, which: i64, n: i64) { sys::poke_i32(loop_at(k) + which as u64, n as! i32); }
fn change(k: i64, which: i64, by: i64) { set(k, which, number(k, which) + by); }

fn kind(served: bool) -> i64 { if served { SERVED } else { WAITING } }

// What a loop accepts now.
const NOBODY = 0;
const ONE_SERVED = 1;
const ONE_WAITING = 2;

// How many clients of all loops have a place, and how many wait for one.
fn places(h: const Hub&) -> i64, i64 {
    var served = 0;
    var waiting = 0;
    var guest = Guest { .. };
    for k in h.loops {
        served += number(k, SERVED);
        waiting += number(k, WAITING);
        let taking = number(k, TAKING);
        if taking == ONE_SERVED { served += 1; }
        if taking == ONE_WAITING { waiting += 1; }
        for g in number(k, QUEUED) {
            get_guest(guest, guest_at(k, g), guest_size as u64);
            if guest.served { served += 1; } else { waiting += 1; }
        }
    }
    return served, waiting;
}

fn clients(k: i64) -> i64 { number(k, SERVED) + number(k, WAITING) + number(k, QUEUED) }

// The loop that a new connection should go to. epoll wakes the same one of several sleeping
// loops each time, so without this one loop can get them all.
fn emptiest(h: const Hub&, me: i64) -> i64 {
    var best = me;
    var least = clients(me);
    for k in h.loops {
        let n = clients(k);
        if n < least { least = n; best = k; }
    }
    return best;
}

fn send_guest(h: const Hub&, k: i64, g: const Guest&) -> bool {
    let n = number(k, QUEUED);
    if n == GUESTS || h.stop_at != 0 { return false; }
    put_guest(guest_at(k, n), g, guest_size as u64);
    set(k, QUEUED, n + 1);
    return true;
}

fn take_guest(k: i64, g: Guest&) -> bool {
    let n = number(k, QUEUED);
    if n == 0 { return false; }
    get_guest(g, guest_at(k, n - 1), guest_size as u64);
    change(k, kind(g.served), 1);
    set(k, QUEUED, n - 1);
    return true;
}

// ---- the rejected password and the attempts. All but the tell functions need the mutex.

fn is_marked(h: const Hub&, value: const u8[:]) -> bool {
    if h.marked_len != value.len { return false; }
    var marked: u8[VALUE] = [0; VALUE];
    if value.len > 0 { sys::copy_in(marked[0], value_at(), value.len as u64); }
    let same = marked[..value.len] == value;
    sys::wipe(marked[0], VALUE);
    return same;
}

fn mark(h: Hub&, value: const u8[:]) {
    assert(value.len <= VALUE);
    if value.len > 0 { sys::copy_out(value_at(), value[0], value.len as u64); }
    h.marked_len = value.len;
}

// The password from the terminal is here only, and not in every thread.
fn keep_typed(value: const u8[:]) {
    var h = Hub { .. };
    with(h) {
        if value.len > 0 { sys::copy_out(typed_at(), value[0], value.len as u64); }
        h.typed_len = value.len;
    };
}

fn read_typed(out: u8[..VALUE]&) -> bool {
    out.clear();
    var h = Hub { .. };
    with(h) {
        if h.typed_len > 0 {
            out.push_n(0, h.typed_len);
            sys::copy_in(out[0], typed_at(), h.typed_len as u64);
        }
    };
    return h.typed_len > 0;
}

fn wipe_passwords(h: Hub&) {
    sys::wipe_at(value_at(), 2 * VALUE);
    h.typed_len = -1;
    h.marked_len = -1;
}

fn put_why(id: i64, text: const u8[:]) {
    let n = min(text.len, TEXT - 1);
    if n > 0 { sys::copy_out(why_at(id), text[0], n as u64); }
    sys::poke_u8(why_at(id) + n as u64, 0);
}

fn why(id: i64) -> u8[>..] { ffi::cstr(why_at(id)) }

fn shown(s: breaker::Shown) -> const u8[:] {
    match s { Closed => "closed", Open => "open", HalfOpen => "half-open" }
}

fn tell(c: breaker::Change) {
    if c.from == c.to { return; }
    log::begin("WARN", "circuit breaker state change");
    log::text("name", "spnego-token");
    log::text("from", shown(c.from));
    log::text("to", shown(c.to));
    log::end();
}

fn tell_rejected() {
    log::begin("WARN", "KDC rejected the configured password; refusing Kerberos logins until the password changes");
    log::text("password_source", if blob::len(config::v.password_file) > 0 { "password file" } else { "terminal input at start-up" });
    log::text("recheck_interval", "5m0s");
    log::end();
}

fn tell_resumed() { log::info("password changed; resuming Kerberos logins"); }

// ---- lookups

fn take_lookup(efd: i32) -> i64 {
    var l = Lookup { .. };
    lock();
    var free = -1;
    for k in LOOKUPS {
        get_lookup(l, lookup_at(k), lookup_size as u64);
        if l.stage == Stage.Free { free = k; break; }
    }
    if free >= 0 {
        l = Lookup { stage: Stage.Asked, efd: efd, .. };
        put_lookup(lookup_at(free), l, lookup_size as u64);
    }
    unlock();
    return free;
}

// Called by the thread that looked the name up.
fn finish_lookup(k: i64, code: i32, route: const blob::Blob&) {
    var l = Lookup { .. };
    var unread = route;
    lock();
    get_lookup(l, lookup_at(k), lookup_size as u64);
    if l.stage == Stage.Left {
        l.stage = Stage.Free;
        blob::drop(unread);
    } else {
        l.stage = Stage.Ready;
        l.code = code;
        l.route = route;
    }
    put_lookup(lookup_at(k), l, lookup_size as u64);
    let efd = if l.stage == Stage.Ready { l.efd } else { -1 };
    unlock();
    if efd >= 0 { sys::wake(efd); }
}

// True when the answer is there. The place is free afterwards.
fn read_lookup(k: i64, l: Lookup&) -> bool {
    lock();
    get_lookup(l, lookup_at(k), lookup_size as u64);
    let ready = l.stage == Stage.Ready;
    if ready { sys::poke_u8(lookup_at(k), 0); }
    unlock();
    return ready;
}

fn leave_lookup(k: i64) {
    var l = Lookup { .. };
    lock();
    get_lookup(l, lookup_at(k), lookup_size as u64);
    if l.stage == Stage.Ready { blob::drop(l.route); l.stage = Stage.Free; } else { l.stage = Stage.Left; }
    put_lookup(lookup_at(k), l, lookup_size as u64);
    unlock();
}
