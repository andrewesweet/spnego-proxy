// One event loop: it takes clients from the listener, and it resumes the coroutine
// of a connection for each event, clock or message that concerns it.
import std;
import os;
import sys;
import net;
import blob;
import conn;
import client;
import pipe;
import tunnel;
import dial;
import serve;
import shared;
import config;
import ticket;
import log;
namespace events;

const EVENTS = 128;
const LISTENER = 0xffffffffffffffff;
const WAKE = 0xfffffffffffffffe;
const FIRST_RETRY = 5 * 1000000;

struct Timer { at: i64, slot: i64 }

extern "libc.so.6" {
    fn get_frame(to: serve::session&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_frame(to: u64, from: const serve::session&, n: u64) -> u64 = "memcpy";
    fn get_tunnel(to: tunnel::run&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_tunnel(to: u64, from: const tunnel::run&, n: u64) -> u64 = "memcpy";
}

let frame_size = size_of_frame();
fn size_of_frame() -> i64 { let one: serve::session[>..] = [serve::session {}]; return bytes_of(one).len; }

let tunnel_size = size_of_tunnel();
fn size_of_tunnel() -> i64 { let one: tunnel::run[>..] = [tunnel::run {}]; return bytes_of(one).len; }

var frame = serve::session {};
var tunnel_frame = tunnel::run {};
var hub = shared::Hub { .. };
var timers:    Timer[>..<] = [];
var free:      i64[>..<]   = [];
var sleepers:  i64[>..<]   = [];
var ready:     i64[>..<]   = [];
var batch:     i64[>..<]   = [];
var listener:  i32         = -1;
var listening: bool        = false;
var relisten:  i64         = 0;
var live:      i64         = 0;

// ---- timers, a heap with the next one at 0

fn sift_up(from: i64) {
    var i = from;
    while i > 0 && timers[i].at < timers[(i - 1) / 2].at {
        let t = timers[i];
        timers[i] = timers[(i - 1) / 2];
        timers[(i - 1) / 2] = t;
        i = (i - 1) / 2;
    }
}

fn pop_timer() -> Timer {
    let first = timers[0];
    let last = timers.pop();
    if timers.len == 0 { return first; }
    timers[0] = last;
    var i = 0;
    loop {
        var k = 2 * i + 1;
        if k >= timers.len { break; }
        if k + 1 < timers.len && timers[k + 1].at < timers[k].at { k += 1; }
        if timers[i].at <= timers[k].at { break; }
        let t = timers[i];
        timers[i] = timers[k];
        timers[k] = t;
        i = k;
    }
    return first;
}

// A connection has one timer that counts. It is moved only to an earlier moment,
// and one that comes too early is set again when it goes off.
fn arm(k: i64) {
    if conn::cur.limit == 0 || (conn::cur.armed != 0 && conn::cur.armed <= conn::cur.limit) { return; }
    conn::cur.armed = conn::cur.limit;
    timers.push(Timer { at: conn::cur.limit, slot: k });
    sift_up(timers.len - 1);
}

// ---- connections

fn run_marker(k: i64) {
    conn::header.running = k as! i32;
    conn::header.hot[conn::CLIENT] = conn::cur.client.fd;
    conn::header.hot[conn::SERVER] = conn::cur.server.fd;
    for t in conn::TRIES { conn::header.hot[conn::FIRST_TRY + t] = conn::cur.tries[t].fd; }
    conn::save_header();
}

fn rest_marker() {
    conn::header.running = -1;
    conn::save_header();
}

const LOOK = conn::SECOND;
const LOOKS = 6;

// Whether this client gives its place back soon after its answer.
fn ends_soon() -> bool {
    return conn::cur.close || conn::cur.client.ended || conn::cur.client.leaving
        || (config::v.read > 0 && config::v.read <= conn::PLACE_WAIT / 2);
}

// Whether the limit on what waits in the kernel for the client has just ended. The client
// may read only after something that this connection does not show, such as an answer on
// another one, whose server first wants to be rid of the answer here. So the limit also
// ends when the client has acknowledged nothing for some looks. After the stop signal only
// what the kernel has can still reach a client that is slower than the drain.
fn relents() -> bool {
    if !conn::cur.client.sparing || conn::cur.client.writable || conn::cur.client.gone {
        conn::cur.watch.next = 0;
        return false;
    }
    if client::stop_at > 0 || hub.pressed > net::now || (hub.crowded > net::now && ends_soon()) {
        net::ease(conn::cur.client);
        return true;
    }
    if net::relent(conn::cur.client) { return true; }
    if conn::cur.watch.next == 0 {
        conn::cur.watch = conn::Watch { next: net::now + LOOK, taken: -1, looks: 0 };
    } else if net::now >= conn::cur.watch.next {
        let taken = conn::cur.client.passed - sys::unacknowledged(conn::cur.client.fd);
        conn::cur.watch.looks = if taken == conn::cur.watch.taken { (conn::cur.watch.looks + 1) as! u8 } else { 0 };
        conn::cur.watch.taken = taken;
        conn::cur.watch.next = net::now + LOOK;
        if conn::cur.watch.looks == LOOKS { net::ease(conn::cur.client); return true; }
    }
    conn::cur.limit = conn::earlier(conn::cur.limit, conn::cur.watch.next);
    return false;
}

// Runs the connection in cur as far as it goes now.
fn step(k: i64) {
    run_marker(k);
    net::now = clock_ns();
    conn::cur.sleep = conn::Sleep.No;
    conn::cur.limit = 0;
    conn::cur.again = false;
    net::flush(conn::cur.client);
    net::flush(conn::cur.server);
    let more = if conn::desk > 0 { go_on(k) } else { tunnel_on(k) };
    if more && relents() {
        conn::cur.again = true;
        conn::cur.quick = true;
        net::keep_still(conn::cur.server, false);
        net::make_wide(conn::cur.server);
    }
    if conn::pressed > 0 || conn::crowded > 0 { press(); }
    if !more { bury(k); }
    if more { follow_up(k); }
    conn::store(k);
    rest_marker();
}

// Tells all loops of a clock that is half over.
fn press() {
    let pressed = conn::pressed;
    let crowded = conn::crowded;
    conn::pressed = 0;
    conn::crowded = 0;
    if hub.pressed >= pressed && hub.crowded >= crowded { return; }
    shared::with(hub) {
        hub.pressed = max(hub.pressed, pressed);
        hub.crowded = max(hub.crowded, crowded);
    };
    shared::wake_all(hub);
}

// The session of a client, or false when it is over. One that ends with a tunnel gives its
// desk back, and the tunnel goes on with a frame of its own.
fn go_on(k: i64) -> bool {
    get_frame(frame, conn::frame_at(k), frame_size as u64);
    if resume(frame) { put_frame(conn::frame_at(k), frame, frame_size as u64); return true; }
    if conn::cur.mode != conn::Mode.Tunnel { return false; }
    tunnel_frame = tunnel::run {};
    let more = resume(tunnel_frame);
    conn::leave_desk(k);
    if more { put_tunnel(conn::frame_at(k), tunnel_frame, tunnel_size as u64); }
    return more;
}

fn tunnel_on(k: i64) -> bool {
    get_tunnel(tunnel_frame, conn::frame_at(k), tunnel_size as u64);
    let more = resume(tunnel_frame);
    if more { put_tunnel(conn::frame_at(k), tunnel_frame, tunnel_size as u64); }
    return more;
}

fn follow_up(k: i64) {
    arm(k);
    if conn::cur.again { ready.push(k); }
    if conn::cur.sleep != conn::Sleep.No && !conn::cur.listed {
        conn::cur.listed = true;
        sleepers.push(k);
    }
}

fn bury(k: i64) {
    dial::forget();
    conn::drop_tries();
    pipe::give(conn::cur.flows[0]);
    pipe::give(conn::cur.flows[1]);
    conn::close_server();
    conn::close_client();
    blob::drop(conn::cur.host);
    conn::leave_desk(k);
    release(conn::cur.place);
    conn::cur.place = conn::Place.None;
    free.push(k);
    live -= 1;
}

fn release(place: conn::Place) {
    var wanted = false;
    shared::with(hub) {
        shared::change(shared::me, shared::kind(place == conn::Place.Served), -1);
        wanted = is_wanted();
    };
    if wanted { shared::wake_all(hub); }
}

// Whether somebody may wait for the place that is free now. Needs the mutex.
fn is_wanted() -> bool {
    let _, waiting = shared::places(hub);
    let wanted = waiting > 0 || hub.deaf;
    hub.deaf = false;
    return wanted;
}

// An event names a slot and one registration in it. An old one finds nobody.
fn dispatch(tag: u64, events: u32) {
    let k = (tag >> 32) as i64;
    if k >= conn::header.top { return; }
    conn::load(k);
    if conn::cur.place == conn::Place.None { return; }
    if tag == conn::cur.tags[conn::CLIENT] { net::mark(conn::cur.client, events); }
    else if tag == conn::cur.tags[conn::SERVER] { net::mark(conn::cur.server, events); }
    else {
        let t = find_index(conn::cur.tries) { it.tag == tag && it.fd >= 0 };
        if t < 0 { return; }
        conn::cur.tries[t].events = events;
    }
    step(k);
}

fn visit(k: i64) {
    conn::load(k);
    if conn::cur.place != conn::Place.None { step(k); }
}

// ---- the listener

enum Room { Served, Waiting, Full, Later }

fn reserve() -> Room {
    var room = Room.Full;
    shared::with(hub) {
        let served, waiting = shared::places(hub);
        if hub.retry_at > net::now { room = Room.Later; relisten = hub.retry_at; }
        else if config::v.max_conns <= 0 || served < config::v.max_conns { room = Room.Served; }
        else if waiting < conn::QUEUE { room = Room.Waiting; }
        else { hub.deaf = true; }
        shared::set(shared::me, shared::TAKING, match room {
            Served => shared::ONE_SERVED, Waiting => shared::ONE_WAITING, _ => shared::NOBODY,
        });
    };
    return room;
}

fn listen(on: bool) {
    if on == listening { return; }
    listening = on;
    relisten = if on { 0 } else { relisten };
    var ev = sys::EpollEvent { events: sys::EPOLLIN | sys::EPOLLEXCLUSIVE, data: LISTENER };
    sys::check(sys::epoll_ctl(conn::header.epoll, if on { sys::EPOLL_CTL_ADD } else { sys::EPOLL_CTL_DEL }, listener, ev) == 0,
               "epoll_ctl listener");
}

fn accept_one() -> bool {
    if free.len == 0 && conn::header.top >= conn::header.slots { listen(false); relisten = net::now + conn::SECOND; return false; }
    let room = reserve();
    if room == Room.Full || room == Room.Later { listen(false); return false; }
    var from = sys::Addr { .. };
    from.len = 28;
    let fd = sys::accept4(listener, from.b[0], from.len, sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC);
    if fd < 0 { refused(sys::errno(), room); return false; }
    hold_fresh(fd);
    if !pass_on(fd, from, room) { welcome(fd, from, if room == Room.Served { conn::Place.Served } else { conn::Place.Waiting }, net::now); }
    return true;
}

// Notes a client that no slot has yet, so that a lost worker does not leave it open.
fn hold_fresh(fd: i32) {
    conn::header.fresh = fd;
    conn::save_header();
}

// Counts a new client for the loop that should have it. False if that is this one.
fn pass_on(fd: i32, from: const sys::Addr&, room: Room) -> bool {
    var host = shared::me;
    let guest = shared::Guest { fd: fd, served: room == Room.Served, from: from, since: net::now };
    shared::with(hub) {
        host = shared::emptiest(hub, shared::me);
        // The queue owns the client before the other loop can see it.
        if host != shared::me { hold_fresh(-1); }
        if host != shared::me && !shared::send_guest(hub, host, guest) { host = shared::me; hold_fresh(fd); }
        if host == shared::me { shared::change(host, shared::kind(guest.served), 1); }
        shared::set(shared::me, shared::TAKING, shared::NOBODY);
    };
    if host != shared::me { sys::wake(hub.wake[host]); }
    return host != shared::me;
}

// Nobody was there, or the process has no descriptor left.
fn refused(e: i32, room: Room) {
    var wanted = false;
    shared::with(hub) {
        shared::set(shared::me, shared::TAKING, shared::NOBODY);
        wanted = is_wanted();
    };
    if wanted { shared::wake_all(hub); }
    if e == sys::EAGAIN || e == sys::EINTR || e == sys::ECONNABORTED || e == sys::EINVAL { return; }
    var wait = 0;
    shared::with(hub) {
        if hub.retry_at <= net::now {
            hub.retry_after = if hub.retry_after == 0 { FIRST_RETRY } else { min(hub.retry_after * 2, conn::SECOND) };
            hub.retry_at = net::now + hub.retry_after;
            wait = hub.retry_after;
        }
        relisten = hub.retry_at;
    };
    listen(false);
    if wait == 0 { return; }
    log::begin("ERROR", "accept error");
    log::text("error", sys::error_text(e));
    log::text("retry_in", config::duration(wait));
    log::end();
}

fn welcome(fd: i32, from: const sys::Addr&, place: conn::Place, since: i64) {
    // Nothing that this client sends after the signal is served.
    client::stop_at = hub.stop_at;
    if hub.retry_after != 0 { shared::with(hub) { hub.retry_after = 0; hub.retry_at = 0; }; }
    let k = if free.len > 0 { free.pop() } else { conn::header.top as i64 };
    conn::load(k);
    let seq = conn::cur.seq;
    conn::cur = conn::fresh();
    conn::cur.seq = seq;
    conn::cur.client = net::over(fd);
    conn::cur.client.sparing = true;
    conn::cur.from = from;
    conn::cur.place = place;
    conn::cur.since = since;
    live += 1;
    conn::header.top = max(conn::header.top, (k + 1) as! i32);
    // Whoever takes over after a failure finds the client in the marker or in the slot.
    conn::header.fresh = -1;
    run_marker(k);
    conn::store(k);
    conn::cur.tags[conn::CLIENT] = conn::watch(conn::CLIENT, fd, sys::EPOLL_CTL_ADD);
    conn::take_desk(k);
    let start = serve::session {};
    put_frame(conn::frame_at(k), start, frame_size as u64);
    step(k);
}

// ---- messages from other threads

var stopping: bool = false;
var pressed:  i64  = 0;     // as far as this loop has heard
var crowded:  i64  = 0;

// Ends the limits that hold an answer back now. Later ones end in relents().
fn ease_all() {
    for k in conn::header.top {
        conn::load(k);
        if conn::cur.place != conn::Place.None && conn::cur.client.sparing && !conn::cur.client.writable { step(k); }
    }
}

fn woken() {
    var n: u8[8] = [0; 8];
    sys::read(conn::wake_fd, n[0], 8);
    loop {
        var guest = shared::Guest { .. };
        var came = false;
        // One at a time, so that the loss of this worker costs only one.
        shared::with(hub) {
            came = shared::take_guest(shared::me, guest);
            if came { hold_fresh(guest.fd); }
        };
        if !came { break; }
        welcome(guest.fd, guest.from, if guest.served { conn::Place.Served } else { conn::Place.Waiting }, guest.since);
    }
    batch.clear();
    if hub.stop_at != 0 && !stopping {
        stopping = true;
        client::stop_at = hub.stop_at;
        if !conn::header.told { shared::with(hub) { hub.told += 1; }; }
        conn::header.told = true;
        conn::save_header();
        listen(false);
        for k in conn::header.top { batch.push(k); }
    } else {
        for k in sleepers { batch.push(k); }
        if hub.stop_at == 0 { listen(true); }
    }
    sleepers.clear();
    for k in batch {
        conn::load(k);
        conn::cur.listed = false;
        if conn::cur.place != conn::Place.None { step(k); }
    }
    let news = (hub.pressed > pressed && pressed <= net::now) || (hub.crowded > crowded && crowded <= net::now);
    pressed = hub.pressed;
    crowded = hub.crowded;
    if news { ease_all(); }
}

fn run_ready() {
    if ready.len == 0 { return; }
    batch.clear();
    for k in ready { batch.push(k); }
    ready.clear();
    for k in batch { visit(k); }
}

fn run_timers() {
    let now = clock_ns();
    while timers.len > 0 && timers[0].at <= now {
        let t = pop_timer();
        conn::load(t.slot);
        if conn::cur.place == conn::Place.None || conn::cur.armed != t.at { continue; }
        conn::cur.armed = 0;
        if conn::cur.limit != 0 && conn::cur.limit <= now { step(t.slot); continue; }
        arm(t.slot);
        conn::store(t.slot);
    }
    if relisten != 0 && relisten <= now && client::stop_at == 0 { relisten = 0; listen(true); }
}

// Milliseconds until the next clock, rounded up. -1 for none.
fn patience() -> i32 {
    if ready.len > 0 { return 0; }
    var next = if timers.len > 0 { timers[0].at } else { 0 };
    next = conn::earlier(next, relisten);
    if client::stop_at > 0 { next = conn::earlier(next, client::stop_at + config::v.drain); }
    if next == 0 { return -1; }
    return clamp((next - clock_ns() + 999999) / 1000000, 0, 1000000) as! i32;
}

// The end of the running connection at D (TUNNEL-17).
fn end_now() {
    net::flush(conn::cur.client);
    net::flush(conn::cur.server);
    if conn::cur.mode == conn::Mode.Tunnel { tunnel::finish(conn::Reason.Shutdown); }
    tunnel::count_bytes();
    // A reset is the only sign that a tunnel or an answer was cut.
    if conn::cur.mode == conn::Mode.Tunnel || conn::cur.mode == conn::Mode.Cut { conn::reset_client(); conn::reset_server(); }
    else if conn::cur.started && !conn::cur.client.shut { conn::reset_client(); }
    tunnel::log_end();
}

fn end_all() {
    for k in conn::header.top {
        conn::load(k);
        if conn::cur.place == conn::Place.None { continue; }
        run_marker(k);
        end_now();
        bury(k);
        conn::store(k);
        rest_marker();
    }
}

// ---- the start, also after a lost worker

// The epoll instance of the lost worker stays, because the process may have no
// descriptor left for another one.
fn unregister(fd: i32) {
    var none = sys::EpollEvent { 0, 0 };
    sys::epoll_ctl(conn::header.epoll, sys::EPOLL_CTL_DEL, fd, none);
}

fn register(side: i64, fd: i32) -> u64 {
    unregister(fd);
    return conn::watch(side, fd, sys::EPOLL_CTL_ADD);
}

fn watch_again(k: i64) {
    run_marker(k);
    if conn::cur.client.fd >= 0 {
        conn::cur.client.readable = true;
        conn::cur.client.writable = true;
        conn::cur.tags[conn::CLIENT] = register(conn::CLIENT, conn::cur.client.fd);
    }
    if conn::cur.server.fd >= 0 {
        conn::cur.server.readable = true;
        conn::cur.server.writable = true;
        conn::cur.tags[conn::SERVER] = register(conn::SERVER, conn::cur.server.fd);
    }
    for t in conn::TRIES {
        if conn::cur.tries[t].fd < 0 { continue; }
        conn::cur.tries[t].tag = register(conn::FIRST_TRY + t, conn::cur.tries[t].fd);
    }
    rest_marker();
}

// The lost worker may have left the counts of this loop between two states, or a client in a
// queue without a wake-up.
fn count_anew(served: i64) {
    shared::with(hub) {
        shared::set(shared::me, shared::SERVED, served);
        shared::set(shared::me, shared::WAITING, live - served);
        shared::set(shared::me, shared::TAKING, shared::NOBODY);
        hub.deaf = false;
    };
    shared::wake_all(hub);
}

// Goes on with the connections of a worker that was lost, all but the running one.
fn adopt() -> i64 {
    let lost = conn::header.running as i64;
    let again = conn::header.epoll >= 0;
    if !again { conn::header.epoll = sys::epoll_create1(sys::SOCK_CLOEXEC); }
    sys::check(conn::header.epoll >= 0, "epoll_create1");
    if lost >= 0 {
        for fd in conn::header.hot { if fd >= 0 { sys::close_with_reset(fd); } }
        conn::load(lost);
        let seq = conn::cur.seq;
        conn::cur = conn::fresh();
        conn::cur.seq = seq + 1024;
        conn::store(lost);
        conn::seat(lost, 0);
    }
    if conn::header.fresh >= 0 { sys::close_with_reset(conn::header.fresh); }
    conn::header.fresh = -1;
    rest_marker();
    var used:  bool[conn::PIPES] = [false; conn::PIPES];
    var taken: i64[>..]          = [];
    var served = 0;
    for k in conn::header.top {
        conn::load(k);
        if conn::desk > 0 { taken.push(conn::desk); conn::desk_top = max(conn::desk_top, conn::desk); }
        if conn::cur.place == conn::Place.None { free.push(k); continue; }
        live += 1;
        if conn::cur.place == conn::Place.Served { served += 1; }
        for f in conn::cur.flows { if f.pipe >= 0 { used[f.pipe] = true; } }
        conn::cur.listed = false;
        conn::cur.armed = 0;
        watch_again(k);
        ready.push(k);
        conn::store(k);
    }
    for d in conn::desk_top { if position(taken, d + 1) < 0 { conn::desks.push(d + 1); } }
    for p in conn::PIPES { if !used[p] && conn::header.pipes[p].r >= 0 { pipe::renew(p); pipe::put_back(p); } }
    if again { count_anew(served); }
    return lost;
}

fn begin(from: i32, memory: u64, wake: i32) {
    listener = from;
    conn::memory = memory;
    net::make_room();
    conn::wake_fd = wake;
    assert(frame_size <= conn::ROOM && tunnel_size <= conn::NOOK);
    conn::get_header(conn::header, memory, conn::header_size as u64);
    ticket::create();
    shared::with(hub) {};
    shared::me = find_index(hub.wake[..hub.loops]) { it == wake };
    adopt();
    unregister(wake);
    unregister(from);
    var ev = sys::EpollEvent { events: sys::EPOLLIN, data: WAKE };
    sys::check(sys::epoll_ctl(conn::header.epoll, sys::EPOLL_CTL_ADD, wake, ev) == 0, "epoll_ctl wake");
    net::now = clock_ns();
    shared::with(hub) {};
    if hub.stop_at == 0 { listen(true); }
    // A message to the lost worker may have been read and not acted upon.
    sys::wake(wake);
}

thread_fn worker(from: i32, memory: u64, wake: i32) {
    begin(from, memory, wake);
    var evs: sys::EpollEvent[EVENTS] = [sys::EpollEvent { 0, 0 }; EVENTS];
    loop {
        let n = sys::epoll_wait(conn::header.epoll, evs[0], EVENTS, patience());
        net::turn = (net::turn + 1) & 0x3fffffff;
        net::now = clock_ns();
        for i in n {
            let tag = evs[i].data;
            if tag == LISTENER { accept_one(); }
            else if tag == WAKE { woken(); }
            else { dispatch(tag, evs[i].events); }
        }
        run_timers();
        run_ready();
        if !stopping { continue; }
        if live > 0 && clock_ns() >= client::stop_at + config::v.drain {
            shared::with(hub) { hub.forced = true; };
            end_all();
        }
        if live == 0 { break; }
    }
    ticket::destroy();
    shared::with(hub) { hub.loops_left -= 1; };
}

// Holds no connection and only waits, so that a failed check in the loop costs
// one connection and not the process.
thread_fn guardian(from: i32, memory: u64, wake: i32) {
    loop {
        let id = thread_spawn_contained(worker, from, memory, wake);
        var why: u8[>..] = [];
        if thread_wait(id, why) { return; }
        log::begin("ERROR", "event loop lost and started again");
        log::text("error", why);
        log::end();
        sleep_ms(1);
    }
}
