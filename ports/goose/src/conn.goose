// One client connection with all that belongs to it. A step of a loop works on a
// copy, cur, and stores it when the step is over. What a failed check interrupts is
// therefore lost with its own connection only, and the others stand as they were.
import std;
import sys;
import net;
import blob;
import http;
import answer;
import breaker;
namespace conn;

// What the peer may see of the clocks and limits that no flag sets. The README names them.
const SECOND = 1000000000;
const DRAIN = 5 * SECOND;           // F
const PLACE_WAIT = 3 * SECOND;      // W
const QUEUE = 64;                   // Q

const TRIES = 4;
const CLIENT = 0;
const SERVER = 1;
const FIRST_TRY = 2;

enum Place { None, Waiting, Served }

// What a sleeping connection waits for besides its sockets and its clock.
enum Sleep { No, Place, Attempt, Lookup }

enum Stage { Head, Body, Done }

enum Mode { Plain, Refusal, Tunnel, Cut, Ended }

struct Try { fd: i32, tag: u64, events: u32 }

// One direction of a tunnel, or the content of a message. pipe is an index, -1 while no
// byte waits in one. bulk is true while so much comes that a splice costs less than a
// copy. For content, small is true after a small piece, and slow once there was no room.
struct Flow { pipe: i64, held: i64, since: i64, seen: i64, ended: bool, bulk: bool, small: bool, slow: bool }

// What a client that has no room has taken so far.
struct Watch {
    next:  i64,                 // the time of the next look, 0 while the client has room
    taken: i64,                 // at the last look
    looks: i32,                 // that found no more
}

struct Conn {
    client: net::Sock,
    server: net::Sock,
    tags:   u64[2],             // what epoll reports for them
    tries:  Try[TRIES],
    seq:    u64,
    from:   sys::Addr,
    place:  Place,
    since:  i64,                // when it was taken from the listen queue
    limit:  i64,                // the next moment that matters, 0 for none
    armed:  i64,
    sleep:  Sleep,
    listed: bool,
    again:  bool,               // more to do without a new event
    mode:   Mode,
    watch:  Watch,

    inbox: blob::Blob,          // from the client, not yet used
    back:  blob::Blob,          // from the server, not yet used
    scan:  http::Scan,
    seen:  i64,                 // bytes of the head that were looked at

    // The request.
    method:  http::Method,
    name:    u8[..24],          // the method as written, for the log
    minor:   u8,
    close:   bool,              // the client connection ends after this exchange
    expects: bool,
    told:    bool,              // by a 100 that it may send the content
    direct:  bool,
    host:    blob::Blob,        // the target, in small letters and without brackets
    port:    i64,
    head:    blob::Blob,        // what goes to the server, without a token
    started: bool,              // a byte of an answer has gone to the client
    code:    i64,               // of the answer that the server gave

    // The upload.
    up:       http::Framing,
    up_left:  i64,
    up_parts: http::Chunks,
    up_done:  bool,
    up_stop:  bool,
    up_begun: bool,             // the client has sent a part of the content

    // The download.
    stage:        Stage,
    down:         http::Framing,
    down_left:    i64,
    down_parts:   http::Chunks,
    down_to:      http::Framing, // the framing towards the client
    down_since:   i64,           // the last byte of the answer, or when the wait for it began
    busy:         bool, // at the last look, something else than the answer was under way
    server_close: bool,
    quick:        bool,          // the client has shown that it takes large answers quickly
    taken:        i64,           // what it had taken at the moment paced
    paced:        i64,
    dry:          i64,           // since when the server has sent nothing that the client could take
    pauses:       i64,           // of the server, long enough for a far one

    // The connection to the server.
    peer:    blob::Blob,        // the host that it leads to, empty for the upstream proxy
    known:   bool,              // the upstream proxy has authenticated it
    route:   blob::Blob,        // addresses to dial
    next:    i64,               // of these, the next one
    lookup:  i64,
    dialled: i64,               // when the dial began
    setup:   i64,               // when the setup of the tunnel must be over, 0 for never

    // The ticket.
    attempt: i64,
    waited:  bool,              // this request was in an attempt
    serial:  i64,               // of the ticket that made its token
    retry:   i64,               // seconds for Retry-After

    // The tunnel. 0 leads to the server, 1 to the client.
    flows:      Flow[2],
    marks:      i64[2],         // what had been passed on before the tunnel
    idle:       i64,
    reason:     u8[..16],       // why it is over, empty before that and after the log line
    up_total:   i64,
    down_total: i64,
}

var cur = Conn { .. };

fn fresh() -> Conn {
    Conn {
        client: net::none(), server: net::none(), tries: [Try { fd: -1, .. }; TRIES], lookup: -1,
        flows:  [Flow { pipe: -1, .. }; 2], ..
    }
}

// ---- the memory of a loop. It outlives the worker that runs the loop.

struct Header {
    epoll:      i32,
    running:    i32,            // the slot of the running step, -1 between steps
    top:        i32,            // slots that were ever used
    slots:      i32,
    told:       bool,           // the loop knows of the stop
    hot:        i32[2 + TRIES], // the descriptors of the running connection
    pipes_room: i32,            // how many it may open
    pipe_size:  i32,
    pipes:      Pipe[PIPES],
}
struct Pipe { r: i32, w: i32 }

// What a loop may open at most. Each one is opened when bytes want it.
const PIPES = 32;
const HEADER = 512;
const ROOM = 352;

extern "libc.so.6" {
    fn get_conn(to: Conn&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_conn(to: u64, from: const Conn&, n: u64) -> u64 = "memcpy";
    fn get_header(to: Header&, from: u64, n: u64) -> u64 = "memcpy";
    fn put_header(to: u64, from: const Header&, n: u64) -> u64 = "memcpy";
}

let conn_size = size_of_conn();
let header_size = size_of_header();
fn size_of_conn() -> i64 { let one: Conn[>..] = [Conn { .. }]; return bytes_of(one).len; }
fn size_of_header() -> i64 { let one: Header[>..] = [Header { .. }]; return bytes_of(one).len; }

var memory:  u64 = 0;
var wake_fd: i32 = -1;
var header = Header { .. };

fn stride() -> i64 { (conn_size + ROOM + 15) / 16 * 16 }
fn new_memory(slots: i64, pipes: i64, pipe_size: i64) -> u64 {
    assert(header_size <= HEADER);
    let p = sys::shared_memory(HEADER + slots * stride());
    let h = Header { epoll: -1, running: -1, top: 0, slots: slots as! i32, told: false, hot: [-1; 2 + TRIES],
                       pipes_room: pipes as! i32, pipe_size: pipe_size as! i32, pipes: [Pipe { -1, -1 }; PIPES] };
    put_header(p, h, header_size as u64);
    return p;
}
fn save_header() { put_header(memory, header, header_size as u64); }
fn slot_at(k: i64) -> u64 { memory + (HEADER + k * stride()) as u64 }
fn frame_at(k: i64) -> u64 { slot_at(k) + conn_size as u64 }

// ---- descriptors. Each one is noted before the step can fail with it.

fn note(side: i64, fd: i32) {
    header.hot[side] = fd;
    save_header();
}

fn watch(side: i64, fd: i32, op: i32) -> u64 {
    cur.seq = (cur.seq + 1) & 0xffffff;
    let tag = (header.running as! u64) << 32 | cur.seq << 8 | side as! u64;
    var ev = sys::EpollEvent {
        events: sys::EPOLLIN | sys::EPOLLOUT | sys::EPOLLRDHUP | sys::EPOLLPRI | sys::EPOLLET, data: tag,
    };
    sys::check(sys::epoll_ctl(header.epoll, op, fd, ev) == 0, "epoll_ctl");
    return tag;
}

fn close_server() {
    note(SERVER, -1);
    net::close(cur.server);
    blob::drop(cur.back);
    cur.known = false;
}

fn reset_server() {
    note(SERVER, -1);
    net::reset(cur.server);
    blob::drop(cur.back);
}

fn close_client() { note(CLIENT, -1); net::close(cur.client); }
fn reset_client() { note(CLIENT, -1); net::reset(cur.client); }

fn drop_tries() {
    for k in TRIES {
        if cur.tries[k].fd >= 0 {
            note(FIRST_TRY + k, -1);
            sys::close(cur.tries[k].fd);
            cur.tries[k].fd = -1;
        }
    }
}

// The next step runs at the earlier of the two moments. 0 is never.
fn earlier(a: i64, b: i64) -> i64 { if a == 0 { b } else if b == 0 { a } else { min(a, b) } }

// The client has aborted. One that only ended its sending has not.
fn client_gone() -> bool { cur.client.gone || cur.client.aborted || cur.client.fd < 0 }

fn host() -> u8[>..] { blob::text(cur.host) }

fn address() -> u8[..64] { sys::text(cur.from) }
