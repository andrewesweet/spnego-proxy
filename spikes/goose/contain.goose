// Point 3: what a failed run-time check costs the other connections.
//   contain MODE [WORKERS]
// bare     no containment: the process ends.
// leave    a contained worker, and nothing else: its sockets stay open and silent.
// unshare  each worker has a descriptor table of its own, so the kernel closes
//          what a lost worker had open.
// adopt    a new worker takes over the sockets, from a journal outside the worker.
import std;
import os;
import sys;
import relay;

thread_fn plain(listener: i32) {
    relay::start(listener);
    relay::run(listener);
}

thread_fn unshared(listener: i32) {
    // Everything above the listener is another worker's, and closed in this table only.
    sys::check(sys::close_range((listener + 1) as u32, 0xffffffff, sys::CLOSE_RANGE_UNSHARE) == 0, "close_range");
    relay::start(listener);
    relay::run(listener);
}

thread_fn adopting(listener: i32, journal: u64, again: bool) {
    let from = clock_ns();
    relay::journal = journal;
    if again {
        let kept, lost = relay::adopt();
        let took = (clock_ns() - from) / 1000;
        relay::start(listener);
        let served = (clock_ns() - from) / 1000;
        print("adopted ", kept, ", closed ", lost, ", in ", took, " us, all served once after ", served, " us");
    } else {
        relay::start(listener);
    }
    relay::run(listener);
}

// One for each worker. It holds no connection, and it only waits.
thread_fn guardian(mode: u8[..8], listener: i32) {
    let journal = if mode == "adopt" { relay::new_journal() } else { 0 };
    var again = false;
    loop {
        let id = if mode == "unshare" { thread_spawn_contained(unshared, listener) }
            else if mode == "adopt" { thread_spawn_contained(adopting, listener, journal, again) }
            else { thread_spawn_contained(plain, listener) };
        var why: u8[>..] = [];
        if thread_wait(id, why) { return; }
        print("worker lost: ", why);
        again = true;
    }
}

fn main() {
    let a = args();
    let mode = if a.len > 1 { a[1] } else { "adopt" };
    let workers, ok = parse_int(if a.len > 2 { a[2] } else { "4" });
    if !ok { exit(2); }
    sys::signal(sys::SIGPIPE, sys::SIG_IGN);
    let listener = sys::listen_loopback(0);
    print("port ", sys::local_port(listener));
    flush_stdout();
    if mode == "bare" { plain_main(listener); }
    var ids: i64[>..] = [];
    for i in workers { ids.push(thread_spawn(guardian, mode, listener)); }
    for id in ids { thread_wait(id); }
}

fn plain_main(listener: i32) {
    relay::start(listener);
    relay::run(listener);
}
