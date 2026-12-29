// Point 4: one contained worker for each connection, each with four arrays that
// grow, to see where the address space ends.
//   space WORKERS
import std;
import os;

struct Up { ok: bool }
struct Stop { now: bool }

thread_fn connection() {
    var a: u8[>..] = [];
    var b: u8[>..] = [];
    var c: u8[>..] = [];
    var d: u8[>..] = [];
    for i in 4096 { a.push(1); b.push(2); c.push(3); d.push(4); }
    qput(Up { a.len + b.len + c.len + d.len == 16384 });
    qget<Stop>();
}

fn main() {
    let a = args();
    let n, ok = parse_int(if a.len > 1 { a[1] } else { "4096" });
    if !ok { exit(2); }
    let start = clock_ns();
    var ids: i64[>..] = [];
    for i in n { ids.push(thread_spawn_contained(connection)); }
    for i in n { qget<Up>(); }
    let took = clock_ns() - start;
    var status: u8[>..] = [];
    read_file("/proc/self/status", status);
    each_split(status, '\n') { if starts_with(it, "VmSize") || starts_with(it, "VmRSS") { print(it); } };
    var maps: u8[>..] = [];
    read_file("/proc/self/maps", maps);
    var lines = 0;
    for ch in maps { if ch == '\n' { lines += 1; } }
    print(n, " workers at once, ", took / n / 1000, " us each to start, ", lines, " mappings");
    for i in n { qput(Stop { true }); }
    for id in ids { thread_wait(id); }
}
