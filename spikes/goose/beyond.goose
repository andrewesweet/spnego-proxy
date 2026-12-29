// What a contained worker does not contain.
//   beyond assert|bounds|data|native|exit|pointer
import std;
import os;
import sys;

struct Deep { v: i64[512] }

recursive fn down(n: i64) -> i64 {
    let d = Deep { [n; 512] };
    return down(n + 1) + d.v[n % 512];
}

thread_fn victim(how: u8[..8]) {
    if how == "assert" { assert(how.len == 0); }
    else if how == "bounds" { let xs = [1, 2, 3]; print(xs[how.len]); }
    else if how == "data" { var out: u8[>..] = []; loop { out.append("0123456789abcdef"); } }
    else if how == "native" { print(down(0)); }
    else if how == "pointer" { print(sys::peek_i32(16)); }
    else { exit(3); }
}

fn main() {
    let a = args();
    var why: u8[>..] = [];
    let ok = thread_wait(thread_spawn_contained(victim, a[1]), why);
    print("contained: ", ok, " ", why);
}
