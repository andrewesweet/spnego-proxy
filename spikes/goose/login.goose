// Point 2: a login with a password and Negotiate tokens, in workers of their own,
// while an epoll loop goes on.
//   login PRINCIPAL SPN PASSWORD_FILE [TOKENS]
import std;
import os;
import base64;
import sys;
import krb;

struct Reply { code: i32, ends: i64, cache: u8[..64], text: u8[..256], token: u8[..8192] }
struct Speed { tokens: i64, ns: i64, failed: bool }
struct Who { principal: u8[..256], spn: u8[..256], password: u8[..256] }

fn wake(fd: i32) {
    let one: u8[8] = [1, 0, 0, 0, 0, 0, 0, 0];
    sys::write(fd, one[0], 8);
}

thread_fn login_worker(who: Who, efd: i32) {
    var cache: u8[>..] = [];
    var why:   u8[>..] = [];
    var token: u8[>..] = [];
    let code, ends = krb::login(who.principal, who.password, cache, why);
    if code == 0 {
        var cred: u64 = 0;
        var name: u64 = 0;
        why.append(krb::acquire(cache, cred));
        if why.len == 0 { why.append(krb::target(who.spn, name)); }
        if why.len == 0 { why.append(krb::token(cred, name, token)); }
    }
    qput(Reply { code: code, ends: ends, cache: cache[..], text: why[..min(why.len, 256)], token: token[..] });
    wake(efd);
}

// Another thread takes the ticket from the cache by its name.
thread_fn token_worker(cache: u8[..64], spn: u8[..256], n: i64) {
    var cred: u64 = 0;
    var name: u64 = 0;
    var bad = krb::acquire(cache, cred).len > 0 || krb::target(spn, name).len > 0;
    let start = clock_ns();
    for i in n {
        var token: u8[>..] = [];
        if krb::token(cred, name, token).len > 0 || token.len < 100 { bad = true; }
    }
    qput(Speed { tokens: n, ns: clock_ns() - start, failed: bad });
}

fn main() {
    let a = args();
    if a.len < 4 { print("usage: login PRINCIPAL SPN PASSWORD_FILE [TOKENS]"); exit(2); }
    var password: u8[>..] = [];
    if !read_file(a[3], password) { print("cannot read the password file"); exit(2); }
    let who = Who { principal: a[1], spn: a[2], password: trim(password) };

    let ep = sys::epoll_create1(0);
    let efd = sys::eventfd(0, sys::SOCK_NONBLOCK);
    var ev = sys::EpollEvent { events: sys::EPOLLIN, data: 1 };
    sys::check(sys::epoll_ctl(ep, sys::EPOLL_CTL_ADD, efd, ev) == 0, "epoll_ctl");

    let start = clock_ns();
    let id = thread_spawn(login_worker, who, efd);
    // The loop turns every millisecond. A login on this thread would show as one long turn.
    var last = start;
    var longest = 0;
    var turns = 0;
    loop {
        let n = sys::epoll_wait(ep, ev, 1, 1);
        let now = clock_ns();
        longest = max(longest, now - last);
        last = now;
        turns += 1;
        if n > 0 { break; }
    }
    let r = qget<Reply>();
    thread_wait(id);
    print("login ", r.code, " after ", (last - start) / 1000, " us; the loop turned ", turns,
          " times, the longest turn took ", longest / 1000, " us");
    if r.code != 0 {
        let kind = if r.code == krb::PREAUTH_FAILED || r.code == krb::BAD_INTEGRITY { "wrong password" }
            else if r.code == krb::KDC_UNREACH { "no KDC" }
            else { "other" };
        print("refused (", kind, "): ", r.text);
        exit(1);
    }
    if r.text.len > 0 { print("no token: ", r.text); exit(1); }
    print("ticket good for ", (r.ends - time_ns() / 1000000000) / 60, " min, cache ", r.cache);
    var text: u8[>..] = [];
    base64::encode(text, r.token);
    print("token ", text);

    let n, ok = parse_int(if a.len > 4 { a[4] } else { "0" });
    if ok && n > 0 {
        for workers in [1, 4] {
            for w in workers { thread_spawn(token_worker, r.cache, who.spn, n); }
            var slowest = 0;
            for w in workers {
                let s = qget<Speed>();
                if s.failed { print("a token failed"); exit(1); }
                slowest = max(slowest, s.ns);
            }
            print(workers, " worker(s): ", workers * n, " tokens, ", slowest / n / 1000, " us each in a worker");
        }
    }
}
