// spnego-proxy: an HTTP proxy that authenticates to its upstream proxy with
// Kerberos for clients that cannot.
import std;
import os;
import config;
import log;
import sys;
import rules;
import dial;
import http;
import tls;
import krb;
import request;
import password;
import shared;
import breaker;
import source;
import conn;
import events;
import pipe;
import lookup;
import version;

const USAGE_ERROR = 2;
const SLOTS_WITHOUT_LIMIT = 65536;
const RECHECK = 5 * config::MINUTE;
const BRIEF = 10 * 1000000;
const LISTENER_WAIT = 100 * 1000000;

fn fail(message: const u8[:], name: const u8[:], value: const u8[:]) {
    log::begin("ERROR", message);
    if name.len > 0 { log::text(name, value); }
    log::end();
    exit(1);
}

fn say_usage() {
    var text: u8[>..] = [];
    config::usage(text);
    write_stderr(text);
}

fn read_flags() {
    let argv = args();
    var why: u8[>..] = [];
    blob::set(config::v.addr, "127.0.0.1:8080");
    let outcome = config::parse(argv[1..], why);
    if outcome == config::Outcome.Help {
        write_stderr(str(version::text(), "\n"));
        say_usage();
        exit(0);
    }
    if outcome == config::Outcome.Wrong {
        write_stderr(str(why, "\n"));
        say_usage();
        exit(USAGE_ERROR);
    }
    if config::v.version { print(version::text()); exit(0); }
    log::verbose = config::v.debug;
    let range = config::out_of_range();
    if range.len > 0 {
        log::begin("ERROR", "invalid flag value");
        log::text("error", range);
        log::end();
        say_usage();
        exit(1);
    }
    if blob::len(config::v.addr) == 0 || blob::len(config::v.proxy) == 0 {
        log::begin("ERROR", "-addr and -proxy are required");
        log::end();
        say_usage();
        exit(1);
    }
    let port = rules::read_ports(config::connect_ports);
    if port.len > 0 || rules::is_blank(config::connect_ports) { fail("invalid -connect-ports", "error", str("no port: \"", port, "\"")); }
}

// Splits host and port, and takes the brackets off an IPv6 address.
fn split(address: const u8[:]) -> const u8[:], i64 {
    let host, port = http::split_authority(address);
    let bare = if host.len > 2 && host[0] == '[' { host[1..host.len - 1] } else { host };
    return bare, port;
}

fn find_proxy() {
    let proxy = blob::text(config::v.proxy);
    let host, port = split(proxy);
    if host.len == 0 || host.len > 255 || port <= 0 { fail("invalid -proxy", "error", "want host:port"); }
    dial::proxy_host = host;
    dial::proxy_port = port;
}

fn prepare_login() {
    let what = "failed to create token provider";
    if blob::len(config::v.user) == 0 {
        fail(what, "error", "native GSS-API is only available on macOS; use -user, -realm, -config, and -password-file for password-based authentication");
    }
    if blob::len(config::v.config) == 0 || blob::len(config::v.realm) == 0 { fail(what, "error", "-config and -realm are required"); }
    let name = "KRB5_CONFIG\0";
    let path = krb::z(blob::text(config::v.config));
    sys::setenv(name[0], path[0], 1);
    var ctx: u64 = 0;
    if !file_exists(blob::text(config::v.config)) || krb::krb5_init_context(ctx) != 0 {
        fail(what, "error", "failed to load kerberos config: the file of -config is missing or invalid");
    }
    krb::krb5_free_context(ctx);
    if blob::len(config::v.spn) == 0 {
        blob::set(config::v.spn, str("HTTP/", dial::proxy_host));
        log::begin("INFO", "inferred service principal name");
        log::text("spn", blob::text(config::v.spn));
        log::end();
    } else {
        blob::set(config::v.spn, krb::normal(blob::text(config::v.spn)));
    }
    var value: u8[..4096] = [];
    let problem = if blob::len(config::v.password_file) > 0 { password::current(10 * password::PIPE_WAIT, value) }
        else { password::ask(value) };
    // An empty file is a missing value, which may still come.
    if problem.len > 0 && problem != password::EMPTY { fail(what, "error", problem); }
    if blob::len(config::v.password_file) == 0 { shared::keep_typed(value); }
    if value.len > 0 { sys::wipe(value[0], 4096); }
}

fn bind_listener() -> i32, sys::Addr {
    let addr = blob::text(config::v.addr);
    let host, port = split(addr);
    var found: sys::Addr[>..] = [];
    var any = sys::Addr { .. };
    if port < 0 { refuse_address("want host:port"); }
    if host.len > 0 {
        let code = lookup::resolve(host, port, found);
        if code != 0 { refuse_address(ffi_text(sys::gai_strerror(code))); }
    } else {
        sys::literal("::", port, any);
        found.push(any);
        sys::literal("0.0.0.0", port, any);
        found.push(any);
    }
    for a in found {
        let fd = sys::socket(sys::family(a) as! i32, sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC, 0);
        if fd < 0 { continue; }
        sys::set_option(fd, sys::SOL_SOCKET, sys::SO_REUSEADDR, 1);
        // Every accepted socket inherits these options.
        net::tune(fd);
        sys::set_option(fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT, net::UNSENT);
        if sys::family(a) == sys::AF_INET6 {
            sys::set_option(fd, sys::IPPROTO_IPV6, sys::IPV6_V6ONLY, if host.len > 0 { 1 } else { 0 });
        }
        if sys::bind(fd, a.b[0], a.len) == 0 && sys::listen(fd, 4096) == 0 {
            var bound = sys::Addr { .. };
            bound.len = 28;
            sys::getsockname(fd, bound.b[0], bound.len);
            return fd, bound;
        }
        let e = sys::errno();
        sys::close(fd);
        if e != sys::EAFNOSUPPORT { refuse_address(sys::error_text(e)); }
    }
    refuse_address("no usable address");
    return -1, any;
}

fn refuse_address(why: const u8[:]) {
    log::begin("ERROR", "failed to listen");
    log::text("addr", blob::text(config::v.addr));
    log::text("error", why);
    log::end();
    exit(1);
}

fn ffi_text(p: u64) -> u8[>..] { return krb::text_at(p); }

fn read_lists() {
    let wrong = rules::read_allowed(config::allowed_ips);
    if wrong.len > 0 { fail("invalid -allowed-ips", "error", str("no address or range: \"", wrong, "\"")); }
    var patterns: u8[>..] = [];
    patterns.append(config::noproxy);
    if patterns.len == 0 { patterns.append(env_or("NO_PROXY")); }
    if patterns.len == 0 { patterns.append(env_or("no_proxy")); }
    rules::read_bypasses(patterns);
    if patterns.len > 0 {
        log::begin("INFO", "noproxy bypass configured");
        log::text("patterns", patterns);
        log::text("source", if config::noproxy.len > 0 { "flag" } else { "env" });
        log::end();
    }
    if !config::v.tls && !config::v.tls_insecure && blob::len(config::v.upstream_ca) == 0 { return; }
    let problem = tls::create();
    if problem.len > 0 { fail("failed to build upstream TLS config", "error", problem); }
    if config::v.tls_insecure { log::warn("upstream TLS certificate verification is disabled"); }
}

fn env_or(name: const u8[:]) -> u8[>..] {
    var value: u8[>..] = [];
    env(name, value);
    return value;
}

fn announce(bound: const sys::Addr&) {
    let n = rules::net_of(bound);
    let zeros = all(n.b[..15]) { it == 0 };
    let loopback = if n.four { n.b[0] == 127 } else { zeros && n.b[15] == 1 };
    if !loopback && rules::allowed.len == 0 {
        log::warn("the listener is not on a loopback address and serves every client; restrict it with -allowed-ips");
    }
    log::begin("INFO", "listening");
    log::text("addr", sys::text(bound));
    log::text("proxy", blob::text(config::v.proxy));
    log::text("via_pseudonym", request::pseudonym);
    if config::v.max_conns > 0 { log::number("max_conns", config::v.max_conns); }
    log::end();
}

fn loops() -> i64 {
    let value = env_or("SPNEGO_PROXY_LOOPS");
    let n, ok = parse_int(value);
    return clamp(if ok { n } else { hardware_threads() }, 1, shared::MAX_LOOPS);
}

// While the password is refused, says so again every five minutes, and looks
// whether it has changed.
thread_fn recheck() {
    var h = shared::Hub { .. };
    var value: u8[..4096] = [];
    let known = password::current(BRIEF, value).len == 0;
    var changed = false;
    shared::with(h) {
        changed = known && !shared::is_marked(h, value);
        h.warned_at = if changed { 0 } else { clock_ns() };
    };
    if value.len > 0 { sys::wipe(value[0], 4096); }
    if changed { shared::tell_resumed(); } else { shared::tell_rejected(); }
}

fn wait_for_stop(h: shared::Hub&, signals: const u8[:]) {
    let second: i64[2] = [1, 0];
    loop {
        let got = sys::sigtimedwait(signals[0], 0, second[0]);
        if got > 0 { return; }
        shared::with(h) {};
        if h.warned_at != 0 && clock_ns() >= h.warned_at + RECHECK { thread_spawn_contained(recheck); }
    }
}

fn stop(h: shared::Hub&, listener: i32) {
    log::info("shutting down, draining connections...");
    shared::with(h) { h.stop_at = clock_ns(); };
    shared::wake_all(h);
    // The loops end by themselves at the drain timeout. This is for one that hangs.
    let last = h.stop_at + config::v.drain + 500 * 1000000;
    // Whoever finds the listener gone can rely on it that every loop drains.
    while h.told < h.loops && clock_ns() < min(last, h.stop_at + LISTENER_WAIT) {
        sleep_ms(1);
        shared::with(h) {};
    }
    sys::shutdown(listener, sys::SHUT_RDWR);
    while h.loops_left > 0 && clock_ns() < last {
        sleep_ms(1);
        shared::with(h) {};
    }
    if h.forced || h.loops_left > 0 { log::warn("drain timeout exceeded, forcing exit"); }
    else { log::info("all connections drained"); }
    let problem = source::close(h);
    if problem.len > 0 {
        log::begin("WARN", "failed to close the credential source");
        log::text("error", problem);
        log::end();
    }
}

fn main() {
    read_flags();
    shared::create();
    find_proxy();
    prepare_login();
    let listener, bound = bind_listener();
    read_lists();
    request::pseudonym = "spnego-proxy-";
    format_uint(request::pseudonym, random_seed() & 0xffffffff, 16, 8, '0');

    sys::signal(sys::SIGPIPE, sys::SIG_IGN);
    var signals: u8[128] = [0; 128];
    sys::sigemptyset(signals[0]);
    sys::sigaddset(signals[0], sys::SIGINT);
    sys::sigaddset(signals[0], sys::SIGTERM);
    sys::pthread_sigmask(0, signals[0], 0);

    // Each loop needs descriptors of its own, and most are for connections.
    let files = sys::raise_files();
    let n = clamp(files / 32, 1, loops());
    var h = shared::Hub { .. };
    shared::with(h) {
        h.state.limits = breaker::Limits {
            threshold: config::v.cb_threshold, timeout: config::v.cb_timeout,
            tries:     config::v.password_tries, pause: config::v.password_pause,
        };
        h.loops = n;
        h.loops_left = n;
        for k in n { h.wake[k] = sys::eventfd(0, sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC); }
    };
    let slots = if config::v.max_conns > 0 { min(config::v.max_conns + conn::QUEUE, SLOTS_WITHOUT_LIMIT) }
        else { SLOTS_WITHOUT_LIMIT };
    let pipes = clamp(min(files / (32 * n), pipe::PAGES / (16 * n)), 1, conn::PIPES);
    let pipe_size = pipe::size_for(pipes * n);
    let large = pipe::large_for(pipes, n, pipe_size);
    announce(bound);
    for k in n { thread_spawn(events::guardian, listener, conn::new_memory(slots, pipes, pipe_size, large), h.wake[k]); }
    wait_for_stop(h, signals);
    stop(h, listener);
    exit(0);
}
