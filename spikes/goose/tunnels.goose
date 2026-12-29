// Point 1 and point 5: one thread, one epoll loop, one coroutine for each tunnel.
//   tunnels splice|copy
import std;
import os;
import sys;
import relay;

fn main() {
    let how = args();
    relay::by_splice = how.len < 2 || how[1] == "splice";
    sys::signal(sys::SIGPIPE, sys::SIG_IGN);
    let listener = sys::listen_loopback(0);
    write_stdout(str("port ", sys::local_port(listener), "\n"));
    flush_stdout();
    relay::start(listener);
    relay::run(listener);
}
