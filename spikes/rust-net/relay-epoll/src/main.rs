//! Hand-written non-blocking TCP relay on epoll, one epoll loop per worker thread.
use std::collections::HashMap;
use std::env;
use std::ptr;
use std::sync::Arc;
use std::thread;

use libc::{c_int, epoll_event, sockaddr_in};

const BUF: usize = 16 * 1024;
const EPOLLIN: u32 = libc::EPOLLIN as u32;
const EPOLLOUT: u32 = libc::EPOLLOUT as u32;
const EPOLLERR: u32 = libc::EPOLLERR as u32;
const EPOLLHUP: u32 = libc::EPOLLHUP as u32;
const EPOLLRDHUP: u32 = libc::EPOLLRDHUP as u32;

struct Dir {
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    shut: bool,
}

impl Dir {
    fn new() -> Self { Self { buf: Vec::with_capacity(BUF), pos: 0, eof: false, shut: false } }
    fn pending(&self) -> usize { self.buf.len() - self.pos }
    fn has_space(&self) -> bool { self.pending() < BUF }
    fn compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > BUF {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }
}

struct Pair {
    cfd: c_int,
    ufd: c_int,
    c2u: Dir,
    u2c: Dir,
    connected: bool,
    c_registered: bool,
    closed: bool,
}

struct Ev {
    events: u32,
    fd: c_int,
}

fn make_sockaddr(addr: &str) -> sockaddr_in {
    let (ip, port) = addr.rsplit_once(':').unwrap();
    let o: Vec<u8> = ip.split('.').map(|x| x.parse().unwrap()).collect();
    sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.parse::<u16>().unwrap().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes([o[0], o[1], o[2], o[3]]) },
        sin_zero: [0; 8],
    }
}

struct Worker {
    epfd: c_int,
    listen_fd: c_int,
    upstream: sockaddr_in,
    pairs: HashMap<c_int, Pair>,
    fd_to_pair: HashMap<c_int, c_int>,
    buf: Vec<u8>,
}

impl Worker {
    fn new(listen: &str, upstream: &str) -> Self {
        unsafe {
            let l = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0);
            let one: c_int = 1;
            libc::setsockopt(l, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const _, 4);
            libc::setsockopt(l, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one as *const _ as *const _, 4);
            let sa = make_sockaddr(listen);
            if libc::bind(l, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<sockaddr_in>() as u32) != 0 {
                panic!("bind: {}", std::io::Error::last_os_error());
            }
            if libc::listen(l, 1024) != 0 { panic!("listen"); }
            let ep = libc::epoll_create1(libc::EPOLL_CLOEXEC);
            let mut ev = epoll_event { events: EPOLLIN, u64: l as u64 };
            libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, l, &mut ev);
            Self {
                epfd: ep, listen_fd: l, upstream: make_sockaddr(upstream),
                pairs: HashMap::new(), fd_to_pair: HashMap::new(), buf: vec![0u8; BUF],
            }
        }
    }

    fn modify(&self, fd: c_int, events: u32) {
        let mut ev = epoll_event { events, u64: fd as u64 };
        unsafe { libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_MOD, fd, &mut ev); }
    }

    fn close_pair(&mut self, cfd: c_int) {
        if let Some(mut p) = self.pairs.remove(&cfd) {
            if p.closed { return; }
            p.closed = true;
            if p.c_registered {
                unsafe { libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_DEL, p.cfd, ptr::null_mut()); }
            }
            unsafe {
                libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_DEL, p.ufd, ptr::null_mut());
                libc::close(p.cfd);
                libc::close(p.ufd);
            }
            self.fd_to_pair.remove(&p.cfd);
            self.fd_to_pair.remove(&p.ufd);
        }
    }

    fn update_masks(&mut self, cfd: c_int, evicted: &mut Vec<Ev>) {
        let Some(p) = self.pairs.get(&cfd) else { return };
        if p.closed || !p.connected { return; }
        let mut cev = 0u32;
        if !p.c2u.eof && p.c2u.has_space() { cev |= EPOLLIN; }
        if p.u2c.pending() > 0 { cev |= EPOLLOUT; }
        let mut uev = 0u32;
        if !p.u2c.eof && p.u2c.has_space() { uev |= EPOLLIN; }
        if p.c2u.pending() > 0 { uev |= EPOLLOUT; }
        let cfd = p.cfd;
        let ufd = p.ufd;
        self.modify(cfd, cev | EPOLLRDHUP);
        self.modify(ufd, uev | EPOLLRDHUP);
        let _ = evicted;
    }

    fn handle_accept(&mut self) {
        loop {
            unsafe {
                let cfd = libc::accept4(self.listen_fd, ptr::null_mut(), ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC);
                if cfd < 0 { break; }
                let ufd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0);
                if ufd < 0 { libc::close(cfd); continue; }
                let rc = libc::connect(ufd, &self.upstream as *const _ as *const libc::sockaddr, std::mem::size_of::<sockaddr_in>() as u32);
                let mut connected = false;
                if rc == 0 { connected = true; }
                else {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EINPROGRESS) {
                        libc::close(cfd); libc::close(ufd); continue;
                    }
                }
                let p = Pair { cfd, ufd, c2u: Dir::new(), u2c: Dir::new(), connected, c_registered: false, closed: false };
                self.pairs.insert(cfd, p);
                self.fd_to_pair.insert(cfd, cfd);
                self.fd_to_pair.insert(ufd, cfd);
                if connected {
                    let mut ev = epoll_event { events: EPOLLIN | EPOLLRDHUP, u64: cfd as u64 };
                    libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, cfd, &mut ev);
                    if let Some(p) = self.pairs.get_mut(&cfd) { p.c_registered = true; }
                    self.modify(ufd, EPOLLIN | EPOLLRDHUP);
                } else {
                    let mut ev = epoll_event { events: EPOLLOUT | EPOLLRDHUP, u64: ufd as u64 };
                    libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, ufd, &mut ev);
                }
            }
        }
    }

    fn finish_connect(&mut self, cfd: c_int) {
        let Some(p) = self.pairs.get(&cfd) else { return };
        let ufd = p.ufd;
        let mut err: c_int = 0;
        let mut len = 4u32;
        unsafe { libc::getsockopt(ufd, libc::SOL_SOCKET, libc::SO_ERROR, &mut err as *mut _ as *mut _, &mut len); }
        if err != 0 { self.close_pair(cfd); return; }
        let p = self.pairs.get_mut(&cfd).unwrap();
        p.connected = true;
        let mut ev = epoll_event { events: EPOLLIN | EPOLLRDHUP, u64: cfd as u64 };
        unsafe { libc::epoll_ctl(self.epfd, libc::EPOLL_CTL_ADD, p.cfd, &mut ev); }
        p.c_registered = true;
        self.modify(ufd, EPOLLIN | EPOLLRDHUP);
    }

    fn flush(&mut self, cfd: c_int, from_client: bool) -> Result<bool, ()> {
        let Some(p) = self.pairs.get_mut(&cfd) else { return Ok(false) };
        if p.closed { return Ok(false); }
        let (src_fd, dst_fd, dir) = if from_client { (p.cfd, p.ufd, &mut p.c2u) } else { (p.ufd, p.cfd, &mut p.u2c) };
        let _ = src_fd;
        while dir.pos < dir.buf.len() {
            let n = unsafe { libc::send(dst_fd, dir.buf[dir.pos..].as_ptr() as *const _, dir.buf.len() - dir.pos, libc::MSG_NOSIGNAL) };
            if n > 0 { dir.pos += n as usize; }
            else if n == 0 { return Err(()); }
            else {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock { break; }
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                return Err(());
            }
        }
        dir.compact();
        if dir.eof && dir.pos >= dir.buf.len() && !dir.shut {
            dir.shut = true;
            unsafe { libc::shutdown(dst_fd, libc::SHUT_WR); }
        }
        Ok(true)
    }

    fn read_dir(&mut self, cfd: c_int, from_client: bool) {
        let Some(p) = self.pairs.get(&cfd) else { return };
        if p.closed { return; }
        let src_fd = if from_client { p.cfd } else { p.ufd };
        let target_fd = if from_client { p.cfd } else { p.ufd };
        let _ = target_fd;
        loop {
            let (has_space, eof, pending) = {
                let Some(p) = self.pairs.get(&cfd) else { return };
                let d = if from_client { &p.c2u } else { &p.u2c };
                (d.has_space(), d.eof, d.pending())
            };
            if !has_space || eof { break; }
            let max = (BUF - pending).min(self.buf.len());
            let n = unsafe { libc::recv(src_fd, self.buf.as_mut_ptr() as *mut _, max, 0) };
            if n > 0 {
                if let Some(p) = self.pairs.get_mut(&cfd) {
                    let d = if from_client { &mut p.c2u } else { &mut p.u2c };
                    d.buf.extend_from_slice(&self.buf[..n as usize]);
                }
                // try immediate write
                if self.flush(cfd, from_client).is_err() { self.close_pair(cfd); return; }
                let full = {
                    let p = self.pairs.get(&cfd).unwrap();
                    !(if from_client { &p.c2u } else { &p.u2c }).has_space()
                };
                if full { break; }
            } else if n == 0 {
                let (need_shut, both_done) = {
                    let Some(p) = self.pairs.get_mut(&cfd) else { return };
                    let d = if from_client { &mut p.c2u } else { &mut p.u2c };
                    d.eof = true;
                    let need = d.pending() == 0 && !d.shut;
                    if need { d.shut = true; }
                    let other_eof = if from_client { p.u2c.eof } else { p.c2u.eof };
                    let other_pending = if from_client { p.u2c.pending() } else { p.c2u.pending() };
                    let other_shut = if from_client { p.u2c.shut } else { p.c2u.shut };
                    (need, other_eof && other_pending == 0 && (other_shut || true))
                };
                if need_shut {
                    let dst_fd = { let p = self.pairs.get(&cfd).unwrap(); if from_client { p.ufd } else { p.cfd } };
                    unsafe { libc::shutdown(dst_fd, libc::SHUT_WR); }
                }
                if both_done && {
                    let p = self.pairs.get(&cfd).unwrap();
                    p.c2u.eof && p.u2c.eof && p.c2u.pending() == 0 && p.u2c.pending() == 0
                } { self.close_pair(cfd); }
                break;
            } else {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock { break; }
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                self.close_pair(cfd);
                break;
            }
        }
    }

    fn run(&mut self) {
        let mut events = vec![epoll_event { events: 0, u64: 0 }; 256];
        loop {
            let n = unsafe { libc::epoll_wait(self.epfd, events.as_mut_ptr(), events.len() as c_int, -1) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                panic!("epoll_wait: {e}");
            }
            let mut batch = Vec::with_capacity(n as usize);
            for ev in &events[..n as usize] { batch.push(Ev { events: ev.events, fd: ev.u64 as c_int }); }
            for ev in batch {
                if ev.fd == self.listen_fd { self.handle_accept(); continue; }
                let Some(&cfd) = self.fd_to_pair.get(&ev.fd) else { continue };
                let connected = self.pairs.get(&cfd).map(|p| p.connected).unwrap_or(false);
                if !connected {
                    if ev.events & (EPOLLOUT | EPOLLERR | EPOLLHUP) != 0 { self.finish_connect(cfd); }
                    continue;
                }
                let is_client = self.pairs.get(&cfd).map(|p| p.cfd == ev.fd).unwrap_or(false);
                if ev.events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR) != 0 {
                    self.read_dir(cfd, is_client);
                    if !self.pairs.contains_key(&cfd) { continue; }
                }
                if ev.events & EPOLLOUT != 0 {
                    let r = if is_client { self.flush(cfd, false) } else { self.flush(cfd, true) };
                    if r.is_err() { self.close_pair(cfd); continue; }
                }
                if let Some(p) = self.pairs.get(&cfd) {
                    if p.c2u.eof && p.u2c.eof && p.c2u.pending() == 0 && p.u2c.pending() == 0 {
                        self.close_pair(cfd);
                        continue;
                    }
                }
                self.update_masks(cfd, &mut Vec::new());
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let listen = Arc::new(args.get(1).cloned().unwrap_or_else(|| "127.0.0.1:18080".into()));
    let upstream = Arc::new(args.get(2).cloned().unwrap_or_else(|| "127.0.0.1:18081".into()));
    let nthr: usize = env::var("RELAY_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(12);
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN); }
    let mut hs = Vec::new();
    for _ in 0..nthr {
        let l = listen.clone();
        let u = upstream.clone();
        hs.push(thread::spawn(move || {
            let mut w = Worker::new(&l, &u);
            w.run();
        }));
    }
    for h in hs { let _ = h.join(); }
}
