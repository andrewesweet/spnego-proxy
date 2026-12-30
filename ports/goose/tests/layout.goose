// Writes each structure that crosses to C, with a different number in every field.
// layout.c reads them back with the types of the C headers.
import std;
import os;
import ffi;
import sys;
import krb;
import kdc;
import derive;

extern "libc.so.6" {
    fn at(p: krb::Creds&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Principal&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Sealed&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Entry&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: derive::Sha&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: derive::Aes&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: sys::EpollEvent&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: sys::Linger&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: sys::AddrInfo&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: kdc::PollFd&, from: u64, n: u64) -> u64 = "memmove";
}

fn main() {
    var c = krb::Creds {
        magic:    1, client: 2, server: 3, key: krb::Key { magic: 4, enctype: 5, length: 6, contents: 7 },
        authtime: 8, starttime: 9, endtime: 10, renew_till: 11, is_skey: 12, ticket_flags: 13, addresses: 14,
        ticket:   krb::Data { 15, 16, 17 }, second_ticket: krb::Data { 18, 19, 20 }, authdata: 21,
    };
    var n = krb::Principal { 1, krb::Data { 2, 3, 4 }, 5, 6, 7 };
    var s = krb::Sealed { 1, 2, 3, krb::Data { 4, 5, 6 } };
    var k = krb::Entry { magic: 1, client: 2, time: 3, vno: 4, key: krb::Key { 5, 6, 7, 8 } };
    var h = derive::Sha { h: [1, 2, 3, 4, 5], count: [6, 7], data: [8; 16], num: 10 };
    h.data[15] = 9;
    var x = derive::Aes { rounds: [1; 60], n: 3 };
    x.rounds[59] = 2;
    var e = sys::EpollEvent { 1, 2 };
    var l = sys::Linger { 1, 2 };
    var i = sys::AddrInfo { flags: 1, family: 2, socktype: 3, protocol: 4, addrlen: 5, addr: 6, canon: 7, next: 8 };
    var p = kdc::PollFd { 1, 2, 3 };
    var a = sys::Addr { .. };
    var b = sys::Addr { .. };
    sys::literal("127.0.0.1", 8080, a);
    sys::literal("::1", 8080, b);
    var out: u8[>..] = [];
    ffi::bytes(at(c, 0, 0), 120, out);
    ffi::bytes(at(n, 0, 0), 40, out);
    ffi::bytes(at(s, 0, 0), 32, out);
    ffi::bytes(at(k, 0, 0), 48, out);
    ffi::bytes(at(h, 0, 0), 96, out);
    ffi::bytes(at(x, 0, 0), 244, out);
    ffi::bytes(at(e, 0, 0), 12, out);
    ffi::bytes(at(l, 0, 0), 8, out);
    ffi::bytes(at(i, 0, 0), 48, out);
    ffi::bytes(at(p, 0, 0), 8, out);
    out.append(a.b[..16]);
    out.append(b.b[..28]);
    write_stdout(out);
}
