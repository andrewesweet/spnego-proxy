// Writes each structure that crosses to C, with a different number in every field.
// layout_test.c reads them back with the types of the C headers.
import std;
import os;
import ffi;
import sys;
import krb;

extern "libc.so.6" {
    fn at(p: krb::Creds&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Buffer&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Store&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: krb::Oid&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: sys::EpollEvent&, from: u64, n: u64) -> u64 = "memmove";
    fn at(p: sys::SockAddr4&, from: u64, n: u64) -> u64 = "memmove";
}

fn main() {
    var c = krb::Creds {
        magic:    1, client: 2, server: 3, key: krb::Key { magic: 4, enctype: 5, length: 6, contents: 7 },
        authtime: 8, starttime: 9, endtime: 10, renew_till: 11, is_skey: 12, ticket_flags: 13, addresses: 14,
        ticket:   krb::Data { 15, 16, 17 }, second_ticket: krb::Data { 18, 19, 20 }, authdata: 21,
    };
    var b = krb::Buffer { 1, 2 };
    var s = krb::Store { 1, 2 };
    var o = krb::Oid { 1, 2 };
    var e = sys::EpollEvent { 1, 2 };
    var a = sys::loopback(8080);
    var out: u8[>..] = [];
    ffi::bytes(at(c, 0, 0), 120, out);
    ffi::bytes(at(b, 0, 0), 16, out);
    ffi::bytes(at(s, 0, 0), 16, out);
    ffi::bytes(at(o, 0, 0), 16, out);
    ffi::bytes(at(e, 0, 0), 12, out);
    ffi::bytes(at(a, 0, 0), 16, out);
    write_stdout(out);
}
