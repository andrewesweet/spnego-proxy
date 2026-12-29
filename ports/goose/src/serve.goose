// The life of a client connection, from its place to its last byte.
import std;
import net;
import http;
import conn;
import answer;
import request;
import client;
import exchange;
import tunnel;
namespace serve;

coro fn session() {
    if !client::admitted() { return; }
    loop {
        let c = client::head();
        if c == answer::Cause.ClientGone { return; }
        if c != answer::Cause.None {
            request::log_unread(answer::text(c).message);
            client::refuse(c);
            client::linger(conn::DRAIN);
            return;
        }
        let next, cause = request::read();
        if next == request::Next.Connect { tunnel::connect(); return; }
        if next == request::Next.Refuse { client::refuse(cause); }
        if next == request::Next.Reply { net::give(conn::cur.client, request::out); }
        if next == request::Next.Forward { exchange::forward(); }
        if conn::client_gone() { return; }
        if conn::cur.mode == conn::Mode.Cut { tunnel::cut(); return; }
        if conn::cur.close { client::linger(conn::DRAIN); return; }
    }
}
