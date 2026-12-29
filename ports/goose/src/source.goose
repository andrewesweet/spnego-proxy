// The end of the credentials, after the last client.
import std;
import os;
import krb;
import breaker;
import shared;
namespace source;

const CLOSED = "the credential source is closed";

// Ends the running attempt, and destroys the tickets and the passwords. Gives what
// went wrong. A second call does nothing.
fn close(h: shared::Hub&) -> u8[>..] {
    var before = false;
    var cut = false;
    var tgt:     u64 = 0;
    var service: u64 = 0;
    shared::with(h) {
        before = h.closed;
        cut = h.state.attempt != 0;
        breaker::end(h.state, h.ends, h.state.attempt, clock_ns(), breaker::Outcome.Void, breaker::Value.Unread, 0);
        tgt = h.tgt;
        service = h.service;
        h.tgt = 0;
        h.service = 0;
        h.state.tgt = breaker::Ticket { .. };
        h.state.service = breaker::Ticket { .. };
        shared::wipe_passwords(h);
        h.warned_at = 0;
        h.closed = true;
    };
    if before { return []; }
    var ctx: u64 = 0;
    if krb::krb5_init_context(ctx) != 0 { return str("the tickets were not destroyed: krb5.conf cannot be used"); }
    krb::krb5_free_creds(ctx, tgt);
    krb::krb5_free_creds(ctx, service);
    krb::krb5_free_context(ctx);
    if cut { return str("a Kerberos attempt was still running"); }
    return [];
}
