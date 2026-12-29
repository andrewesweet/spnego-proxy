// The few lines of ASN.1 DER that the proxy reads and writes itself.
import std;
namespace der;

// Writes the tag and the length, then the content.
fn wrap(out: u8[>..]&, tag: u8, content: const u8[:]) {
    out.push(tag);
    if content.len < 128 { out.push(content.len as! u8); }
    else if content.len < 256 { out.push(0x81); out.push(content.len as! u8); }
    else if content.len < 65536 {
        out.push(0x82);
        out.push((content.len >> 8) as! u8);
        out.push((content.len & 0xff) as! u8);
    } else {
        out.push(0x83);
        out.push((content.len >> 16) as! u8);
        out.push(((content.len >> 8) & 0xff) as! u8);
        out.push((content.len & 0xff) as! u8);
    }
    out.append(content);
}

// The content of the first element of s and what follows it. False if s is cut or
// the element has another tag.
fn open(s: const u8[:], tag: u8) -> const u8[:], const u8[:], bool {
    if s.len < 2 || s[0] != tag { return s, s, false; }
    var at = 2;
    var n: i64 = s[1];
    if n >= 128 {
        let more = n - 128;
        if more == 0 || more > 4 || s.len < 2 + more { return s, s, false; }
        n = 0;
        for k in more { n = n * 256 + s[2 + k]; }
        at += more;
    }
    if n > s.len - at { return s, s, false; }
    return s[at..at + n], s[at + n..], true;
}

// The error code of a KRB-ERROR (RFC 4120 5.9.1), -1 if the reply is none.
fn krb_error(reply: const u8[:]) -> i64 {
    let outer, a, is_error = open(reply, 0x7e);
    if !is_error { return -1; }
    let fields, b, ok = open(outer, 0x30);
    if !ok { return -1; }
    var at = 0;
    while at < fields.len {
        let tag = fields[at];
        let content, rest, whole = open(fields[at..], tag);
        if !whole { return -1; }
        if tag == 0xa6 {
            let digits, c, number = open(content, 0x02);
            if !number || digits.len == 0 || digits.len > 4 { return -1; }
            var code = 0;
            for d in digits { code = code * 256 + d; }
            return code;
        }
        at = fields.len - rest.len;
    }
    return -1;
}

let SPNEGO = "\x2b\x06\x01\x05\x05\x02";
let KRB5 = "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

// The first token of a SPNEGO negotiation (RFC 4178) that offers Kerberos alone,
// with an AP-REQ in the frame of RFC 4121.
fn negotiate(ap_req: const u8[:], out: u8[>..]&) {
    var oid: u8[>..] = [];
    wrap(oid, 0x06, KRB5);
    var inner: u8[>..] = [];
    inner.append(oid);
    inner.append("\x01\x00");
    inner.append(ap_req);
    var mech_token: u8[>..] = [];
    wrap(mech_token, 0x60, inner);
    var octets: u8[>..] = [];
    wrap(octets, 0x04, mech_token);
    var list: u8[>..] = [];
    wrap(list, 0x30, oid);
    var body: u8[>..] = [];
    wrap(body, 0xa0, list);
    wrap(body, 0xa2, octets);
    var sequence: u8[>..] = [];
    wrap(sequence, 0x30, body);
    var token: u8[>..] = [];
    wrap(token, 0x06, SPNEGO);
    wrap(token, 0xa0, sequence);
    wrap(out, 0x60, token);
}
