// The few lines of ASN.1 DER that the proxy reads and writes itself.
import std;
namespace der;

// Writes the tag and the length of an element whose n bytes follow.
fn begin<B>(out: B&, tag: u8, n: i64) {
    out.push(tag);
    if n < 128 { out.push(n as! u8); }
    else if n < 256 { out.push(0x81); out.push(n as! u8); }
    else if n < 65536 {
        out.push(0x82);
        out.push((n >> 8) as! u8);
        out.push((n & 0xff) as! u8);
    } else {
        out.push(0x83);
        out.push((n >> 16) as! u8);
        out.push(((n >> 8) & 0xff) as! u8);
        out.push((n & 0xff) as! u8);
    }
}

fn wrap<B>(out: B&, tag: u8, content: const u8[:]) {
    begin(out, tag, content.len);
    out.append(content);
}

// The length of an element with n bytes of content.
fn size(n: i64) -> i64 { n + (if n < 128 { 2 } else if n < 256 { 3 } else if n < 65536 { 4 } else { 5 }) }

// Writes the field [tag] with an INTEGER.
fn number<B>(out: B&, tag: u8, v: i64) {
    var n = 1;
    while v < -(1 << (8 * n - 1)) || v >= 1 << (8 * n - 1) { n += 1; }
    begin(out, tag, n + 2);
    begin(out, 0x02, n);
    for k in n { out.push(((v >> (8 * (n - 1 - k))) & 0xff) as! u8); }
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

// The content of the first element with that tag among those in s.
fn field(s: const u8[:], tag: u8) -> const u8[:], bool {
    var at = 0;
    while at < s.len {
        let content, rest, whole = open(s[at..], s[at]);
        if !whole { return s, false; }
        if s[at] == tag { return content, true; }
        at = s.len - rest.len;
    }
    return s, false;
}

// The number in the field [tag] of the sequence fields, -1 for none of 0 to 2^31 - 1.
fn number_in(fields: const u8[:], tag: u8) -> i64 {
    let content, found = field(fields, tag);
    if !found { return -1; }
    let digits, rest, whole = open(content, 0x02);
    if !whole || digits.len == 0 || digits.len > 4 || digits[0] >= 0x80 { return -1; }
    var n = 0;
    for d in digits { n = n * 256 + d; }
    return n;
}

// The fields of a Kerberos message (RFC 4120 5.10), and whether it has that tag.
fn message(s: const u8[:], tag: u8) -> const u8[:], bool {
    let outer, a, found = open(s, tag);
    if !found { return s, false; }
    let fields, b, whole = open(outer, 0x30);
    return fields, whole;
}

const AS_REQ = 0x6a;
const AS_REP = 0x6b;
const KRB_ERROR = 0x7e;

// The error code of a KRB-ERROR (RFC 4120 5.9.1), -1 if the reply is none.
fn krb_error(reply: const u8[:]) -> i64 {
    let fields, is_error = message(reply, KRB_ERROR);
    return if is_error { number_in(fields, 0xa6) } else { -1 };
}

let SPNEGO = "\x06\x06\x2b\x06\x01\x05\x05\x02";
let KRB5 = "\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

// Writes what precedes an AP-REQ of n bytes in the first token of a SPNEGO
// negotiation (RFC 4178) that offers Kerberos alone, in the frame of RFC 4121.
fn negotiate(out: u8[>..]&, n: i64) {
    let mech_token = KRB5.len + 2 + n;
    let octets = size(mech_token);
    let list = size(KRB5.len);
    let sequence = size(list) + size(size(octets));
    begin(out, 0x60, SPNEGO.len + size(size(sequence)));
    out.append(SPNEGO);
    begin(out, 0xa0, size(sequence));
    begin(out, 0x30, sequence);
    begin(out, 0xa0, list);
    wrap(out, 0x30, KRB5);
    begin(out, 0xa2, size(octets));
    begin(out, 0x04, octets);
    begin(out, 0x60, mech_token);
    out.append(KRB5);
    out.append("\x01\x00");
}
