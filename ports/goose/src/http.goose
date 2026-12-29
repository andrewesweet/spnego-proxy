// HTTP/1.x messages: finding the end of a head, taking it apart, writing the
// head that goes on, and the chunked coding. It does no input or output.
import std;
namespace http;

const HEAD_LIMIT = 1048576 + 8192;

extern "libc.so.6" {
    fn memchr(p: const u8&, c: i32, n: u64) -> u64;
    // memmove returns its first argument: with n = 0, the address of a Goose value.
    fn move_none(p: const u8&, from: u64, n: u64) -> u64 = "memmove";
}

// The first line feed, -1 without one.
fn line_feed(s: const u8[:]) -> i64 {
    if s.len == 0 { return -1; }
    let p = memchr(s[0], '\n', s.len as u64);
    return if p == 0 { -1 } else { (p - move_none(s[0], 0, 0)) as i64 };
}

// ---- the end of a head

// Carries what is known about the line that is still open.
struct Scan {
    line:  i64,      // bytes of the open line
    total: i64,      // bytes of the head
    lead:  i64,      // bytes of the empty line before the head
    lines: i64,      // whole lines
    last:  u8,
}

enum Seen { Part, Whole, BareLf, TooLong }

// Looks at the next bytes of a head. Gives how many of them belong to it. A
// request must end each line with CRLF and may follow one empty line.
fn scan(s: Scan&, bytes: const u8[:], strict: bool) -> Seen, i64 {
    var at = 0;
    while at < bytes.len {
        let k = line_feed(bytes[at..]);
        let more = if k < 0 { bytes.len - at } else { k };
        let before = if more > 0 { bytes[at + more - 1] } else { s.last };
        if more > 0 { s.last = before; }
        s.line += more;
        s.total += more;
        at += more;
        if s.total > HEAD_LIMIT { return Seen.TooLong, at; }
        if k < 0 { return Seen.Part, at; }
        let crlf = s.line > 0 && before == '\r';
        s.total += 1;
        at += 1;
        if !crlf && strict { return Seen.BareLf, at; }
        let empty = s.line == (if crlf { 1 } else { 0 });
        s.line = 0;
        s.last = '\n';
        if !empty { s.lines += 1; continue; }
        if strict && s.lines == 0 && s.lead == 0 {
            s.lead = s.total;
            s.total = 0;
            continue;
        }
        if s.total > HEAD_LIMIT { return Seen.TooLong, at; }
        return Seen.Whole, at;
    }
    return Seen.Part, at;
}

// ---- the parts of a head

struct Range { from: i64, to: i64 }
struct Field { line: i64, name: Range, value: Range, kind: Name, dropped: bool }

// The field names that mean something to the proxy.
enum Name {
    Other, Connection, KeepAlive, ProxyConnection, Te, Trailer, Upgrade, TransferEncoding, ContentLength, Host, Expect, Date,
    Via, MaxForwards, ProxyAuthorization, ProxyAuthenticate, ProxyAuthenticationInfo, ProxyStatus, Forwarded, ForwardedFor,
    ForwardedProto, ForwardedHost,
}

fn known(name: const u8[:], text: const u8[:], kind: Name) -> Name { if same(name, text) { kind } else { Name.Other } }

// The length and one letter leave at most one name to compare with.
fn name_of(s: const u8[:]) -> Name {
    match s.len {
        2 => known(s, "te", Name.Te),
        3 => known(s, "via", Name.Via),
        4 => if lower(s[0]) == 'h' { known(s, "host", Name.Host) } else { known(s, "date", Name.Date) },
        6 => known(s, "expect", Name.Expect),
        7 => if lower(s[0]) == 't' { known(s, "trailer", Name.Trailer) } else { known(s, "upgrade", Name.Upgrade) },
        9 => known(s, "forwarded", Name.Forwarded),
        10 => if lower(s[0]) == 'c' { known(s, "connection", Name.Connection) } else { known(s, "keep-alive", Name.KeepAlive) },
        12 => if lower(s[0]) == 'm' { known(s, "max-forwards", Name.MaxForwards) } else { known(s, "proxy-status", Name.ProxyStatus) },
        14 => known(s, "content-length", Name.ContentLength),
        15 => known(s, "x-forwarded-for", Name.ForwardedFor),
        16 => if lower(s[0]) == 'x' { known(s, "x-forwarded-host", Name.ForwardedHost) }
            else { known(s, "proxy-connection", Name.ProxyConnection) },
        17 => if lower(s[0]) == 'x' { known(s, "x-forwarded-proto", Name.ForwardedProto) }
            else { known(s, "transfer-encoding", Name.TransferEncoding) },
        18 => known(s, "proxy-authenticate", Name.ProxyAuthenticate),
        19 => known(s, "proxy-authorization", Name.ProxyAuthorization),
        25 => known(s, "proxy-authentication-info", Name.ProxyAuthenticationInfo),
        _ => Name.Other,
    }
}

fn of(text: const u8[:], r: Range) -> const u8[:] { text[r.from..r.to] }

var fields: Field[>..<] = [];
// Hashes of the names in the Connection fields, sorted.
var options: u64[>..<] = [];

let TCHAR = tchars();
fn tchars() -> bool[256] {
    var set: bool[256] = [false; 256];
    for c in "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" { set[c] = true; }
    return set;
}

fn is_token(s: const u8[:]) -> bool { s.len > 0 && all(s) { TCHAR[it] } }
// HTAB, visible ASCII, space and octets above 0x7F.
let VISIBLE = visible_octets();
fn visible_octets() -> bool[256] {
    var set: bool[256] = [false; 256];
    for i in 256 { set[i] = i > 32 && i != 127; }
    return set;
}
let TEXT = text_octets();
fn text_octets() -> bool[256] {
    var set: bool[256] = [false; 256];
    for i in 256 { set[i] = i == 9 || (i >= 32 && i != 127); }
    return set;
}

fn is_text(s: const u8[:]) -> bool { all(s) { TEXT[it] } }

fn is_digits(s: const u8[:]) -> bool { s.len > 0 && all(s) { ascii::is_digit(it) } }

fn lower(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

fn same(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for c, i in a { if lower(c) != lower(b[i]) { return false; } }
    return true;
}

fn name_hash(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for c in s { h = (h ^ lower(c)) * 1099511628211; }
    return h;
}

fn trimmed(text: const u8[:], r: Range) -> Range {
    var from = r.from;
    var to = r.to;
    while from < to && (text[from] == ' ' || text[from] == 9) { from += 1; }
    while to > from && (text[to - 1] == ' ' || text[to - 1] == 9) { to -= 1; }
    return Range { from, to };
}

// The line that begins at from, without its end, and the start of the next one.
fn line_at(text: const u8[:], from: i64) -> Range, i64 {
    let k = line_feed(text[from..]);
    let end = if k < 0 { text.len } else { from + k };
    let next = if k < 0 { text.len } else { end + 1 };
    if end > from && text[end - 1] == '\r' { return Range { from, end - 1 }, next; }
    return Range { from, end }, next;
}

enum Fault { None, Syntax, Octet, Length }

fn is_blank(c: u8) -> bool { c == ' ' || c == 9 }

// Reads an ordinary field line in one pass. Gives the start of the next line, and -1
// for a line that needs a closer look.
fn quick_field(text: const u8[:], from: i64, f: Field&) -> i64 {
    var i = from;
    while i < text.len && TCHAR[text[i]] { i += 1; }
    if i == from || i >= text.len || text[i] != ':' { return -1; }
    let colon = i;
    i += 1;
    while i < text.len && is_blank(text[i]) { i += 1; }
    let start = i;
    while i < text.len && TEXT[text[i]] { i += 1; }
    if i + 1 >= text.len || text[i] != '\r' || text[i + 1] != '\n' { return -1; }
    var end = i;
    while end > start && is_blank(text[end - 1]) { end -= 1; }
    f = Field {
        line: from, name: Range { from, colon }, value: Range { start, end }, kind: name_of(text[from..colon]), dropped: false,
    };
    return i + 2;
}

fn field_at(text: const u8[:], from: i64, request: bool, f: Field&) -> Fault, i64 {
    let line, next = line_at(text, from);
    if line.from == line.to || is_blank(text[line.from]) { return Fault.Syntax, next; }
    let colon = position(of(text, line), ':');
    if colon < 0 { return Fault.Syntax, next; }
    var name = Range { line.from, line.from + colon };
    if !request { name = trimmed(text, name); }
    if !is_token(of(text, name)) { return if request { Fault.Syntax } else { Fault.Octet }, next; }
    let value = trimmed(text, Range { line.from + colon + 1, line.to });
    if !is_text(of(text, value)) { return Fault.Octet, next; }
    f = Field { line: line.from, name: name, value: value, kind: name_of(of(text, name)), dropped: false };
    return Fault.None, next;
}

// Reads the field lines from the offset to the empty line into fields. A response
// may have white space before the colon (RFC 9112 5.1). Folded lines are refused.
fn read_fields(text: const u8[:], start: i64, request: bool) -> Fault {
    fields.clear();
    var from = start;
    var f = Field { .. };
    while from < text.len {
        let quick = quick_field(text, from, f);
        if quick >= 0 { fields.push(f); from = quick; continue; }
        let line, after = line_at(text, from);
        if line.from == line.to { return Fault.None; }
        let fault, next = field_at(text, from, request, f);
        if fault != Fault.None { return fault; }
        fields.push(f);
        from = next;
    }
    return Fault.Syntax;
}

fn count_named(name: Name) -> i64 { count(fields) { it.kind == name } }

fn first_named(name: Name) -> i64 { find_index(fields) { it.kind == name && !it.dropped } }

// The next element of a comma-separated list, trimmed, and where the search goes on.
fn element(text: const u8[:], r: Range) -> Range, i64 {
    let k = position(of(text, r), ',');
    let to = if k < 0 { r.to } else { r.from + k };
    return trimmed(text, Range { r.from, to }), min(to + 1, r.to);
}

// True if a list field of that name has the option, whatever its case.
fn lists(text: const u8[:], name: Name, option: const u8[:]) -> bool {
    for f in fields {
        if f.kind != name { continue; }
        var at = f.value.from;
        while at < f.value.to {
            let e, next = element(text, Range { at, f.value.to });
            if same(of(text, e), option) { return true; }
            at = next;
        }
    }
    return false;
}

fn is_hop(name: Name) -> bool {
    match name {
        Connection, KeepAlive, ProxyConnection, Te, Trailer, Upgrade, TransferEncoding, ContentLength => true,
        _ => false,
    }
}

fn drop_named(name: Name) { for i in fields.len { if fields[i].kind == name { fields[i].dropped = true; } } }

// Marks what belongs to this hop alone: the fixed names, the framing, which is
// written anew, and every field that Connection names.
fn drop_hop(text: const u8[:]) {
    options.clear();
    for f in fields {
        if f.kind != Name.Connection { continue; }
        var at = f.value.from;
        while at < f.value.to {
            let e, next = element(text, Range { at, f.value.to });
            if e.to > e.from { options.push(name_hash(of(text, e))); }
            at = next;
        }
    }
    sort(options);
    for i in fields.len {
        let named = if options.len == 0 { false } else { listed(name_hash(of(text, fields[i].name))) };
        if named || is_hop(fields[i].kind) { fields[i].dropped = true; }
    }
}

fn listed(h: u64) -> bool { let k, found = binary_search(options, h); return found; }

// ---- framing

enum Framing { None, Length, Chunked, Close }

// The value of the Content-Length fields. Equal values may repeat. -1 without a
// field, -2 for a value that is wrong or in conflict with another.
fn content_length(text: const u8[:]) -> i64 {
    var known = -1;
    for f in fields {
        if f.kind != Name.ContentLength { continue; }
        if f.value.from == f.value.to { return -2; }
        var at = f.value.from;
        loop {
            let e, next = element(text, Range { at, f.value.to });
            let digits = of(text, e);
            if !is_digits(digits) { return -2; }
            let n, ok = parse_int(digits);
            if !ok || (known >= 0 && known != n) { return -2; }
            known = n;
            if next >= f.value.to {
                if text[f.value.to - 1] == ',' { return -2; }
                break;
            }
            at = next;
        }
    }
    return known;
}

// ChunkedLast has another coding before chunked, and Other does not end with chunked.
enum Coding { None, Chunked, ChunkedLast, Other }

fn transfer_coding(text: const u8[:]) -> Coding {
    var chunked = 0;
    var others = 0;
    var present = false;
    var last = false;
    for f in fields {
        if f.kind != Name.TransferEncoding { continue; }
        present = true;
        var at = f.value.from;
        while at < f.value.to {
            let e, next = element(text, Range { at, f.value.to });
            if same(of(text, e), "chunked") { chunked += 1; last = true; }
            else if e.to > e.from { others += 1; last = false; }
            at = next;
        }
    }
    if !present { return Coding.None; }
    if chunked == 1 && others == 0 { return Coding.Chunked; }
    return if chunked == 1 && last { Coding.ChunkedLast } else { Coding.Other };
}

// ---- authorities and targets

let UNRESERVED = unreserved();
fn unreserved() -> bool[256] {
    var set: bool[256] = [false; 256];
    for c in "-._~!$&'()*+,;=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" { set[c] = true; }
    return set;
}

fn is_host(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    if s[0] == '[' {
        if s.len < 4 || s[s.len - 1] != ']' { return false; }
        guard find(s, ":") > 0 else { return false; }
        return all(s[1..s.len - 1]) { ascii::hex_value(it) >= 0 || it == ':' || it == '.' };
    }
    var i = 0;
    while i < s.len {
        if s[i] == '%' {
            if i + 2 >= s.len || ascii::hex_value(s[i + 1]) < 0 || ascii::hex_value(s[i + 2]) < 0 { return false; }
            i += 3;
        } else {
            if !UNRESERVED[s[i]] { return false; }
            i += 1;
        }
    }
    return true;
}

// Splits host:port. The port is -1 without a colon and -2 if it is no number
// from 0 to 65535. An empty port behind the colon is -1.
fn split_authority(s: const u8[:]) -> const u8[:], i64 {
    let from = if s.len > 0 && s[0] == '[' { max(position(s, ']'), 0) } else { 0 };
    let k = position(s[from..], ':');
    if k < 0 { return s, -1; }
    let digits = s[from + k + 1..];
    let host = s[..from + k];
    if digits.len == 0 { return host, -1; }
    if !is_digits(digits) { return host, -2; }
    var n = 0;
    for c in digits { n = min(n * 10 + (c - '0'), 65536); }
    return host, if n > 65535 { -2 } else { n };
}

fn is_authority(s: const u8[:]) -> bool {
    let host, port = split_authority(s);
    return is_host(host) && port != -2;
}

enum Method { Other, Connect, Head, Options, Trace }

struct Request {
    method:         Method,
    minor:          u8,     // of the version that the client sent
    name:           Range,  // the method as written
    target:         Range,
    userinfo:       Range,  // with its @, inside the target
    authority:      Range,  // host and port, from the target or from Host
    path:           Range,  // path and query, empty for authority form
    absolute:       bool,
    close:          bool,
    expects:        bool,
    unknown_coding: bool,
    body:           Framing,
    length:         i64,
}

fn version_minor(s: const u8[:]) -> i64 {
    if s.len != 8 || !starts_with(s, "HTTP/1.") || !ascii::is_digit(s[7]) { return -1; }
    return s[7] - '0';
}

// Takes a whole request head apart. For a fault the method is still right if the
// request line was, because a HEAD gets an answer without a body.
fn read_request(text: const u8[:], r: Request&) -> Fault {
    r = Request { .. };
    let line, rest = line_at(text, 0);
    let whole = of(text, line);
    let a = position(whole, ' ');
    // Whatever ends the target besides a space is not allowed in it.
    var end = a + 1;
    while end < whole.len && VISIBLE[whole[end]] { end += 1; }
    let b = if a < 0 || end == whole.len || whole[end] != ' ' { -1 } else { end - a - 1 };
    if a <= 0 || b <= 0 { return Fault.Syntax; }
    r.name = Range { 0, a };
    r.target = Range { a + 1, a + 1 + b };
    let minor = version_minor(whole[a + b + 2..]);
    let name = of(text, r.name);
    let target = of(text, r.target);
    if minor < 0 || !is_token(name) { return Fault.Syntax; }
    r.minor = minor as! u8;
    r.method = if name == "CONNECT" { Method.Connect } else if name == "HEAD" { Method.Head }
        else if name == "OPTIONS" { Method.Options } else if name == "TRACE" { Method.Trace }
        else { Method.Other };

    let fault = read_fields(text, rest, true);
    if fault != Fault.None { return fault; }
    let hosts = count_named(Name.Host);
    if hosts > 1 || (hosts == 0 && minor > 0) { return Fault.Syntax; }
    var host = Range { 0, 0 };
    if hosts == 1 {
        host = fields[first_named(Name.Host)].value;
        if host.to > host.from && !is_authority(of(text, host)) { return Fault.Syntax; }
    }
    if !read_target(text, r, host) { return Fault.Syntax; }

    let coding = transfer_coding(text);
    let length = content_length(text);
    if length == -2 || (coding != Coding.None && (length >= 0 || minor == 0)) { return Fault.Syntax; }
    if r.method == Method.Connect && (coding != Coding.None || length > 0 || count_named(Name.ContentLength) > 1) {
        return Fault.Syntax;
    }
    if coding == Coding.ChunkedLast { r.unknown_coding = true; }
    if coding != Coding.None && coding != Coding.Chunked { return Fault.Syntax; }
    r.body = if coding == Coding.Chunked { Framing.Chunked } else if length > 0 { Framing.Length } else { Framing.None };
    r.length = length;
    r.close = minor == 0 || lists(text, Name.Connection, "close");
    r.expects = lists(text, Name.Expect, "100-continue");
    return Fault.None;
}

fn read_target(text: const u8[:], r: Request&, host: Range) -> bool {
    let t = of(text, r.target);
    let base = r.target.from;
    if r.method == Method.Connect {
        let name, port = split_authority(t);
        r.authority = r.target;
        return is_host(name) && port > 0;
    }
    if t[0] == '/' {
        r.authority = host;
        r.path = r.target;
        return host.to > host.from;
    }
    if t == "*" {
        r.authority = host;
        r.path = r.target;
        return r.method == Method.Options && host.to > host.from;
    }
    if t.len < 8 || !same(t[..7], "http://") { return false; }
    let tail = t[7..];
    let k = find_index(tail) { it == '/' || it == '?' || it == '#' };
    let end = if k < 0 { t.len } else { 7 + k };
    let at = rfind(t[7..end], "@");
    let from = 7 + at + 1;
    r.userinfo = Range { base + 7, base + from };
    r.authority = Range { base + from, base + end };
    r.path = Range { base + end, r.target.to };
    r.absolute = true;
    return is_authority(t[from..end]) && (end == t.len || t[end] != '#');
}

struct Response {
    status: i64,
    minor:  u8,
    reason: Range,
    body:   Framing,
    length: i64,
    close:  bool,
    both:   bool,       // Transfer-Encoding and Content-Length
}

// Takes a whole response head apart. head_only is a response without content by
// its request (HEAD). connected means that a 2xx begins a tunnel.
fn read_response(text: const u8[:], head_only: bool, connected: bool, r: Response&) -> Fault {
    r = Response { .. };
    let line, rest = line_at(text, 0);
    let s = of(text, line);
    if s.len < 12 || s[8] != ' ' || (s.len > 12 && s[12] != ' ') { return Fault.Syntax; }
    let minor = version_minor(s[..8]);
    if minor < 0 || !is_digits(s[9..12]) || !is_text(s) { return Fault.Syntax; }
    r.minor = minor as! u8;
    let status, ok = parse_int(s[9..12]);
    r.status = status;
    r.reason = Range { line.from + min(13, s.len), line.to };
    if !ok || status < 100 || status > 599 || status == 101 { return Fault.Syntax; }
    let fault = read_fields(text, rest, false);
    if fault != Fault.None { return fault; }
    let coding = transfer_coding(text);
    if minor == 0 && coding != Coding.None { return Fault.Syntax; }
    r.close = minor == 0 || lists(text, Name.Connection, "close");
    if connected && status / 100 == 2 { return Fault.None; }
    let length = content_length(text);
    if length == -2 { return Fault.Length; }
    r.both = coding != Coding.None && length >= 0;
    r.length = length;
    if head_only || status < 200 || status == 204 || status == 304 {
        r.body = Framing.None;
    } else if coding == Coding.Other || coding == Coding.ChunkedLast {
        return Fault.Syntax;
    } else if coding == Coding.Chunked {
        r.body = Framing.Chunked;
    } else if length >= 0 {
        r.body = if length == 0 { Framing.None } else { Framing.Length };
    } else {
        r.body = Framing.Close;
        r.close = true;
    }
    return Fault.None;
}

// ---- the chunked coding

enum Part { Size, Extension, SizeLf, Data, DataCr, DataLf, Trailer, TrailerLine, TrailerLf, EndLf, Done, Bad }

struct Chunks { part: Part, digits: u8, left: i64, side: i64 }

// Bytes of the extensions of one chunk, or of all trailers. They are read and dropped.
const SIDE_LIMIT = 65536;

// Decodes the next bytes. Appends content to out as it comes, and gives how many
// bytes it used: all of them, unless the body ended or is wrong.
fn decode(c: Chunks&, bytes: const u8[:], out: u8[>..<]&) -> i64 {
    var i = 0;
    while i < bytes.len {
        if c.part == Part.Data {
            let n = min(c.left, bytes.len - i);
            out.append(bytes[i..i + n]);
            c.left -= n;
            i += n;
            if c.left == 0 { c.part = Part.DataCr; }
            continue;
        }
        if c.part == Part.Done || c.part == Part.Bad { return i; }
        c.part = after(c, bytes[i]);
        i += 1;
    }
    return i;
}

fn after(c: Chunks&, b: u8) -> Part {
    match c.part {
        Size => {
            let d = ascii::hex_value(b);
            if d >= 0 {
                if c.digits >= 15 && c.left > 0 { return Part.Bad; }
                c.left = c.left * 16 + d;
                c.digits = min(c.digits + 1, 200);
                return Part.Size;
            }
            if c.digits == 0 { return Part.Bad; }
            return if b == '\r' { Part.SizeLf } else if b == ';' || b == ' ' || b == 9 { Part.Extension }
                else { Part.Bad };
        },
        Extension => {
            c.side += 1;
            if b == '\r' { return Part.SizeLf; }
            return if c.side > SIDE_LIMIT || (b < 32 && b != 9) || b == 127 { Part.Bad } else { Part.Extension };
        },
        SizeLf => {
            c.digits = 0;
            c.side = 0;
            if b != '\n' { return Part.Bad; }
            return if c.left == 0 { Part.Trailer } else { Part.Data };
        },
        DataCr => if b == '\r' { Part.DataLf } else { Part.Bad },
        DataLf => if b == '\n' { Part.Size } else { Part.Bad },
        Trailer => if b == '\r' { Part.EndLf } else if TCHAR[b] { Part.TrailerLine } else { Part.Bad },
        TrailerLine => {
            c.side += 1;
            if b == '\r' { return Part.TrailerLf; }
            return if c.side > SIDE_LIMIT || (b < 32 && b != 9) || b == 127 { Part.Bad } else { Part.TrailerLine };
        },
        TrailerLf => if b == '\n' { Part.Trailer } else { Part.Bad },
        EndLf => if b == '\n' { Part.Done } else { Part.Bad },
        Data, Done, Bad => c.part,
    }
}

// Appends the content as one chunk.
fn encode(content: const u8[:], out: u8[>..<]&) {
    if content.len == 0 { return; }
    var digits: u8[..16] = [];
    format_uint(digits, content.len as u64, 16);
    out.append(digits);
    out.append("\r\n");
    out.append(content);
    out.append("\r\n");
}
