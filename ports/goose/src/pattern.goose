// The last head of its kind, as it came and as it went on. A head that differs from it
// only in places where every value is treated alike goes on without a parser.
import std;
import http;
import clock;
namespace pattern;

const HEAD = 2048;      // bytes of a head that is kept
const SPOTS = 32;
const GAPS = 6;
const PATIENCE = 4;

// What may stand in a spot. Fixed is a field with a rule of its own.
enum Rule { Fixed, Path, Value, Length }

// A place where a head may differ from the last one: the path behind its first slash,
// or the value of a field. put is the place in the head that goes on, -1 for none.
struct Spot { at: http::Range, put: i64, rule: Rule, open: bool }

// An open spot. from is a place in came, and put one in went.
struct Gap { from: i64, put: i64, rule: Rule }

// Both heads without the content of the open spots.
struct Form {
    came:  u8[..HEAD],
    went:  u8[..HEAD + 512],
    spots: Spot[..SPOTS],
    gaps:  Gap[..GAPS],     // as they come
    order: i64[..GAPS],     // as they go on
    dated: i64,             // where a date of the proxy's own stands in went, -1 for none
    fails: i64,             // heads in a row that did not fit
}

// The spots of the head that was just parsed and written.
var spots: Spot[..SPOTS] = [];
var many:  bool          = false;

fn start() { spots.clear(); many = false; }

fn note(at: http::Range, put: i64, rule: Rule) {
    if spots.len == SPOTS { many = true; return; }
    spots.push(Spot { at: at, put: put, rule: rule, open: false });
}

// The values of the fields. A field that was dropped has no place in the head that goes on.
fn note_field(f: const http::Field&, put: i64) {
    let rule = match f.kind {
        Other, Date => Rule.Value,
        ContentLength => Rule.Length,
        _ => Rule.Fixed,
    };
    note(f.value, put, rule);
}

// The one field that is dropped and written anew with the same value.
fn note_length(put: i64) {
    let lengths = count(spots) { it.rule == Rule.Length };
    if lengths != 1 { return; }
    for i in spots.len { if spots[i].rule == Rule.Length { spots[i].put = put; } }
}

// How many of the first bytes are all in the set.
fn span(set: const bool[256]&, s: const u8[:]) -> i64 {
    for c, i in s { if !set[c] { return i; } }
    return s.len;
}

// Where the content of a gap ends that begins at the offset, -1 if it does not fit.
fn end_of(rule: Rule, s: const u8[:], from: i64) -> i64 {
    if rule == Rule.Path { return from + span(http::VISIBLE, s[from..]); }
    if rule == Rule.Length {
        var i = from;
        while i < s.len && ascii::is_digit(s[i]) { i += 1; }
        return if i == from || i - from > 15 || s[from] == '0' { -1 } else { i };
    }
    let end = from + span(http::TEXT, s[from..]);
    return if end > from && (http::is_blank(s[from]) || http::is_blank(s[end - 1])) { -1 } else { end };
}

// The content of the gaps of the last head that did fit.
var found: http::Range[GAPS] = [http::Range { 0, 0 }; GAPS];

// The length of the head at the start of the bytes, -1 if it is not of this form.
fn fits(f: const Form&, s: const u8[:]) -> i64 {
    if f.came.len == 0 { return -1; }
    var at = 0;
    var came = 0;
    for g, i in f.gaps {
        let n = g.from - came;
        if s.len - at < n || s[at..at + n] != f.came[came..g.from] { return -1; }
        at += n;
        let end = end_of(g.rule, s, at);
        if end < 0 { return -1; }
        found[i] = http::Range { at, end };
        at = end;
        came = g.from;
    }
    let n = f.came.len - came;
    if s.len - at < n || s[at..at + n] != f.came[came..] { return -1; }
    return at + n;
}

// Writes the head that goes on for the one that did fit.
fn fill(f: const Form&, s: const u8[:], out: u8[>..<]&) {
    out.clear();
    var at = 0;
    if f.dated >= 0 {
        out.append(f.went[..f.dated]);
        out.append(clock::date());
        at = f.dated;
    }
    for i in f.order {
        out.append(f.went[at..f.gaps[i].put]);
        out.append(http::of(s, found[i]));
        at = f.gaps[i].put;
    }
    out.append(f.went[at..]);
}

// The number in the gap of a Content-Length, or the one that is given.
fn length(f: const Form&, s: const u8[:], fixed: i64) -> i64 {
    for g, i in f.gaps {
        if g.rule != Rule.Length { continue; }
        let n, ok = parse_int(http::of(s, found[i]));
        assert(ok);
        return n;
    }
    return fixed;
}

// Whether all that stands between the spots is the same in both heads.
fn alike(f: const Form&, s: const u8[:]) -> bool {
    if f.spots.len != spots.len { return false; }
    var here = 0;
    var there = 0;
    for a, i in f.spots {
        let b = spots[i];
        if a.rule != b.rule || f.came[there..a.at.from] != s[here..b.at.from] { return false; }
        there = a.at.to;
        here = b.at.to;
    }
    return f.came[there..] == s[here..];
}

// Keeps the head that was just parsed and written. What differs from the last one
// becomes a gap, and a gap stays one as long as the rest is alike. After some heads that
// did not fit it looks only now and then.
fn learn(f: Form&, s: const u8[:], out: const u8[:], dated: i64) -> bool {
    f.fails += 1;
    if f.fails > PATIENCE && f.fails % 16 > 2 { return false; }
    if many || s.len > HEAD || out.len > HEAD + 512 { return false; }
    let same = alike(f, s);
    var open = 0;
    for i in spots.len {
        let b = spots[i];
        if !same || b.rule == Rule.Fixed || b.put < 0 || open == GAPS { continue; }
        if end_of(b.rule, s, b.at.from) != b.at.to { continue; }
        spots[i].open = f.spots[i].open || http::of(f.came, f.spots[i].at) != http::of(s, b.at);
        if spots[i].open { open += 1; }
    }
    keep(f, s, out, dated);
    return true;
}

fn keep(f: Form&, s: const u8[:], out: const u8[:], dated: i64) {
    f.came.clear();
    f.spots.clear();
    f.gaps.clear();
    f.order.clear();
    var at = 0;
    for b in spots {
        f.came.append(s[at..b.at.from]);
        let from = f.came.len;
        if b.open { f.gaps.push(Gap { from: from, put: b.put, rule: b.rule }); }
        else { f.came.append(http::of(s, b.at)); }
        f.spots.push(Spot { at: http::Range { from, f.came.len }, put: b.put, rule: b.rule, open: b.open });
        at = b.at.to;
    }
    f.came.append(s[at..]);
    for g, i in f.gaps {
        var k = f.order.len;
        f.order.push(i);
        while k > 0 && f.gaps[f.order[k - 1]].put > g.put { f.order[k] = f.order[k - 1]; k -= 1; }
        f.order[k] = i;
    }
    f.went.clear();
    at = 0;
    f.dated = dated;
    if dated >= 0 { f.went.append(out[..dated]); at = dated + clock::date().len; }
    for i in f.order {
        let put = f.gaps[i].put;
        f.went.append(out[at..put]);
        f.gaps[i].put = f.went.len;
        at = put + open_size(i);
    }
    f.went.append(out[at..]);
}

// The bytes of a gap in the head that was just parsed.
fn open_size(gap: i64) -> i64 {
    var k = gap;
    for b in spots {
        if !b.open { continue; }
        if k == 0 { return b.at.to - b.at.from; }
        k -= 1;
    }
    return 0;
}
