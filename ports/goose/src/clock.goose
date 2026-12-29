// Dates in the two forms that the proxy writes.
import std;
import os;
namespace clock;

struct Civil { year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, weekday: i64 }

// The proleptic Gregorian date of a count of seconds since 1970, in UTC.
fn civil(seconds: i64) -> Civil {
    let days = div_euclid(seconds, 86400);
    let rest = seconds % 86400;
    let z = days + 719468;
    let era = div_euclid(z, 146097);
    let doe = z % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    return Civil {
        year: yoe + era * 400 + (if month <= 2 { 1 } else { 0 }), month: month, day: doy - (153 * mp + 2) / 5 + 1,
        hour: rest / 3600, minute: rest / 60 % 60, second: rest % 60, weekday: (days + 4) % 7,
    };
}

fn two<B>(out: B&, v: i64) { format_int(out, v, 10, 2, '0'); }

// 2026-12-29T08:12:31.123456789Z
fn rfc3339(ns: i64) -> u8[..40] {
    let t = civil(div_euclid(ns, 1000000000));
    var out: u8[..40] = [];
    format_int(out, t.year, 10, 4, '0');
    out.push('-');
    two(out, t.month);
    out.push('-');
    two(out, t.day);
    out.push('T');
    two(out, t.hour);
    out.push(':');
    two(out, t.minute);
    out.push(':');
    two(out, t.second);
    out.push('.');
    format_int(out, ns % 1000000000, 10, 9, '0');
    out.push('Z');
    return out;
}

let DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
let MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

// Tue, 15 Nov 1994 08:12:31 GMT
fn imf(seconds: i64) -> u8[..32] {
    let t = civil(seconds);
    var out: u8[..32] = [];
    format(out, DAYS[t.weekday], ", ");
    two(out, t.day);
    format(out, " ", MONTHS[t.month - 1], " ", t.year, " ");
    two(out, t.hour);
    out.push(':');
    two(out, t.minute);
    out.push(':');
    two(out, t.second);
    out.append(" GMT");
    return out;
}

// 19941115081231Z
fn kerberos(out: u8[>..]&, seconds: i64) {
    let t = civil(seconds);
    format_int(out, t.year, 10, 4, '0');
    two(out, t.month);
    two(out, t.day);
    two(out, t.hour);
    two(out, t.minute);
    two(out, t.second);
    out.push('Z');
}

var second:  i64      = -1;
var written: u8[..32] = "";

// The date is written once for each second.
fn date() -> u8[..32] {
    let now = time_ns() / 1000000000;
    if now != second { written = imf(now); second = now; }
    return written;
}
