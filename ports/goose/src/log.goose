// One JSON object for each line on stderr, written with one write.
import std;
import os;
import clock;
import sys;
namespace log;

var record:  u8[>..<] = [];
var verbose: bool     = false;

fn quote(s: const u8[:]) {
    record.push('"');
    for c in s {
        if c == '"' || c == '\\' { record.push('\\'); record.push(c); }
        else if c == '\n' { record.append("\\n"); }
        else if c == '\r' { record.append("\\r"); }
        else if c == 9 { record.append("\\t"); }
        else if c < 32 || c >= 127 {
            // An octet above 0x7F stands for itself, as in Latin-1, so any octets make valid JSON.
            var hex: u8[..8] = [];
            format_int(hex, c, 16, 4, '0');
            record.append("\\u");
            record.append(hex);
        }
        else { record.push(c); }
    }
    record.push('"');
}

fn begin(level: const u8[:], message: const u8[:]) {
    record.clear();
    record.append("{\"time\":\"");
    record.append(clock::rfc3339(time_ns()));
    record.append("\",\"level\":\"");
    record.append(level);
    record.append("\",\"msg\":");
    quote(message);
}

fn key(name: const u8[:]) {
    record.append(",\"");
    record.append(name);
    record.append("\":");
}

fn text(name: const u8[:], value: const u8[:]) { key(name); quote(value); }

fn number(name: const u8[:], value: i64) {
    key(name);
    var digits: u8[..24] = [];
    format_int(digits, value);
    record.append(digits);
}

fn end() {
    record.append("}\n");
    var at = 0;
    while at < record.len {
        let n = sys::write(2, record[at], (record.len - at) as u64);
        if n <= 0 { return; }
        at += n;
    }
}

fn info(message: const u8[:]) { begin("INFO", message); end(); }
fn warn(message: const u8[:]) { begin("WARN", message); end(); }
