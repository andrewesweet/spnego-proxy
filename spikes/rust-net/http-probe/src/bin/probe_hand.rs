// Minimal strict HTTP/1.1 head+chunk framing, written by hand, zero dependencies.
#[derive(Debug)]
struct Head {
    first: String,
    headers: Vec<(String, Vec<u8>)>,
    len: usize,
}

fn is_tchar(b: u8) -> bool {
    matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' |
        b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}

fn parse_head(buf: &[u8], response: bool) -> Result<Head, &'static str> {
    let mut i = 0;
    let line_end = loop {
        if i + 1 >= buf.len() { return Err("incomplete"); }
        if buf[i] == b'\r' { if buf[i + 1] == b'\n' { break i; } return Err("bare CR in start line"); }
        if buf[i] == b'\n' { return Err("bare LF in start line"); }
        if buf[i] < 0x20 || buf[i] == 0x7f { return Err("CTL in start line"); }
        i += 1;
    };
    let first = std::str::from_utf8(&buf[..line_end]).map_err(|_| "non-UTF8 start line")?;
    if response {
        let mut parts = first.splitn(3, ' ');
        let ver = parts.next().ok_or("missing version")?;
        let code = parts.next().ok_or("missing status")?;
        if !ver.starts_with("HTTP/1.") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) { return Err("bad status line"); }
        if let Some(reason) = parts.next() { if reason.bytes().any(|b| b < 0x20 && b != b'\t') { return Err("CTL in reason"); } }
    } else {
        let mut parts = first.splitn(3, ' ');
        let method = parts.next().unwrap_or("");
        let target = parts.next().ok_or("missing target")?;
        let ver = parts.next().ok_or("missing version")?;
        if method.is_empty() || !method.bytes().all(is_tchar) { return Err("bad method token"); }
        if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) { return Err("bad request target"); }
        if ver != "HTTP/1.1" && ver != "HTTP/1.0" { return Err("unsupported HTTP version"); }
    }
    let mut pos = line_end + 2;
    let mut headers = Vec::new();
    loop {
        if pos >= buf.len() { return Err("incomplete headers"); }
        if buf[pos] == b'\r' {
            if pos + 1 >= buf.len() { return Err("incomplete terminator"); }
            if buf[pos + 1] != b'\n' { return Err("bare CR in header terminator"); }
            pos += 2;
            break;
        }
        if buf[pos] == b'\n' { return Err("bare LF header line"); }
        if buf[pos] == b' ' || buf[pos] == b'\t' { return Err("obs-fold rejected"); }
        let start = pos;
        let colon = loop {
            if pos >= buf.len() { return Err("incomplete header name"); }
            match buf[pos] {
                b':' => break pos,
                b'\r' | b'\n' => return Err("header line missing colon"),
                b if is_tchar(b) => pos += 1,
                _ => return Err("non-tchar in header name"),
            }
        };
        let name = std::str::from_utf8(&buf[start..colon]).map_err(|_| "non-UTF8 header name")?.to_string();
        pos = colon + 1;
        while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') { pos += 1; }
        let vstart = pos;
        loop {
            if pos >= buf.len() { return Err("incomplete header value"); }
            match buf[pos] {
                b'\r' => {
                    if pos + 1 >= buf.len() { return Err("incomplete header CRLF"); }
                    if buf[pos + 1] != b'\n' { return Err("bare CR in header value"); }
                    break;
                }
                b'\n' => return Err("bare LF in header value"),
                b'\t' => pos += 1,
                b if b >= 0x20 && b != 0x7f => pos += 1,
                _ => return Err("CTL in header value"),
            }
        }
        let mut vend = pos;
        while vend > vstart && (buf[vend - 1] == b' ' || buf[vend - 1] == b'\t') { vend -= 1; }
        headers.push((name, buf[vstart..vend].to_vec()));
        pos += 2;
    }
    Ok(Head { first: first.to_string(), headers, len: pos })
}

fn parse_chunked(mut body: &[u8]) -> Result<(Vec<(usize, String, Vec<u8>)>, Vec<(String, Vec<u8>)>), &'static str> {
    let mut chunks = Vec::new();
    let mut trailers = Vec::new();
    loop {
        let mut i = 0;
        while i < body.len() && body[i] != b'\r' {
            if body[i] == b'\n' { return Err("bare LF in chunk line"); }
            if body[i] < 0x21 || body[i] == 0x7f { return Err("CTL in chunk line"); }
            i += 1;
        }
        if i + 1 >= body.len() || body[i + 1] != b'\n' { return Err("chunk line not CRLF"); }
        let line = std::str::from_utf8(&body[..i]).map_err(|_| "non-UTF8 chunk line")?;
        let (sz, ext) = match line.split_once(';') { Some((a, b)) => (a, b.to_string()), None => (line, String::new()) };
        if sz.is_empty() || !sz.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("invalid chunk size"); }
        let size = usize::from_str_radix(sz, 16).map_err(|_| "chunk size overflow")?;
        body = &body[i + 2..];
        if size == 0 {
            loop {
                if body.len() < 2 { return Err("incomplete trailers"); }
                if &body[..2] == b"\r\n" { body = &body[2..]; break; }
                let e = body.windows(2).position(|w| w == b"\r\n").ok_or("unterminated trailer")?;
                let l = std::str::from_utf8(&body[..e]).map_err(|_| "non-UTF8 trailer")?;
                let (n, v) = l.split_once(':').ok_or("trailer missing colon")?;
                if n.is_empty() || !n.bytes().all(is_tchar) { return Err("bad trailer name"); }
                trailers.push((n.to_string(), v.trim_matches(|c| c == ' ' || c == '\t').as_bytes().to_vec()));
                body = &body[e + 2..];
            }
            break;
        }
        if body.len() < size + 2 { return Err("chunk truncated"); }
        if &body[size..size + 2] != b"\r\n" { return Err("chunk data not CRLF terminated"); }
        chunks.push((size, ext, body[..size].to_vec()));
        body = &body[size + 2..];
    }
    if !body.is_empty() { return Err("garbage after chunked body"); }
    Ok((chunks, trailers))
}

fn semantics(first: &str, headers: &[(String, Vec<u8>)], response: bool) -> Result<(), &'static str> {
    if response { return Ok(()); }
    let method = first.split(' ').next().unwrap_or("");
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) && method != "CONNECT" { return Err("missing Host"); }
    let mut cl: Option<u64> = None;
    let mut te = false;
    for (n, v) in headers {
        if n.eq_ignore_ascii_case("content-length") {
            for part in String::from_utf8_lossy(v).split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) { return Err("invalid Content-Length"); }
                let val: u64 = p.parse().map_err(|_| "invalid Content-Length")?;
                if let Some(prev) = cl { if prev != val { return Err("conflicting Content-Length"); } }
                cl = Some(val);
            }
        }
        if n.eq_ignore_ascii_case("transfer-encoding") {
            if String::from_utf8_lossy(v).to_ascii_lowercase().split(',').any(|s| s.trim() == "chunked") { te = true; }
        }
    }
    if te && cl.is_some() { return Err("TE+CL conflict"); }
    Ok(())
}

fn show_head(label: &str, raw: &[u8], response: bool) {
    print!("{label}: ");
    match parse_head(raw, response) {
        Err(e) => println!("hand REJECT {e}"),
        Ok(h) => {
            let sem = semantics(&h.first, &h.headers, response);
            println!("hand ACCEPT first={:?} headers(order/case)={:?} semantics={:?}", h.first,
                h.headers.iter().map(|(n, v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>(), sem);
        }
    }
}

fn main() {
    let head = b"GET /path HTTP/1.1\r\nX-Mixed: one\r\nx-multi: two\r\nHost: example\r\nX-Mixed: three\r\n\r\n";
    show_head("valid-interleaved-duplicates", head, false);

    let chunked = b"POST /upload HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: one\r\nx-trailer: two\r\n\r\n";
    match parse_head(chunked, false) {
        Ok(h) => {
            println!("chunked-head: hand ACCEPT body_offset={} headers={:?}", h.len, h.headers.iter().map(|(n,v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>());
            match parse_chunked(&chunked[h.len..]) {
                Ok((chunks, trailers)) => println!("chunked-framing: chunks={:?} trailers={:?}", chunks.iter().map(|(sz, ext, d)| format!("size={sz} ext={ext:?} data={:?}", String::from_utf8_lossy(d))).collect::<Vec<_>>(), trailers.iter().map(|(n,v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>()),
                Err(e) => println!("chunked-framing: REJECT {e}"),
            }
        }
        Err(e) => println!("chunked-head: REJECT {e}"),
    }

    let resp = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nX-Mixed: A\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-mixed: b\r\n\r\nhi";
    let mut off = 0; let mut i = 0;
    while off < resp.len() {
        match parse_head(&resp[off..], true) {
            Ok(h) => {
                println!("response[{i}]: hand ACCEPT first={:?} headers={:?} bytes={}", h.first, h.headers.iter().map(|(n,v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>(), h.len);
                off += h.len; i += 1;
                if i == 2 { break; }
            }
            Err(e) => { println!("response[{i}]: REJECT {e}"); break; }
        }
    }

    let cases: &[(&str, &[u8])] = &[
        ("bare-lf", b"GET / HTTP/1.1\nHost: x\n\n"),
        ("bare-cr-in-value", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\rb\r\n\r\n"),
        ("nul-in-value", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\0b\r\n\r\n"),
        ("obs-fold", b"GET / HTTP/1.1\r\nHost: x\r\nX-A: one\r\n two\r\n\r\n"),
        ("space-before-colon", b"GET / HTTP/1.1\r\nHost : x\r\n\r\n"),
        ("bad-tchar-name", b"GET / HTTP/1.1\r\nHost: x\r\nX(Y): z\r\n\r\n"),
        ("double-space-reqline", b"GET  / HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("no-host", b"GET / HTTP/1.1\r\n\r\n"),
        ("bad-content-length", b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n"),
        ("te-cl-conflict", b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"),
        ("trailing-ows-raw", b"GET / HTTP/1.1\r\nHost: x\r\nX-Trail: v  \r\n\r\n"),
    ];
    for (name, raw) in cases { show_head(name, raw, false); }
}
