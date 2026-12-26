fn parse_head(raw: &[u8]) -> Result<(String, String, Vec<(String, Vec<u8>)>, usize), String> {
    let mut headers = vec![httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(raw) {
        Ok(httparse::Status::Complete(n)) => {
            let method = req.method.unwrap_or("").to_string();
            let path = req.path.unwrap_or("").to_string();
            let hs = req.headers.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect();
            Ok((method, path, hs, n))
        }
        Ok(httparse::Status::Partial) => Err("partial".into()),
        Err(e) => Err(format!("httparse-error: {e}")),
    }
}

fn parse_response(raw: &[u8]) -> Result<(u16, Vec<(String, Vec<u8>)>, usize), String> {
    let mut headers = vec![httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(raw) {
        Ok(httparse::Status::Complete(n)) => {
            let code = resp.code.unwrap_or(0);
            let hs = resp.headers.iter().map(|h| (h.name.to_string(), h.value.to_vec())).collect();
            Ok((code, hs, n))
        }
        Ok(httparse::Status::Partial) => Err("partial".into()),
        Err(e) => Err(format!("httparse-error: {e}")),
    }
}

fn parse_chunked(mut body: &[u8]) -> Result<(Vec<(usize, String, Vec<u8>)>, Vec<(String, String)>), String> {
    let mut chunks = Vec::new();
    let mut trailers = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n").ok_or("chunk size missing CRLF")?;
        let line = std::str::from_utf8(&body[..line_end]).map_err(|_| "bad size line")?;
        let (size_hex, ext) = match line.split_once(';') { Some((a, b)) => (a, b.to_string()), None => (line, String::new()) };
        let size = usize::from_str_radix(size_hex.trim(), 16).map_err(|_| "bad chunk size")?;
        body = &body[line_end + 2..];
        if size == 0 {
            while body.len() >= 2 && &body[..2] != b"\r\n" {
                let e = body.windows(2).position(|w| w == b"\r\n").ok_or("trailer missing CRLF")?;
                let l = std::str::from_utf8(&body[..e]).map_err(|_| "bad trailer")?;
                let (n, v) = l.split_once(':').ok_or("trailer no colon")?;
                trailers.push((n.to_string(), v.trim_start().to_string()));
                body = &body[e + 2..];
            }
            break;
        }
        if body.len() < size + 2 { return Err("chunk truncated".into()); }
        let data = body[..size].to_vec();
        if &body[size..size + 2] != b"\r\n" { return Err("chunk missing CRLF".into()); }
        body = &body[size + 2..];
        chunks.push((size, ext, data));
    }
    Ok((chunks, trailers))
}

fn semantics(method: Option<&str>, headers: &[(String, Vec<u8>)]) -> Result<(), String> {
    let has_host = headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host"));
    if method != Some("CONNECT") && !has_host { return Err("missing Host (semantic)".into()); }
    let mut cl: Option<u64> = None;
    let mut te = false;
    for (n, v) in headers {
        if n.eq_ignore_ascii_case("content-length") {
            for part in String::from_utf8_lossy(v).split(',') {
                let p = part.trim();
                let val: u64 = p.parse().map_err(|_| "invalid Content-Length (semantic)".to_string())?;
                if let Some(prev) = cl { if prev != val { return Err("conflicting Content-Length (semantic)".into()); } }
                cl = Some(val);
            }
        }
        if n.eq_ignore_ascii_case("transfer-encoding") && String::from_utf8_lossy(v).to_ascii_lowercase().contains("chunked") { te = true; }
    }
    if te && cl.is_some() { return Err("TE+CL conflict (semantic)".into()); }
    Ok(())
}

fn show_head(label: &str, raw: &[u8]) {
    print!("{label}: ");
    match parse_head(raw) {
        Err(e) => println!("httparse REJECT {e}"),
        Ok((m, p, hs, n)) => {
            let sem = semantics(Some(&m), &hs);
            println!("httparse ACCEPT method={m} path={p} bytes={n} headers(order/case)={:?} semantics={:?}",
                hs.iter().map(|(n, v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>(), sem);
        }
    }
}

fn main() {
    let head = b"GET /path HTTP/1.1\r\nX-Mixed: one\r\nx-multi: two\r\nHost: example\r\nX-Mixed: three\r\n\r\n";
    show_head("valid-interleaved-duplicates", head);

    let chunked = b"POST /upload HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: one\r\nx-trailer: two\r\n\r\n";
    match parse_head(chunked) {
        Ok((_, _, hs, n)) => {
            println!("chunked-head: httparse ACCEPT body_offset={n} headers={:?}", hs.iter().map(|(n,v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>());
            match parse_chunked(&chunked[n..]) {
                Ok((chunks, trailers)) => println!("chunked-framing(ours): chunks={:?} trailers={:?}", chunks.iter().map(|(sz, ext, d)| format!("size={sz} ext={ext:?} data={:?}", String::from_utf8_lossy(d))).collect::<Vec<_>>(), trailers),
                Err(e) => println!("chunked-framing(ours): REJECT {e}"),
            }
        }
        Err(e) => println!("chunked-head: REJECT {e}"),
    }

    let resp = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nX-Mixed: A\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-mixed: b\r\n\r\nhi";
    let mut off = 0;
    let mut i = 0;
    while off < resp.len() {
        match parse_response(&resp[off..]) {
            Ok((code, hs, n)) => {
                println!("response[{i}]: httparse ACCEPT code={code} headers={:?} bytes={n}", hs.iter().map(|(n,v)| format!("{n}: {}", String::from_utf8_lossy(v))).collect::<Vec<_>>());
                off += n; i += 1;
                if code >= 200 { break; }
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
    for (name, raw) in cases { show_head(name, raw); }
}
