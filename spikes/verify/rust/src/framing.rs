//! P1: RFC 9112 section 6 request body framing decision over a header list.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Invalid,
    None,
    Length(u64),
    Chunked,
}

#[derive(Debug, Clone)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// Decide request body framing from a header list. The planted bug is in
/// `bug_accept_differing_cl`: differing duplicate Content-Length values are
/// accepted (the first wins) instead of rejected.
pub fn decide(headers: &[Header], bug_accept_differing_cl: bool) -> Framing {
    let mut cl: Vec<&str> = Vec::new();
    let mut te: Vec<&str> = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            cl.push(&h.value);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            te.push(&h.value);
        }
    }
    if !cl.is_empty() && !te.is_empty() {
        return Framing::Invalid;
    }
    if !te.is_empty() {
        let mut tokens: Vec<String> = Vec::new();
        for value in te {
            for part in value.split(',') {
                let tok = part.trim_matches(|c| c == ' ' || c == '\t');
                if tok.is_empty() {
                    return Framing::Invalid;
                }
                for b in tok.bytes() {
                    if b <= b' '
                        || b >= 0x7f
                        || b"\"(),/:;<=>?@[\\]{}".contains(&b)
                    {
                        return Framing::Invalid;
                    }
                }
                tokens.push(tok.to_ascii_lowercase());
            }
        }
        if tokens.is_empty() || tokens.last().map(String::as_str) != Some("chunked") {
            return Framing::Invalid;
        }
        if tokens[..tokens.len() - 1].iter().any(|t| t == "chunked") {
            return Framing::Invalid;
        }
        return Framing::Chunked;
    }
    if !cl.is_empty() {
        let mut seen = false;
        let mut want = 0u64;
        for value in cl {
            for part in value.split(',') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Framing::Invalid;
                }
                let n: u64 = match part.parse() {
                    Ok(n) => n,
                    Err(_) => return Framing::Invalid,
                };
                if seen && n != want {
                    if !bug_accept_differing_cl {
                        return Framing::Invalid;
                    }
                } else {
                    seen = true;
                    want = n;
                }
            }
        }
        if !seen {
            return Framing::Invalid;
        }
        return Framing::Length(want);
    }
    Framing::None
}

pub fn decode_lines(s: &str) -> Vec<&str> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split('\n').collect()
    }
}

pub fn headers_from_encoded(cl: &str, te: &str) -> Vec<Header> {
    let mut hs = Vec::new();
    for v in decode_lines(cl) {
        hs.push(Header {
            name: "Content-Length".into(),
            value: v.into(),
        });
    }
    for v in decode_lines(te) {
        hs.push(Header {
            name: "Transfer-Encoding".into(),
            value: v.into(),
        });
    }
    hs
}

pub fn decide_encoded(cl: &str, te: &str, bug: bool) -> Framing {
    decide(&headers_from_encoded(cl, te), bug)
}

/// Independent spec predicate; returns Err(reason) when `r` violates the spec.
pub fn check_invariants(cl: &str, te: &str, r: Framing) -> Result<(), String> {
    let cl_lines = decode_lines(cl);
    let te_lines = decode_lines(te);
    if !cl_lines.is_empty() && !te_lines.is_empty() {
        return if r == Framing::Invalid {
            Ok(())
        } else {
            Err("accepted both Content-Length and Transfer-Encoding".into())
        };
    }
    if cl_lines.is_empty() && te_lines.is_empty() {
        return if r == Framing::None {
            Ok(())
        } else {
            Err("rejected no framing headers".into())
        };
    }
    if !te_lines.is_empty() {
        let mut tokens: Vec<String> = Vec::new();
        for line in te_lines {
            for part in line.split(',') {
                let tok = part.trim_matches(|c| c == ' ' || c == '\t');
                if tok.is_empty() {
                    return want_invalid(r, "empty transfer-coding");
                }
                for b in tok.bytes() {
                    if b <= b' '
                        || b >= 0x7f
                        || b"\"(),/:;<=>?@[\\]{}".contains(&b)
                    {
                        return want_invalid(r, "invalid transfer-coding byte");
                    }
                }
                tokens.push(tok.to_ascii_lowercase());
            }
        }
        if tokens.is_empty() || tokens.last().map(String::as_str) != Some("chunked") {
            return want_invalid(r, "final transfer-coding is not chunked");
        }
        if tokens.iter().filter(|t| t.as_str() == "chunked").count() != 1 {
            return want_invalid(r, "chunked applied more than once");
        }
        return if r == Framing::Chunked {
            Ok(())
        } else {
            Err("did not accept a valid final chunked Transfer-Encoding".into())
        };
    }
    let mut seen = false;
    let mut want = 0u64;
    for line in cl_lines {
        for part in line.split(',') {
            if part.is_empty() {
                return want_invalid(r, "empty Content-Length");
            }
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return want_invalid(r, "non-digit Content-Length");
            }
            let n: u64 = match part.parse() {
                Ok(n) => n,
                Err(_) => return want_invalid(r, "overflowing Content-Length"),
            };
            if seen && n != want {
                return want_invalid(r, "differing duplicate Content-Length");
            }
            seen = true;
            want = n;
        }
    }
    if !seen {
        return want_invalid(r, "no Content-Length");
    }
    if r != Framing::Length(want) {
        return Err("wrong Content-Length decision".into());
    }
    Ok(())
}

fn want_invalid(r: Framing, why: &str) -> Result<(), String> {
    if r != Framing::Invalid {
        Err(format!("accepted invalid headers ({why})"))
    } else {
        Ok(())
    }
}
