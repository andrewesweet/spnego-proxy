//! A request that was accepted must look the same to the next parser after it is written out.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use spnego_proxy::http::body::{Framing, request_framing};
use spnego_proxy::http::head::{Target, find_end, parse_outlined_request, parse_request};

fuzz_target!(|data: &[u8]| {
    let Ok(Some(end)) = find_end(data, 0) else {
        return;
    };
    let raw = Bytes::copy_from_slice(&data[..end]);
    // The quick way is only quicker.
    let careful = parse_outlined_request(&raw, None);
    assert_eq!(format!("{:?}", parse_request(&raw)), format!("{careful:?}"));
    let Ok(head) = parse_request(&raw) else {
        return;
    };
    // No CR, LF or NUL may survive anywhere that is copied to the next server.
    let clean = |bytes: &[u8]| !bytes.iter().any(|b| b"\r\n\0".contains(b));
    assert!(clean(&head.method) && clean(head.authority.as_str().as_bytes()));
    // Path and query are what follows the authority, octet for octet.
    let sent = raw.splitn(3, |&b| b == b' ').nth(1).expect("a target");
    assert!(sent.iter().all(|&b| b > b' ' && b != 0x7F));
    if let Target::Resource { path, .. } = &head.target {
        let rest: &[u8] = match sent.windows(3).position(|part| part == b"://") {
            _ if sent == b"*" => &[],
            Some(at) if sent[0] != b'/' => {
                let rest = &sent[at + 3..];
                let end = rest.iter().position(|b| b"/?".contains(b));
                &rest[end.unwrap_or(rest.len())..]
            }
            _ => sent,
        };
        let bare = !rest.starts_with(b"/") && (!rest.is_empty() || *head.method != *b"OPTIONS");
        let added: &[u8] = if bare { b"/" } else { b"" };
        assert_eq!(*path, [added, rest].concat());
    }
    for field in head.fields.iter() {
        assert!(clean(field.name) && clean(field.value) && !field.name.is_empty());
        assert!(!field.name.iter().any(u8::is_ascii_whitespace));
    }
    let Ok(framing) = request_framing(&head) else {
        return;
    };
    // Smuggling needs a message that can be read in two ways.
    let lengths = head.fields.get_all("Content-Length").count();
    let codings = head.fields.get_all("Transfer-Encoding").count();
    match framing {
        Framing::None => assert_eq!((lengths, codings), (0, 0)),
        Framing::Length(_) => assert!(lengths > 0 && codings == 0),
        Framing::Chunked => assert!(lengths == 0 && codings > 0),
        Framing::UntilClose => panic!("a request cannot end with its connection"),
    }
    assert_eq!(
        head.fields.get_all("Host").count().min(2),
        usize::from(head.fields.contains("Host"))
    );

    let mut head = head;
    head.fields.remove("Host");
    for for_proxy in [true, false] {
        let written = head.to_bytes(for_proxy).into();
        let mut again = parse_request(&written).expect("a written head can be read");
        again.fields.remove("Host");
        assert_eq!(again.method, head.method);
        assert_eq!(again.authority.as_str(), head.authority.as_str());
        assert_eq!(again.fields, head.fields);
        // The scheme is lost in origin-form.
        if for_proxy
            || matches!(&head.target, Target::Resource { scheme, .. } if **scheme == *b"http")
        {
            assert_eq!(again.target, head.target);
        }
    }
});
