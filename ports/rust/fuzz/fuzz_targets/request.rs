//! A request that was accepted must look the same to the next parser after it is written out.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use spnego_proxy::http::body::{Framing, request_framing};
use spnego_proxy::http::head::{find_end, parse_request};

fuzz_target!(|data: &[u8]| {
    let Ok(Some(end)) = find_end(data, 0) else {
        return;
    };
    let raw = Bytes::copy_from_slice(&data[..end]);
    let Ok(head) = parse_request(&raw) else {
        return;
    };
    // No CR, LF or NUL may survive anywhere that is copied to the next server.
    let clean = |bytes: &[u8]| !bytes.iter().any(|b| b"\r\n\0".contains(b));
    assert!(clean(&head.method) && clean(head.authority.as_str().as_bytes()));
    for field in head.fields.iter() {
        assert!(clean(&field.name) && clean(&field.value) && !field.name.is_empty());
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

    let mut written = format!("GET / {}\r\n", head.version.as_str()).into_bytes();
    head.fields.write_to(&mut written);
    written.extend_from_slice(b"\r\n");
    if head.fields.contains("Host")
        && spnego_proxy::net::Authority::parse(&String::from_utf8_lossy(
            head.fields.get_all("Host").next().unwrap(),
        ))
        .is_some()
    {
        let again = parse_request(&written.into()).expect("written fields can be read");
        assert_eq!(again.fields, head.fields);
    }
});
