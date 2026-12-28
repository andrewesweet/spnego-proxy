//! What is relayed of a response must hold no line breaks inside a field.
#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use spnego_proxy::http::body::response_body;
use spnego_proxy::http::head::{find_end, parse_outlined_response, parse_response};

fuzz_target!(|data: &[u8]| {
    let Ok(Some(end)) = find_end(data, 0) else {
        return;
    };
    let raw = Bytes::copy_from_slice(&data[..end]);
    // The quick way is only quicker.
    let careful = parse_outlined_response(&raw, None);
    assert_eq!(format!("{:?}", parse_response(&raw)), format!("{careful:?}"));
    let Ok(head) = parse_response(&raw) else {
        return;
    };
    let clean = |bytes: &[u8]| !bytes.iter().any(|b| b"\r\n\0".contains(b));
    assert!(clean(&head.reason));
    for field in head.fields.iter() {
        assert!(clean(field.name) && clean(field.value));
        assert!(!field.name.iter().any(u8::is_ascii_whitespace));
    }
    let _ = response_body(&head, b"GET");

    let mut written = format!("HTTP/1.1 {} ", head.status).into_bytes();
    written.extend_from_slice(&head.reason);
    written.extend_from_slice(b"\r\n");
    head.fields.write_to(&mut written);
    written.extend_from_slice(b"\r\n");
    let again = parse_response(&written.into()).expect("written fields can be read");
    assert_eq!(again.fields, head.fields);
});
