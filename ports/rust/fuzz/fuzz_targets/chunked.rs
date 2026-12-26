//! A chunked body must decode to the same bytes however the network cuts it up.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use spnego_proxy::http::body::{Decoder, Framing, Piece};

#[derive(Debug, PartialEq)]
enum End {
    Complete(usize),
    Malformed,
    Starved,
}

/// Decodes `data` arriving `step` bytes at a time.
fn decode(data: &[u8], step: usize) -> (Vec<u8>, End) {
    let mut decoder = Decoder::new(Framing::Chunked);
    let (mut buf, mut body) = (BytesMut::new(), Vec::new());
    let mut arrived = 0;
    loop {
        match decoder.next(&mut buf) {
            Err(_) => return (body, End::Malformed),
            Ok(Piece::Data(data)) => body.extend_from_slice(&data),
            Ok(Piece::End(_)) => return (body, End::Complete(arrived - buf.len())),
            Ok(Piece::Starved) if arrived == data.len() => return (body, End::Starved),
            Ok(Piece::Starved) => {
                let part = step.min(data.len() - arrived);
                buf.extend_from_slice(&data[arrived..arrived + part]);
                arrived += part;
            }
        }
    }
}

fuzz_target!(|input: (u8, &[u8])| {
    let (step, data) = input;
    assert_eq!(
        decode(data, data.len().max(1)),
        decode(data, usize::from(step).max(1))
    );
});
