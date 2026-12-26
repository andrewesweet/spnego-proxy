//! Random schedules of a tunnel and its two ends.
//!
//! Run with `cargo test --release --features shuttle --test shuttle`.
#![cfg(feature = "shuttle")]

use std::sync::Arc;

use shuttle::future::{block_on, spawn, yield_now};
use shuttle::rand::{Rng, thread_rng};
use spnego_proxy::tunnel::{Activity, End, Side, Tracked, relay};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// Sends `data` in random pieces, ends the stream, and returns all that arrived.
async fn talk(stream: DuplexStream, data: Vec<u8>) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(stream);
    let sender = spawn(async move {
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (piece, later) = rest.split_at(thread_rng().gen_range(1..=rest.len()));
            write.write_all(piece).await.unwrap();
            yield_now().await;
            rest = later;
        }
        write.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    let mut part = [0; 7];
    loop {
        match read.read(&mut part).await.unwrap() {
            0 => break,
            n => got.extend_from_slice(&part[..n]),
        }
        yield_now().await;
    }
    sender.await.unwrap();
    got
}

#[test]
fn both_directions_arrive_whole_and_end_in_every_schedule() {
    shuttle::check_random(
        || {
            block_on(async {
                let capacity = thread_rng().gen_range(1..32);
                let (client, client_inner) = duplex(capacity);
                let (server, server_inner) = duplex(capacity);
                let up: Vec<u8> = (0..100).collect();
                let down: Vec<u8> = (100..150).collect();
                let relay = spawn(async move {
                    let activity = Arc::new(Activity::new());
                    let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
                    let server = Tracked::new(server_inner, Side::Server, Arc::clone(&activity));
                    relay(client, server, &activity, None).await
                });
                let client = spawn(talk(client, up.clone()));
                let server = spawn(talk(server, down.clone()));
                assert_eq!(client.await.unwrap(), down);
                assert_eq!(server.await.unwrap(), up);
                assert!(matches!(relay.await.unwrap(), End::Finished));
            });
        },
        2000,
    );
}
