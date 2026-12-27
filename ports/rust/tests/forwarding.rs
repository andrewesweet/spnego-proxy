//! What reaches the next server of the fields about the client.

mod common;

use std::collections::HashSet;

use common::{Head, RunningProxy, Wire, config, ok_tokens, read_response, spawn_server};
use spnego_proxy::net::NoProxy;

const ADDED: [&str; 4] = [
    "Forwarded",
    "X-Forwarded-For",
    "X-Forwarded-Proto",
    "X-Forwarded-Host",
];

/// Sends GET requests with `fields` on one connection and returns what the server got.
async fn forwarded(
    (forwarded, x_forwarded_for): (bool, bool),
    direct: bool,
    fields: &str,
    requests: usize,
) -> Vec<Head> {
    let server = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server.addr, tokens);
    (config.forwarded, config.x_forwarded_for) = (forwarded, x_forwarded_for);
    let host = if direct {
        config.noproxy = NoProxy::parse("127.0.0.1");
        server.addr.to_string()
    } else {
        "a.test".to_owned()
    };
    let proxy = RunningProxy::start(config).await;
    let mut client = Wire::connect(proxy.addr).await;
    for _ in 0..requests {
        let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n{fields}\r\n");
        client.write_all(request.as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 200);
    }
    server.requests()
}

fn values(head: &Head, name: &str) -> Vec<String> {
    head.headers
        .iter()
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
        .collect()
}

/// STD-H1 to H4, FEAT-FORWARDED-1.
#[tokio::test]
async fn each_flag_adds_its_own_fields_and_nothing_is_added_by_default() {
    for flags in [(false, false), (true, false), (false, true), (true, true)] {
        let head = &forwarded(flags, false, "", 1).await[0];
        let present = ADDED.map(|name| !values(head, name).is_empty());
        assert_eq!(present, [flags.0, flags.1, flags.1, flags.1], "{flags:?}");
        assert!(!values(head, "Via").is_empty());
        assert_eq!(values(head, "Proxy-Authorization"), ["Negotiate tok"]);
        if flags.1 {
            assert_eq!(values(head, "X-Forwarded-For"), ["127.0.0.1"]);
            assert_eq!(values(head, "X-Forwarded-Proto"), ["http"]);
            assert_eq!(values(head, "X-Forwarded-Host"), ["a.test"]);
        }
    }
}

/// FEAT-FORWARDED-3, FEAT-FORWARDED-5 and HTTP-12.
#[tokio::test]
async fn forwarded_stays_in_order_and_the_scheme_and_host_are_replaced() {
    let fields = "Forwarded: for=a\r\nForwarded: for=b\r\n\
                  X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-For: 192.0.2.2\r\n\
                  X-Forwarded-Proto: https\r\nx-forwarded-proto: ftp\r\n\
                  X-Forwarded-Host: first.test\r\nx-forwarded-host: second.test\r\n";
    let head = &forwarded((true, true), false, fields, 1).await[0];
    let entries = values(head, "Forwarded");
    assert_eq!(entries[..2], ["for=a", "for=b"]);
    assert_eq!(entries.len(), 3);
    assert_eq!(
        values(head, "X-Forwarded-For"),
        ["192.0.2.1", "192.0.2.2", "127.0.0.1"]
    );
    assert_eq!(values(head, "X-Forwarded-Proto"), ["http"]);
    assert_eq!(values(head, "X-Forwarded-Host"), ["a.test"]);

    let unchanged = &forwarded((true, false), false, fields, 1).await[0];
    assert_eq!(
        values(unchanged, "X-Forwarded-For"),
        ["192.0.2.1", "192.0.2.2"]
    );
    assert_eq!(values(unchanged, "X-Forwarded-Proto"), ["https", "ftp"]);
    assert_eq!(
        values(unchanged, "X-Forwarded-Host"),
        ["first.test", "second.test"]
    );
}

/// HTTP-12: the host is the authority of the request target, with an explicit port.
#[tokio::test]
async fn forwarded_host_keeps_an_explicit_port_from_the_target() {
    let server = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server.addr, tokens);
    config.x_forwarded_for = true;
    let proxy = RunningProxy::start(config).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://a.test:8080/x HTTP/1.1\r\nHost: a.test:8080\r\n\r\n")
        .await
        .expect("send");
    assert_eq!(read_response(&mut client).await.status(), 200);
    let head = &server.requests()[0];
    assert_eq!(values(head, "X-Forwarded-Proto"), ["http"]);
    assert_eq!(values(head, "X-Forwarded-Host"), ["a.test:8080"]);
}

/// FEAT-FORWARDED-2.
#[tokio::test]
async fn every_request_gets_a_new_obscured_name_for_the_client() {
    let heads = forwarded((true, false), false, "", 20).await;
    let mut seen = HashSet::new();
    for head in &heads {
        let entry = values(head, "Forwarded").remove(0);
        let name = entry
            .strip_prefix("for=_")
            .and_then(|rest| rest.strip_suffix(";proto=http"))
            .unwrap_or_else(|| panic!("{entry}"));
        assert_eq!(name.len(), 8);
        assert!(name.bytes().all(|b| b"0123456789abcdef".contains(&b)));
        seen.insert(name.to_owned());
    }
    assert_eq!(seen.len(), heads.len());
}

/// FEAT-NOPROXY-5.
#[tokio::test]
async fn a_direct_target_learns_nothing_about_the_client() {
    let head = &forwarded((true, true), true, "", 1).await[0];
    for name in ADDED {
        assert!(values(head, name).is_empty(), "{name}");
    }
    assert!(values(head, "Proxy-Authorization").is_empty());
    assert!(!values(head, "Via").is_empty());
}

/// FEAT-FORWARDED-4 and STD-N1.
#[tokio::test]
async fn end_to_end_fields_are_neither_invented_nor_changed() {
    let bare = &forwarded((false, false), false, "", 1).await[0];
    assert!(values(bare, "User-Agent").is_empty());
    assert!(values(bare, "Early-Data").is_empty());
    let fields = "User-Agent: me/1\r\nEarly-Data: 1\r\n";
    let head = &forwarded((false, false), false, fields, 1).await[0];
    assert_eq!(values(head, "User-Agent"), ["me/1"]);
    assert_eq!(values(head, "Early-Data"), ["1"]);
}
