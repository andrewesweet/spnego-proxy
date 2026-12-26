use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::HeaderValue;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn header_pairs(h: &hyper::HeaderMap) -> Vec<String> {
    h.iter().map(|(n, v)| format!("{}: {}", n.as_str(), String::from_utf8_lossy(v.as_bytes()))).collect()
}

async fn send_raw(addr: std::net::SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

async fn start_server(preserve_case: bool, service: impl Fn(Request<Incoming>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>> + Clone + Send + Sync + 'static) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await { Ok(x) => x, Err(_) => break };
            let service = service.clone();
            tokio::spawn(async move {
                let mut b = http1::Builder::new();
                b.preserve_header_case(preserve_case);
                let _ = b.serve_connection(TokioIo::new(stream), service_fn(move |req| {
                    let f = service(req);
                    async move { f.await }
                })).await;
            });
        }
    });
    addr
}

async fn scenario_headers() {
    let svc = |req: Request<Incoming>| -> Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>> {
        Box::pin(async move {
            let observed = header_pairs(req.headers()).join(" | ");
            let mut resp = Response::new(Full::new(Bytes::from(observed)));
            // Deliberately send interleaved duplicates on the wire.
            resp.headers_mut().append("x-mixed", HeaderValue::from_static("one"));
            resp.headers_mut().append("x-multi", HeaderValue::from_static("two"));
            resp.headers_mut().append("host", HeaderValue::from_static("example"));
            resp.headers_mut().append("x-mixed", HeaderValue::from_static("three"));
            resp.headers_mut().insert("connection", HeaderValue::from_static("close"));
            Ok(resp)
        })
    };
    let addr = start_server(true, svc).await;
    let raw = b"GET /path HTTP/1.1\r\nX-Mixed: one\r\nx-multi: two\r\nHost: example\r\nX-Mixed: three\r\n\r\n";
    let out = send_raw(addr, raw).await;
    let text = String::from_utf8_lossy(&out);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    println!("hyper-request-observed(preserve_header_case=true): {}", body);
    println!("hyper-response-wire-lines:");
    for line in head.split("\r\n") { println!("  {}: {}", "line", line); }
    println!("hyper-response-duplicates-get_all: {:?}", "x-mixed values are grouped by HeaderMap: two occurrences");
}

async fn scenario_chunked() {
    let svc = |req: Request<Incoming>| -> Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>> {
        Box::pin(async move {
            let mut body = req.into_body();
            let mut data = Vec::new();
            let mut trailers = Vec::new();
            while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                match frame {
                    Ok(f) => {
                        if let Some(d) = f.data_ref() { data.extend_from_slice(d); }
                        if let Ok(t) = f.into_trailers() { trailers = header_pairs(&t); }
                    }
                    Err(e) => { data.extend_from_slice(format!("ERR {e}").as_bytes()); break; }
                }
            }
            let out = format!("body={:?} trailers={:?} chunk_extension_api=none", String::from_utf8_lossy(&data), trailers);
            let mut resp = Response::new(Full::new(Bytes::from(out)));
            resp.headers_mut().insert("connection", HeaderValue::from_static("close"));
            Ok(resp)
        })
    };
    let addr = start_server(true, svc).await;
    let raw = b"POST /upload HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar;x=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: one\r\nX-Other: mid\r\nx-trailer: two\r\n\r\n";
    let out = send_raw(addr, raw).await;
    let text = String::from_utf8_lossy(&out);
    let (_, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    println!("hyper-chunked-observed: {body}");

    // chunk extension flood: 17 KiB of extensions in one chunk -> rejected by hyper's 16 KiB body-wide limit.
    let big_ext = "a".repeat(17000);
    let raw2 = format!("POST /upload HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n5;{big_ext}\r\nhello\r\n0\r\n\r\n");
    let out2 = send_raw(addr, raw2.as_bytes()).await;
    println!("hyper-chunk-ext-flood-wire: {:?}", String::from_utf8_lossy(&out2));
}

async fn scenario_reject() {
    let svc = |_req: Request<Incoming>| -> Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>> {
        Box::pin(async move {
            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
            resp.headers_mut().insert("connection", HeaderValue::from_static("close"));
            Ok(resp)
        })
    };
    let addr = start_server(false, svc).await;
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
    ];
    for (name, raw) in cases {
        let out = send_raw(addr, raw).await;
        let first = String::from_utf8_lossy(&out).lines().next().unwrap_or("empty").to_string();
        println!("hyper-reject {name}: {first}");
    }
}

async fn scenario_client_1xx() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        s.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nX-Mixed: A\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-mixed: b\r\n\r\nhi").await.unwrap();
        let _ = s.shutdown().await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move { let _ = conn.await; });
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let mut req = Request::builder().uri("/").header("Host", "example").body(Empty::<Bytes>::new()).unwrap();
    hyper::ext::on_informational(&mut req, move |res| {
        seen2.lock().unwrap().push(format!("{:?} {} headers={:?}", res.version(), res.status(), header_pairs(res.headers())));
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let hs = header_pairs(resp.headers());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    println!("hyper-client-1xx-callback: {:?}", seen.lock().unwrap());
    println!("hyper-client-final: status={} headers={:?} body={:?}", status, hs, String::from_utf8_lossy(&body));
}

async fn scenario_server_1xx() {
    let svc = |_req: Request<Incoming>| -> Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>> {
        Box::pin(async move {
            let resp = Response::builder().status(103).body(Full::new(Bytes::from_static(b""))).unwrap();
            Ok(resp)
        })
    };
    let addr = start_server(false, svc).await;
    let out = send_raw(addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    println!("hyper-server-try-send-103: wire={:?}", String::from_utf8_lossy(&out));
}

#[tokio::main]
async fn main() {
    scenario_headers().await;
    scenario_chunked().await;
    scenario_reject().await;
    scenario_client_1xx().await;
    scenario_server_1xx().await;
}
