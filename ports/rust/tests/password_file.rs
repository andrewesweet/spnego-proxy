//! A password file that stops answering after start-up.

mod common;

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use common::{RunningProxy, Wire, config, read_response, spawn_server};
use spnego_proxy::auth::breaker::Breaker;
use spnego_proxy::auth::password::{Login, LoginError, PasswordSource, Proof, Secret, Tickets};
use spnego_proxy::auth::{AuthError, Lent, Mint, TokenSource, queue};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const GET: &[u8] = b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n";

fn pipe(path: &Path) {
    assert!(
        Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

// Opening a non-blocking writer succeeds only once the proxy is opening
// the pipe. Keep it open without writing, so the read cannot finish.
fn hold_read(path: &Path) -> File {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
        {
            Ok(writer) => return writer,
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("no reader waiting: {e}"),
        }
    }
}

#[derive(Clone)]
struct Ticket(Arc<AtomicBool>);

impl Login for Ticket {
    type Tickets = Self;

    fn login(&self, proof: &mut Proof<'_>, _: Instant) -> Result<Self, LoginError> {
        assert_eq!(proof.read()?.as_slice(), b"test");
        Ok(self.clone())
    }
}

impl Tickets for Ticket {
    fn refresh_at(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH
    }

    fn expires(&self) -> SystemTime {
        if self.usable() {
            SystemTime::now() + Duration::from_secs(60)
        } else {
            SystemTime::UNIX_EPOCH
        }
    }

    fn token(&mut self, deadline: Instant) -> Result<Vec<u8>, LoginError> {
        assert!(
            Instant::now() < deadline,
            "no time left for the TGS exchange"
        );
        Ok(b"ticket".to_vec())
    }

    fn lend(&self) -> Option<Lent> {
        Some(Arc::new(Mutex::new(self.clone())))
    }
}

impl Mint for Ticket {
    fn usable(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    fn mint(&mut self) -> Option<String> {
        self.usable().then(|| "held".into())
    }
}

#[test]
fn a_pipe_at_start_up_supplies_both_the_check_and_the_proof() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pipe");
    pipe(&path);
    let writer = path.clone();
    let done = thread::spawn(move || fs::write(writer, b"test\n").unwrap());
    let secret = Secret::open(path.to_str().unwrap()).unwrap();
    done.join().unwrap();
    fs::remove_file(path).unwrap();
    let mut source = PasswordSource::new(Ticket(Arc::new(AtomicBool::new(true))), secret);
    source.token().unwrap();
}

/// BREAKER-3. Spend all but the last fraction of L before the file check.
#[test]
fn an_expired_ticket_cannot_make_a_stuck_open_outlive_the_attempt() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(b"test").unwrap();
    let live = Arc::new(AtomicBool::new(true));
    let source = PasswordSource::new(Ticket(live.clone()), Secret::File(file.path().to_owned()));
    let mut breaker = Breaker::new(source, 1, Duration::from_secs(30));
    breaker.token().unwrap();
    live.store(false, Ordering::SeqCst);
    fs::remove_file(file.path()).unwrap();
    pipe(file.path());
    let (send, receive) = std::sync::mpsc::channel();
    let job = thread::spawn(move || {
        let start = Instant::now()
            .checked_sub(Duration::from_millis(29_800))
            .unwrap();
        let result = breaker.token_at(start);
        send.send((breaker, result)).unwrap();
    });
    let (mut breaker, result) = receive
        .recv_timeout(Duration::from_secs(2))
        .expect("attempt overran L");
    job.join().unwrap();
    assert!(matches!(result, Err(AuthError::Credential(_))));
    // No writer ever opens the pipe. A rename alone must restore service.
    let mut replacement = tempfile::NamedTempFile::new().unwrap();
    replacement.write_all(b"test").unwrap();
    fs::rename(replacement.path(), file.path()).unwrap();
    live.store(true, Ordering::SeqCst);
    breaker.token().unwrap();
}

/// BREAKER-4 and 8. The TGT can still obtain a service ticket.
#[test]
fn a_stalled_file_leaves_time_to_use_a_due_tgt() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(b"test").unwrap();
    let source = PasswordSource::new(
        Ticket(Arc::new(AtomicBool::new(true))),
        Secret::File(file.path().to_owned()),
    );
    let mut breaker = Breaker::new(source, 1, Duration::from_secs(30));
    breaker.token().unwrap();
    fs::remove_file(file.path()).unwrap();
    pipe(file.path());
    let start = Instant::now();
    breaker.token().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    // A 407 also needs a fresh service ticket from this TGT.
    assert!(matches!(breaker.refresh(true, Instant::now()), Some(Ok(_))));
    assert_eq!(
        breaker.state(),
        spnego_proxy::auth::breaker::State::Closed { failures: 0 }
    );
}

/// BREAKER-6. A due refresh can wait for the file. A held ticket need not.
#[tokio::test]
async fn a_stuck_refresh_does_not_delay_a_get_with_a_held_ticket() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(b"test").unwrap();
    let stop = CancellationToken::new();
    let live = Arc::new(AtomicBool::new(true));
    let source = PasswordSource::new(Ticket(live.clone()), Secret::File(file.path().to_owned()))
        .with_stop(stop.clone());
    let (tokens, worker) = queue::start(move || Breaker::new(source, 1, Duration::from_secs(30)));
    tokens.get().await.unwrap();
    fs::remove_file(file.path()).unwrap();
    pipe(file.path());
    let server = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let proxy = RunningProxy::start(config(server.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client.write_all(GET).await.unwrap();
    let response = timeout(Duration::from_secs(1), read_response(&mut client))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _writer = hold_read(file.path());
    drop(client);

    // A new connection after expiry joins the blocked refresh. It must
    // receive the local file error, even if the refresh had no waiters.
    live.store(false, Ordering::SeqCst);
    let mut next = Wire::connect(proxy.addr).await;
    next.write_all(GET).await.unwrap();
    let error = timeout(Duration::from_secs(2), read_response(&mut next))
        .await
        .unwrap();
    assert_eq!(error.status(), 500);
    assert_eq!(
        error.header("Proxy-Status"),
        Some("spnego-proxy; error=proxy_configuration_error")
    );
    assert_eq!(server.request_count(), 1);
    drop(next);
    proxy.cancel();
    proxy.wait().await;
    stop.cancel();
    worker.join().unwrap();
}

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// TUNNEL-17. Use the real shutdown path, including the credential worker join.
/// One worker is the main thread itself, and more are threads beside it.
#[test]
fn sigterm_ends_the_process_at_d_even_during_a_password_read() {
    for workers in ["1", "2"] {
        sigterm_during_a_password_read(workers);
    }
}

fn sigterm_during_a_password_read(workers: &str) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("krb5.conf");
    fs::write(&config, "[libdefaults]\n default_realm = A.TEST\n").unwrap();
    let mut file = tempfile::NamedTempFile::new_in(&dir).unwrap();
    file.write_all(b"test").unwrap();
    let addr = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let mut proxy = Proxy(
        Command::new(env!("CARGO_BIN_EXE_spnego-proxy"))
            .args([
                "-addr",
                &addr.to_string(),
                "-proxy",
                "127.0.0.1:9",
                "-user",
                "u",
                "-realm",
                "A.TEST",
                "-drain-timeout",
                "2s",
                "-config",
            ])
            .arg(&config)
            .arg("-password-file")
            .arg(file.path())
            .env("TOKIO_WORKER_THREADS", workers)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut log = BufReader::new(proxy.0.stderr.take().unwrap());
    assert!(
        log.by_ref()
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("\"msg\":\"listening\""))
    );
    fs::remove_file(file.path()).unwrap();
    pipe(file.path());
    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(GET).unwrap();
    let _writer = hold_read(file.path());
    let start = Instant::now();
    assert!(
        Command::new("kill")
            .args(["-TERM", &proxy.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    loop {
        if let Some(status) = proxy.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "still waiting at D + 1s"
        );
        thread::sleep(Duration::from_millis(10));
    }
}
