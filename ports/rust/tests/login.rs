use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use spnego_proxy::auth::breaker::{Breaker, State};
use spnego_proxy::auth::password::{
    Login, LoginError, PasswordSource, Secret, Tickets, refresh_deadline,
};
use spnego_proxy::auth::queue;
use spnego_proxy::auth::{AuthError, Lent, Mint, TokenSource};

static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

struct TempPassword {
    path: PathBuf,
}

impl TempPassword {
    fn new(contents: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spnego-proxy-login-test-{}-{}.pw",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .expect("create temporary password file");
        let temp = Self { path };
        temp.write(contents);
        drop(file);
        temp
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, contents: &str) {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.path)
            .expect("open temporary password file");
        file.write_all(contents.as_bytes())
            .expect("write temporary password file");
    }

    fn make_insecure(&self) {
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o644))
            .expect("set insecure password file permissions");
    }

    fn remove(&self) {
        fs::remove_file(&self.path).expect("remove temporary password file");
    }
}

impl Drop for TempPassword {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct FakeTickets {
    refresh_at: SystemTime,
    token_calls: Arc<AtomicUsize>,
}

impl Tickets for FakeTickets {
    fn refresh_at(&self) -> SystemTime {
        self.refresh_at
    }

    fn token(&mut self) -> Result<Vec<u8>, String> {
        self.token_calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"ticket".to_vec())
    }
}

struct FakeLogin {
    logins: Arc<AtomicUsize>,
    token_calls: Arc<AtomicUsize>,
    script: Mutex<VecDeque<Result<SystemTime, LoginError>>>,
}

impl FakeLogin {
    fn new(
        results: impl IntoIterator<Item = Result<SystemTime, LoginError>>,
    ) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let logins = Arc::new(AtomicUsize::new(0));
        let token_calls = Arc::new(AtomicUsize::new(0));
        let login = Self {
            logins: Arc::clone(&logins),
            token_calls: Arc::clone(&token_calls),
            script: Mutex::new(results.into_iter().collect()),
        };
        (login, logins, token_calls)
    }
}

impl Login for FakeLogin {
    type Tickets = FakeTickets;

    fn login(&self, _password: &[u8]) -> Result<Self::Tickets, LoginError> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        let next = self
            .script
            .lock()
            .expect("login script lock")
            .pop_front()
            .unwrap_or_else(|| Ok(SystemTime::now() + Duration::from_secs(3600)));
        next.map(|refresh_at| FakeTickets {
            refresh_at,
            token_calls: Arc::clone(&self.token_calls),
        })
    }
}

fn rejected(message: &str) -> LoginError {
    LoginError::Rejected(message.to_owned())
}

fn live() -> SystemTime {
    SystemTime::now() + Duration::from_secs(3600)
}

#[test]
fn a_rejected_password_is_not_sent_again_until_the_password_file_changes() {
    let file = TempPassword::new("wrong-secret");
    let (login, logins, _) = FakeLogin::new([Err(rejected("KDC_ERR_PREAUTH_FAILED")), Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));

    let error = source
        .token()
        .expect_err("first login with wrong password must fail");
    assert!(
        matches!(error, AuthError::Credential(_)),
        "unexpected error: {error}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    for _ in 0..3 {
        let error = source
            .token()
            .expect_err("unchanged rejected password must stay refused without a login");
        assert!(
            matches!(error, AuthError::Credential(_)),
            "unexpected error: {error}"
        );
    }
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    file.write("right-secret");
    let token = source
        .token()
        .expect("a changed password file resumes logins");
    assert_eq!(token, "dGlja2V0");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

/// FEAT-AUTH-4: the limit is on the file as it is, before its line end is removed.
#[test]
fn a_password_file_over_the_limit_is_refused() {
    let file = TempPassword::new(&"x".repeat(4096));
    let path = file.path().display().to_string();
    assert!(Secret::open(&path).is_ok());
    for content in ["x".repeat(4097), "x".repeat(4096) + "\n", "\n".repeat(5000)] {
        file.write(&content);
        let error = Secret::open(&path).err().expect("too large");
        assert!(error.contains("larger than 4096 bytes"), "{error}");
    }
}

#[test]
fn a_missing_password_file_gives_an_error_without_the_path_or_password() {
    let file = TempPassword::new("secret-value");
    let path_text = file.path().display().to_string();
    let (login, logins, _) = FakeLogin::new([Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    file.remove();

    let error = source.token().expect_err("missing password file must fail");
    let rendered = error.to_string();
    assert!(
        matches!(error, AuthError::Credential(_)),
        "unexpected error: {rendered}"
    );
    assert!(!rendered.contains(&path_text), "path leaked: {rendered}");
    assert!(
        !rendered.contains("secret-value"),
        "password leaked: {rendered}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 0);
}

#[test]
fn a_missing_password_file_after_rejection_gives_an_error_without_path_or_password() {
    let file = TempPassword::new("wrong-secret");
    let path_text = file.path().display().to_string();
    let (login, logins, _) = FakeLogin::new([Err(rejected("KDC_ERR_PREAUTH_FAILED"))]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    let _ = source
        .token()
        .expect_err("first login with wrong password must fail");
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    file.remove();

    let error = source
        .token()
        .expect_err("unreadable password file after rejection must fail");
    let rendered = error.to_string();
    assert!(
        matches!(error, AuthError::Credential(_)),
        "unexpected error: {rendered}"
    );
    assert!(!rendered.contains(&path_text), "path leaked: {rendered}");
    assert!(
        !rendered.contains("wrong-secret"),
        "password leaked: {rendered}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);
}

#[test]
fn an_insecurely_permissioned_password_file_gives_an_error_without_path_or_password() {
    let file = TempPassword::new("secret-value");
    file.make_insecure();
    let path_text = file.path().display().to_string();
    let (login, logins, _) = FakeLogin::new([Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));

    let error = source
        .token()
        .expect_err("password file readable by others must fail");
    let rendered = error.to_string();
    assert!(
        matches!(error, AuthError::Credential(_)),
        "unexpected error: {rendered}"
    );
    assert!(!rendered.contains(&path_text), "path leaked: {rendered}");
    assert!(
        !rendered.contains("secret-value"),
        "password leaked: {rendered}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 0);
}

#[test]
fn tickets_past_refresh_at_cause_one_new_login_and_live_ones_none() {
    let file = TempPassword::new("secret");
    let past = SystemTime::now() - Duration::from_secs(10);
    let (login, logins, token_calls) = FakeLogin::new([Ok(past), Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));

    let first = source.token().expect("first login");
    assert_eq!(first, "dGlja2V0");
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert_eq!(token_calls.load(Ordering::SeqCst), 1);

    let second = source
        .token()
        .expect("tickets past refresh_at trigger a fresh login");
    assert_eq!(second, "dGlja2V0");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(token_calls.load(Ordering::SeqCst), 2);

    for _ in 0..3 {
        let token = source.token().expect("live tickets are reused");
        assert_eq!(token, "dGlja2V0");
    }
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    assert_eq!(token_calls.load(Ordering::SeqCst), 5);
}

#[test]
fn refresh_deadline_is_five_sixths_through_the_tickets_life() {
    let issued = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let expires = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600);
    assert_eq!(
        refresh_deadline(issued, expires),
        SystemTime::UNIX_EPOCH + Duration::from_mins(25)
    );
}

#[derive(Clone)]
struct CountingSource {
    calls: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
    result: Result<String, AuthError>,
}

impl CountingSource {
    fn failing() -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        (
            Self {
                calls: Arc::clone(&calls),
                in_flight: Arc::clone(&in_flight),
                max_in_flight: Arc::clone(&max_in_flight),
                result: Err(AuthError::Credential("login refused".into())),
            },
            calls,
            in_flight,
            max_in_flight,
        )
    }
}

impl TokenSource for CountingSource {
    fn token(&mut self) -> Result<String, AuthError> {
        let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(active, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::yield_now();
        let result = self.result.clone();
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        result
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifty_concurrent_requests_through_the_queue_stop_at_the_breaker_threshold() {
    const CALLERS: usize = 50;
    const THRESHOLD: u32 = 3;
    let threshold = usize::try_from(THRESHOLD).expect("threshold fits usize");

    let (source, calls, in_flight, max_in_flight) = CountingSource::failing();
    let (tokens, worker) =
        queue::start(move || Breaker::new(source, THRESHOLD, Duration::from_secs(60)));
    let barrier = Arc::new(tokio::sync::Barrier::new(CALLERS));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..CALLERS {
        let tokens = tokens.clone();
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            barrier.wait().await;
            tokens.get().await
        });
    }

    let mut failures = 0_usize;
    let mut breaker_open = 0_usize;
    while let Some(joined) = tasks.join_next().await {
        let result = joined.expect("request task panicked");
        let error = result.expect_err("failing source must not produce a token");
        failures += 1;
        if matches!(error, AuthError::BreakerOpen { threshold: t } if t == THRESHOLD) {
            breaker_open += 1;
        }
    }
    drop(tokens);
    let closed = worker.join();
    let attempts = calls.load(Ordering::SeqCst);

    assert_eq!(failures, CALLERS);
    assert_eq!(attempts, threshold);
    assert_eq!(breaker_open, CALLERS - attempts);
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        1,
        "two logins ran at once"
    );
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert!(closed.is_ok(), "worker close failed: {closed:?}");
}

#[test]
fn after_the_cooldown_exactly_one_probe_is_made_and_its_failure_reopens() {
    let cooldown = Duration::from_secs(10);
    let (source, calls, _, _) = CountingSource::failing();
    let mut breaker = Breaker::new(source, 3, cooldown);
    let start = Instant::now();
    for _ in 0..3 {
        let error = breaker.token_at(start).expect_err("source fails");
        assert!(matches!(error, AuthError::Credential(_)), "{error}");
    }
    let until = match breaker.state() {
        State::Open { until } => until,
        other => panic!("expected open breaker, got {other:?}"),
    };
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let before = until
        .checked_sub(Duration::from_millis(1))
        .expect("cooldown is longer than a millisecond");
    let error = breaker
        .token_at(before)
        .expect_err("before cooldown a call is refused");
    assert!(
        matches!(error, AuthError::BreakerOpen { threshold: 3 }),
        "unexpected error: {error}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let error = breaker.token_at(until).expect_err("the single probe fails");
    assert!(matches!(error, AuthError::Credential(_)), "{error}");
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    match breaker.state() {
        State::Open { until: reopened } => {
            assert!(
                reopened > until,
                "failed probe did not reopen the breaker: {reopened:?} <= {until:?}"
            );
        }
        other => panic!("expected reopened breaker, got {other:?}"),
    }

    let error = breaker
        .token_at(until)
        .expect_err("after a failed probe calls are refused again");
    assert!(
        matches!(error, AuthError::BreakerOpen { threshold: 3 }),
        "unexpected error: {error}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

struct CloseSource {
    closes: Arc<AtomicUsize>,
    result: Result<(), AuthError>,
}

impl TokenSource for CloseSource {
    fn token(&mut self) -> Result<String, AuthError> {
        Ok("tok".into())
    }

    fn close(&mut self) -> Result<(), AuthError> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

#[tokio::test]
async fn dropping_the_last_tokens_closes_the_source_once_and_join_returns_its_result() {
    let closes = Arc::new(AtomicUsize::new(0));
    let source = CloseSource {
        closes: Arc::clone(&closes),
        result: Ok(()),
    };
    let (tokens, worker) = queue::start(move || Breaker::new(source, 3, Duration::from_secs(1)));
    let clone = tokens.clone();
    drop(tokens);
    assert_eq!(clone.get().await.expect("token while clone lives"), "tok");
    assert_eq!(closes.load(Ordering::SeqCst), 0);

    drop(clone);
    let joined = worker.join();
    assert!(joined.is_ok(), "worker join failed: {joined:?}");
    assert_eq!(closes.load(Ordering::SeqCst), 1);
}

#[test]
fn a_close_error_from_the_source_reaches_worker_join() {
    let closes = Arc::new(AtomicUsize::new(0));
    let source = CloseSource {
        closes: Arc::clone(&closes),
        result: Err(AuthError::Other("close failed".into())),
    };
    let (tokens, worker) = queue::start(move || Breaker::new(source, 3, Duration::from_secs(1)));
    drop(tokens);

    let joined = worker.join();
    assert_eq!(closes.load(Ordering::SeqCst), 1);
    match joined {
        Err(AuthError::Other(message)) => assert!(message.contains("close failed"), "{message}"),
        other => panic!("expected the close error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn when_the_source_has_recovered_every_caller_succeeds_one_at_a_time() {
    struct Recovering(CountingSource);
    impl TokenSource for Recovering {
        fn token(&mut self) -> Result<String, AuthError> {
            if self.0.calls.load(Ordering::SeqCst) == 1 {
                self.0.result = Ok("tok".into());
            }
            self.0.token()
        }
    }

    let (source, calls, _, max_in_flight) = CountingSource::failing();
    let cooldown = Duration::from_millis(1);
    let (tokens, _worker) = queue::start(move || Breaker::new(Recovering(source), 1, cooldown));
    tokens.get().await.expect_err("the first login fails");
    // The breaker is open now. The first caller after the cooldown is the probe.
    std::thread::sleep(cooldown * 2);
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let tokens = tokens.clone();
        callers.spawn(async move { tokens.get().await });
    }
    for result in callers.join_all().await {
        assert_eq!(result.expect("the source works again"), "tok");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);
}

#[test]
fn a_login_that_failed_for_another_reason_is_tried_again_with_the_same_password() {
    let file = TempPassword::new("right-secret");
    let skew = LoginError::Failed("Clock skew too great".into());
    let (login, logins, _) = FakeLogin::new([Err(skew), Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    let error = source.token().expect_err("the clocks disagree");
    assert!(matches!(error, AuthError::Credential(_)), "{error}");
    source.token().expect("the password was never refused");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[test]
fn a_closed_source_makes_no_tokens_and_can_be_closed_again() {
    let file = TempPassword::new("secret");
    let (login, logins, _) = FakeLogin::new([Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    source.token().expect("a login");
    assert!(source.close().is_ok());
    assert!(source.close().is_ok());
    let error = source.token().expect_err("the source is closed");
    assert!(matches!(&error, AuthError::Credential(m) if m.contains("closed")));
    assert!(source.next_check().is_none());
    assert_eq!(logins.load(Ordering::SeqCst), 1);
}

#[test]
fn a_busy_queue_does_not_put_off_a_check_that_is_due() {
    struct Due(std::sync::mpsc::Sender<&'static str>, bool);
    impl TokenSource for Due {
        fn token(&mut self) -> Result<String, AuthError> {
            let _ = self.0.send("token");
            Ok(String::new())
        }

        fn next_check(&self) -> Option<Instant> {
            (!self.1).then(Instant::now)
        }

        fn check(&mut self) {
            self.1 = true;
            let _ = self.0.send("check");
        }
    }

    let (events, seen) = std::sync::mpsc::channel();
    let (ready, start) = std::sync::mpsc::channel::<()>();
    let (tokens, worker) = queue::start(move || {
        start.recv().expect("the requests are queued");
        Due(events, false)
    });
    for _ in 0..3 {
        tokens.request(|_| {});
    }
    ready.send(()).expect("the worker waits");
    drop(tokens);
    worker.join().expect("a clean end");
    assert_eq!(
        seen.iter().collect::<Vec<_>>(),
        ["check", "token", "token", "token"]
    );
}

/// Whoever corrects the file may put the old password back a moment later. The one that was
/// checked is the one to use.
#[test]
fn the_password_that_was_checked_is_the_one_that_is_sent() {
    struct Recorder(Arc<Mutex<Vec<Vec<u8>>>>);
    impl Login for Recorder {
        type Tickets = FakeTickets;

        fn login(&self, password: &[u8]) -> Result<FakeTickets, LoginError> {
            self.0.lock().unwrap().push(password.to_vec());
            Err(rejected("KDC_ERR_PREAUTH_FAILED"))
        }
    }

    let file = TempPassword::new("old");
    let sent = Arc::new(Mutex::new(Vec::new()));
    let secret = Secret::File(file.path().to_path_buf());
    let mut source = PasswordSource::new(Recorder(Arc::clone(&sent)), secret);
    let _ = source.token();
    std::thread::scope(|scope| {
        let flipping = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let on = Arc::clone(&flipping);
        let (path, next) = (file.path(), file.path().with_extension("next"));
        scope.spawn(move || {
            // Renaming swaps whole files, so no read sees half a password.
            for number in 0.. {
                if !on.load(Ordering::Relaxed) {
                    break;
                }
                let new = if number % 2 == 0 { "new" } else { "old" };
                fs::write(&next, new).unwrap();
                fs::set_permissions(&next, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(&next, path).unwrap();
            }
        });
        for _ in 0..20_000 {
            let _ = source.token();
        }
        flipping.store(false, Ordering::Relaxed);
    });
    let sent = sent.lock().unwrap();
    assert!(sent.len() > 1, "the change was never seen");
    let repeated = sent.windows(2).any(|pair| pair[0] == pair[1]);
    assert!(!repeated, "a rejected password was sent again");
}

#[test]
fn a_breaker_that_counts_failures_lends_no_tickets() {
    struct Lending {
        tickets: Arc<Mutex<dyn Mint>>,
        results: std::vec::IntoIter<Result<String, AuthError>>,
    }
    struct OneTicket;
    impl Mint for OneTicket {
        fn mint(&mut self) -> Option<String> {
            Some("lent".into())
        }
    }
    impl TokenSource for Lending {
        fn token(&mut self) -> Result<String, AuthError> {
            self.results.next().expect("one result for each call")
        }
        fn lend(&self) -> Option<Lent> {
            Some(Arc::downgrade(&self.tickets))
        }
    }

    let refused = || Err(AuthError::Credential("login refused".into()));
    let source = Lending {
        tickets: Arc::new(Mutex::new(OneTicket)),
        results: vec![Ok("tok".into()), refused(), refused(), Ok("tok".into())].into_iter(),
    };
    let mut breaker = Breaker::new(source, 2, Duration::from_secs(10));
    let start = Instant::now();
    let mut lends = |at| {
        let _ = breaker.token_at(at);
        breaker.lend().is_some()
    };
    assert!(lends(start), "closed");
    assert!(!lends(start), "one failure");
    assert!(!lends(start), "open");
    assert!(
        lends(start + Duration::from_secs(11)),
        "closed by the probe"
    );
}
