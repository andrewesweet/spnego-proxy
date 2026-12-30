use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant, SystemTime};

use spnego_proxy::auth::breaker::{Breaker, State};
use spnego_proxy::auth::password::{
    Login, LoginError, PasswordSource, Proof, Secret, Tickets, refresh_deadline,
};
use spnego_proxy::auth::queue;
use spnego_proxy::auth::{AuthError, Lent, Mint, Refusal, TokenSource};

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
            .create(true)
            .truncate(true)
            .mode(0o600)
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

    fn token(&mut self, _deadline: Instant) -> Result<Vec<u8>, LoginError> {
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

    fn login(
        &self,
        proof: &mut Proof<'_>,
        _deadline: Instant,
    ) -> Result<Self::Tickets, LoginError> {
        proof.read()?;
        proof.sent = true;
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

/// FEAT-AUTH-4.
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

#[test]
fn a_delayed_failure_is_shared_by_every_waiting_caller() {
    const CALLERS: usize = 50;

    struct DelayedFailure {
        calls: Arc<AtomicUsize>,
        release: Arc<Barrier>,
    }

    impl TokenSource for DelayedFailure {
        fn token(&mut self) -> Result<String, AuthError> {
            let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(attempt, 1, "more than one attempt was admitted");
            self.release.wait();
            Err(AuthError::Credential("login refused".into()))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Barrier::new(2));
    let source = DelayedFailure {
        calls: Arc::clone(&calls),
        release: Arc::clone(&release),
    };
    let (tokens, worker) = queue::start(move || Breaker::new(source, 3, Duration::from_secs(60)));
    let (answers, received) = std::sync::mpsc::channel();
    for _ in 0..CALLERS {
        let answers = answers.clone();
        tokens.request(move |answer| {
            answers.send(answer).expect("collect the answer");
        });
    }
    drop(answers);
    release.wait();
    for _ in 0..CALLERS {
        let answer = received
            .recv_timeout(Duration::from_secs(5))
            .expect("every caller is answered");
        assert!(
            matches!(&answer, Err(AuthError::Credential(_))),
            "unexpected answer: {answer:?}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(tokens);
    let closed = worker.join();
    assert!(closed.is_ok(), "worker close failed: {closed:?}");
}

#[test]
fn opening_and_reopening_log_the_cause_before_mapping_the_error() {
    if std::env::var_os("PROXY_TEST_BREAKER_LOG").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "opening_and_reopening_log_the_cause_before_mapping_the_error",
            ])
            .env("PROXY_TEST_BREAKER_LOG", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let records: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output.stderr)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let causes: Vec<_> = records
            .iter()
            .filter(|record| record["to"] == "open")
            .map(|record| record["error"].as_str().unwrap())
            .collect();
        assert_eq!(
            causes,
            [
                "no supported encryption type",
                "no supported encryption type",
                "login refused",
                "login refused"
            ]
        );
        return;
    }
    for reason in [
        AuthError::Temporary {
            message: "no supported encryption type".into(),
            negotiation: false,
            until: Instant::now(),
        },
        AuthError::Credential("login refused".into()),
    ] {
        let (mut source, ..) = CountingSource::failing();
        source.result = Err(reason.clone());
        let mut breaker = Breaker::new(source, 1, Duration::from_secs(10));
        let mut now = Instant::now();
        for _ in 0..2 {
            let error = breaker.token_at(now).unwrap_err();
            if matches!(reason, AuthError::Temporary { .. }) {
                assert!(matches!(error, AuthError::BreakerOpen { .. }));
            } else {
                assert_eq!(error, reason);
            }
            let State::Open { until } = breaker.state() else {
                panic!("expected open")
            };
            now = until;
        }
    }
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
        matches!(error, AuthError::BreakerOpen { threshold: 3, .. }),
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
        matches!(error, AuthError::BreakerOpen { threshold: 3, .. }),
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

#[test]
fn a_delayed_half_open_success_gives_every_caller_a_distinct_minted_token() {
    const CALLERS: usize = 8;

    struct CountingMint(Arc<AtomicUsize>);

    impl Mint for CountingMint {
        fn mint(&mut self) -> Option<String> {
            let serial = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            Some(format!("minted-{serial}"))
        }
    }

    struct HalfOpen {
        attempts: Arc<AtomicUsize>,
        release: Arc<Barrier>,
        ready: AtomicBool,
        ticket: Arc<Mutex<dyn Mint>>,
    }

    impl TokenSource for HalfOpen {
        fn token(&mut self) -> Result<String, AuthError> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                return Err(AuthError::Credential("the first login fails".into()));
            }
            assert_eq!(attempt, 2, "more than one half-open attempt was admitted");
            self.release.wait();
            self.ready.store(true, Ordering::SeqCst);
            self.ticket
                .lock()
                .expect("ticket lock")
                .mint()
                .ok_or_else(|| AuthError::Other("the ticket made no token".into()))
        }

        fn lend(&self) -> Option<Lent> {
            if self.ready.load(Ordering::SeqCst) {
                Some(Arc::clone(&self.ticket))
            } else {
                None
            }
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Barrier::new(2));
    let mints = Arc::new(AtomicUsize::new(0));
    let ticket: Arc<Mutex<dyn Mint>> = Arc::new(Mutex::new(CountingMint(Arc::clone(&mints))));
    let source = HalfOpen {
        attempts: Arc::clone(&attempts),
        release: Arc::clone(&release),
        ready: AtomicBool::new(false),
        ticket: Arc::clone(&ticket),
    };
    let (tokens, worker) = queue::start(move || Breaker::new(source, 1, Duration::ZERO));
    let (answers, received) = std::sync::mpsc::channel();
    {
        let answers = answers.clone();
        tokens.request(move |answer| {
            answers.send(answer).expect("collect the first answer");
        });
    }
    let first = received
        .recv_timeout(Duration::from_secs(5))
        .expect("the first caller is answered");
    assert!(
        matches!(&first, Err(AuthError::Credential(_))),
        "unexpected first answer: {first:?}"
    );

    for _ in 0..CALLERS {
        let answers = answers.clone();
        tokens.request(move |answer| {
            answers.send(answer).expect("collect a recovered answer");
        });
    }
    drop(answers);
    release.wait();
    let mut seen = HashSet::new();
    for _ in 0..CALLERS {
        let answer = received
            .recv_timeout(Duration::from_secs(5))
            .expect("every caller is answered");
        let token = answer.expect("the half-open attempt succeeds");
        assert!(
            token.starts_with("minted-"),
            "the token was not minted from the ticket: {token}"
        );
        assert!(seen.insert(token), "a token was handed out twice");
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(mints.load(Ordering::SeqCst), CALLERS);
    assert_eq!(seen.len(), CALLERS);
    drop(tokens);
    let closed = worker.join();
    assert!(closed.is_ok(), "worker close failed: {closed:?}");
}

#[test]
fn a_login_that_failed_for_another_reason_is_tried_again_with_the_same_password() {
    let file = TempPassword::new("right-secret");
    let skew = LoginError::Failed("Clock skew too great".into());
    let (login, logins, _) = FakeLogin::new([Err(skew), Ok(live())]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    let error = source.token().expect_err("the clocks disagree");
    assert!(matches!(&error, AuthError::Temporary { .. }), "{error}");
    source.token().expect("the password was never refused");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[test]
fn a_proof_pause_survives_a_password_file_change() {
    let file = TempPassword::new("wrong-secret");
    let (login, logins, _) = FakeLogin::new([Err(rejected("KDC_ERR_PREAUTH_FAILED")), Ok(live())]);
    let pause = Duration::from_millis(400);
    let mut source =
        PasswordSource::with_limits(login, Secret::File(file.path().to_path_buf()), 1, pause);
    let error = source.token().expect_err("the first proof is rejected");
    assert!(
        matches!(&error, AuthError::Credential(_)),
        "unexpected error: {error}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    file.write("right-secret");
    let error = source
        .token()
        .expect_err("the pause survives changing the password file");
    let until = match error {
        AuthError::Temporary { until, .. } => until,
        other => panic!("expected a proof pause, got {other:?}"),
    };
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    let remaining = until.saturating_duration_since(Instant::now());
    std::thread::sleep(remaining + Duration::from_millis(5));
    let token = source
        .token()
        .expect("the changed password is used once the pause ends");
    assert_eq!(token, "dGlja2V0");
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[test]
fn a_mark_survives_a_non_rejected_failure() {
    let file = TempPassword::new("marked-secret");
    let (login, logins, _) = FakeLogin::new([
        Err(rejected("KDC_ERR_PREAUTH_FAILED")),
        Err(LoginError::Failed("KDC unreachable".into())),
        Ok(live()),
    ]);
    let mut source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));

    let error = source
        .token()
        .expect_err("the KDC rejects the first password");
    assert!(
        matches!(&error, AuthError::Credential(_)),
        "unexpected error: {error}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 1);

    file.write("other-secret");
    let error = source
        .token()
        .expect_err("the changed password fails for another reason");
    assert!(
        matches!(&error, AuthError::Temporary { .. }),
        "unexpected error: {error}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 2);

    file.write("marked-secret");
    let error = source
        .token()
        .expect_err("the marked password stays refused");
    assert!(
        matches!(&error, AuthError::Credential(_)),
        "unexpected error: {error}"
    );
    assert_eq!(logins.load(Ordering::SeqCst), 2);
}

#[test]
fn a_void_attempt_does_not_count_towards_opening_the_breaker() {
    let file = TempPassword::new("right-secret");
    let (login, logins, _) = FakeLogin::new([Ok(live())]);
    let source = PasswordSource::new(login, Secret::File(file.path().to_path_buf()));
    let mut breaker = Breaker::new(source, 2, Duration::from_secs(60));
    let now = Instant::now();
    file.remove();
    for _ in 0..4 {
        let error = breaker
            .token_at(now)
            .expect_err("a missing password file cannot make a token");
        assert!(
            matches!(&error, AuthError::Credential(_)),
            "unexpected error: {error}"
        );
        assert_eq!(breaker.state(), State::Closed { failures: 0 });
    }
    assert_eq!(logins.load(Ordering::SeqCst), 0);

    file.write("right-secret");
    let token = breaker
        .token_at(now)
        .expect("a void attempt leaves the breaker closed");
    assert_eq!(token, "dGlja2V0");
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert_eq!(breaker.state(), State::Closed { failures: 0 });
}

/// BREAKER-8. A second look at the file could refuse the attempt, and the breaker would count that.
#[test]
fn an_admitted_attempt_is_not_refused_again() {
    struct Blind(Arc<AtomicUsize>);
    impl Login for Blind {
        type Tickets = FakeTickets;
        fn login(&self, _: &mut Proof<'_>, _: Instant) -> Result<FakeTickets, LoginError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(LoginError::Failed("no KDC answers".into()))
        }
    }
    let file = TempPassword::new("right-secret");
    let logins = Arc::new(AtomicUsize::new(0));
    let secret = Secret::File(file.path().to_path_buf());
    let mut source = PasswordSource::new(Blind(Arc::clone(&logins)), secret);
    let now = Instant::now();
    assert!(source.barred(now, false).is_none());
    file.remove();
    let error = source.token_at(now).unwrap_err();
    assert!(matches!(error, AuthError::Temporary { .. }), "{error}");
    assert_eq!(logins.load(Ordering::SeqCst), 1);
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

#[test]
fn the_password_that_was_checked_is_the_one_that_is_sent() {
    struct Recorder(Arc<Mutex<Vec<Vec<u8>>>>);
    impl Login for Recorder {
        type Tickets = FakeTickets;

        fn login(
            &self,
            proof: &mut Proof<'_>,
            _deadline: Instant,
        ) -> Result<FakeTickets, LoginError> {
            let password = proof.read()?;
            proof.sent = true;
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
        let end = Instant::now() + Duration::from_secs(10);
        let mut count = 0;
        while count < 20_000 || (sent.lock().unwrap().len() < 2 && Instant::now() < end) {
            let _ = source.token();
            count += 1;
        }
        flipping.store(false, Ordering::Relaxed);
    });
    let sent = sent.lock().unwrap();
    assert!(sent.len() > 1, "the change was never seen");
    let repeated = sent.windows(2).any(|pair| pair[0] == pair[1]);
    assert!(!repeated, "a rejected password was sent again");
}

#[test]
fn a_ticket_stays_lent_while_the_breaker_is_open() {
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
            Some(Arc::clone(&self.tickets))
        }
    }

    let refused = || Err(AuthError::Credential("login refused".into()));
    let source = Lending {
        tickets: Arc::new(Mutex::new(OneTicket)),
        results: vec![Ok("tok".into()), refused(), refused(), Ok("tok".into())].into_iter(),
    };
    let mut breaker = Breaker::new(source, 2, Duration::from_secs(10));
    let start = Instant::now();

    let token = breaker.token_at(start).expect("closed");
    assert_eq!(token, "tok");
    assert!(breaker.lend().is_some(), "closed breaker lends the ticket");

    let error = breaker.token_at(start).expect_err("one failure");
    assert!(matches!(&error, AuthError::Credential(_)), "{error}");
    assert!(
        breaker.lend().is_some(),
        "one failure still lends the ticket"
    );

    let error = breaker.token_at(start).expect_err("second failure");
    assert!(matches!(&error, AuthError::Credential(_)), "{error}");
    let until = match breaker.state() {
        State::Open { until } => until,
        other => panic!("expected open breaker, got {other:?}"),
    };
    let lent = breaker
        .lend()
        .expect("an open breaker keeps lending the held ticket");
    assert_eq!(
        lent.lock().expect("ticket lock").mint().as_deref(),
        Some("lent")
    );

    let token = breaker.token_at(until).expect("closed by the probe");
    assert_eq!(token, "tok");
    assert!(
        breaker.lend().is_some(),
        "recovered breaker lends the ticket"
    );
}

/// BREAKER-7.
#[test]
fn only_a_proven_tgt_can_trigger_an_immediate_replacement() {
    struct Kdc(Arc<AtomicUsize>);
    struct Tgt {
        generation: usize,
        used: bool,
    }

    impl Login for Kdc {
        type Tickets = Tgt;
        fn login(&self, proof: &mut Proof<'_>, _: Instant) -> Result<Tgt, LoginError> {
            proof.read()?;
            proof.sent = true;
            Ok(Tgt {
                generation: self.0.fetch_add(1, Ordering::SeqCst),
                used: false,
            })
        }
    }
    impl Tickets for Tgt {
        fn refresh_at(&self) -> SystemTime {
            live()
        }
        fn token(&mut self, _: Instant) -> Result<Vec<u8>, LoginError> {
            if self.used || self.generation == 1 {
                return Err(LoginError::Retired("retired by the KDC".into()));
            }
            self.used = true;
            Ok(b"ticket".to_vec())
        }
    }

    let logins = Arc::new(AtomicUsize::new(0));
    let file = TempPassword::new("first");
    let mut source = PasswordSource::new(
        Kdc(Arc::clone(&logins)),
        Secret::File(file.path().to_owned()),
    );
    source.token().unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert!(matches!(source.token(), Err(AuthError::Temporary { .. })));
    assert_eq!(logins.load(Ordering::SeqCst), 2);
    source.token().unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn provider_unwind_releases_waiters_and_future_requests() {
    struct Crashed;
    impl TokenSource for Crashed {
        fn token(&mut self) -> Result<String, AuthError> {
            panic!("provider stopped during the attempt");
        }
    }
    let (tokens, worker) = queue::start(|| Crashed);
    for _ in 0..2 {
        let result = tokio::time::timeout(Duration::from_secs(2), tokens.get())
            .await
            .unwrap();
        assert!(matches!(result, Err(AuthError::Other(_))));
    }
    drop(tokens);
    assert!(worker.join().is_err());
}

/// BREAKER-16: one refresh serves every request that the same ticket has failed.
#[test]
fn a_refresh_that_nobody_waits_for_is_not_started_twice() {
    struct Held;
    impl Mint for Held {
        fn usable(&self) -> bool {
            true
        }
        fn mint(&mut self) -> Option<String> {
            Some("held".into())
        }
    }
    struct Slow {
        refreshes: Arc<AtomicUsize>,
        go: std::sync::mpsc::Receiver<()>,
    }
    impl TokenSource for Slow {
        fn token(&mut self) -> Result<String, AuthError> {
            Ok("new".into())
        }
        fn lend(&self) -> Option<Lent> {
            Some(Arc::new(Mutex::new(Held)))
        }
        fn refresh(&mut self, _: bool, _: Instant) -> Option<Result<String, AuthError>> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            let _ = self.go.recv();
            Some(Ok("fresh".into()))
        }
    }

    let refreshes = Arc::new(AtomicUsize::new(0));
    let (go, wait) = std::sync::mpsc::channel();
    let count = Arc::clone(&refreshes);
    let (tokens, worker) = queue::start(move || Slow {
        refreshes: count,
        go: wait,
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(tokens.get()).unwrap();
    let (_, stamp) = runtime.block_on(tokens.issue(None)).unwrap();
    tokens.rejected(stamp);
    tokens.rejected(stamp);
    let limit = Instant::now() + Duration::from_secs(5);
    while refreshes.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < limit, "no refresh began");
        std::thread::yield_now();
    }
    drop(go);
    let (token, _) = runtime.block_on(tokens.issue(Some(stamp))).unwrap();
    assert!(["fresh", "held"].contains(&token.as_str()), "{token}");
    drop(tokens);
    worker.join().unwrap();
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
}

/// BREAKER-9.
#[test]
fn the_cooldown_begins_when_the_attempt_ends() {
    let (source, ..) = CountingSource::failing();
    let cooldown = Duration::from_secs(30);
    let mut breaker = Breaker::new(source, 1, cooldown);
    let end = Instant::now();
    let start = end.checked_sub(Duration::from_secs(20)).unwrap();
    assert!(breaker.token_at(start).is_err());
    let State::Open { until } = breaker.state() else {
        panic!("{:?}", breaker.state());
    };
    assert!(until >= end + cooldown);
}

/// BREAKER-8.
#[test]
fn a_refresh_refused_without_an_attempt_does_not_count_as_a_failure() {
    struct Barred;
    impl TokenSource for Barred {
        fn token(&mut self) -> Result<String, AuthError> {
            Ok("tok".into())
        }
        fn barred(&mut self, _: Instant, _: bool) -> Option<Refusal> {
            Some(Refusal(AuthError::Credential("no password".into())))
        }
        fn refresh(&mut self, _: bool, _: Instant) -> Option<Result<String, AuthError>> {
            panic!("the source has no way to try");
        }
    }
    let mut breaker = Breaker::new(Barred, 1, Duration::from_secs(30));
    let result = breaker.refresh(false, Instant::now());
    assert!(matches!(result, Some(Err(AuthError::Credential(_)))));
    assert_eq!(breaker.state(), State::Closed { failures: 0 });
}

/// Each token and each login takes its next answer from a list.
struct Scripted {
    tokens: Arc<Mutex<VecDeque<Result<(), LoginError>>>>,
    logins: Mutex<VecDeque<Result<(), LoginError>>>,
    refresh_at: SystemTime,
}

struct ScriptedTicket {
    tokens: Arc<Mutex<VecDeque<Result<(), LoginError>>>>,
    refresh_at: SystemTime,
}

impl Login for Scripted {
    type Tickets = ScriptedTicket;
    fn login(&self, proof: &mut Proof<'_>, _: Instant) -> Result<ScriptedTicket, LoginError> {
        proof.read()?;
        proof.sent = true;
        self.logins.lock().unwrap().pop_front().expect("a login")?;
        Ok(ScriptedTicket {
            tokens: Arc::clone(&self.tokens),
            refresh_at: self.refresh_at,
        })
    }
}

impl Tickets for ScriptedTicket {
    fn refresh_at(&self) -> SystemTime {
        self.refresh_at
    }
    fn expires(&self) -> SystemTime {
        live()
    }
    fn token(&mut self, _: Instant) -> Result<Vec<u8>, LoginError> {
        let next = self.tokens.lock().unwrap().pop_front();
        next.expect("a token").map(|()| b"ticket".to_vec())
    }
}

/// BREAKER-7: the old ticket has just failed, so without a new one the attempt is over.
#[test]
fn a_doubtful_ticket_is_not_asked_again_when_the_kdc_declines_a_new_one() {
    let tokens = [Ok(()), Err(LoginError::Doubt("doubt".into())), Ok(())];
    let tokens = Arc::new(Mutex::new(VecDeque::from(tokens)));
    let kdc = Scripted {
        tokens: Arc::clone(&tokens),
        logins: Mutex::new([Ok(()), Err(LoginError::Declined("no".into()))].into()),
        refresh_at: live(),
    };
    let file = TempPassword::new("secret");
    let mut source = PasswordSource::new(kdc, Secret::File(file.path().to_owned()));
    source.token().unwrap();
    assert!(matches!(source.token(), Err(AuthError::Temporary { .. })));
    assert_eq!(tokens.lock().unwrap().len(), 1);
}

/// BREAKER-15: a client is told to come back when the pause for password proofs is over.
#[test]
fn a_ticket_that_ends_during_the_pause_gives_the_end_of_the_pause() {
    let retired = LoginError::Retired("retired".into());
    let kdc = Scripted {
        tokens: Arc::new(Mutex::new([Ok(()), Ok(()), Err(retired)].into())),
        logins: Mutex::new([Ok(()), Err(LoginError::Declined("no".into()))].into()),
        refresh_at: SystemTime::UNIX_EPOCH,
    };
    let file = TempPassword::new("secret");
    let secret = Secret::File(file.path().to_owned());
    let pause = Duration::from_secs(60);
    let mut source = PasswordSource::with_limits(kdc, secret, 1, pause);
    let begin = Instant::now();
    source.token().unwrap();
    source.token().unwrap();
    let Err(AuthError::Temporary { until, .. }) = source.token() else {
        panic!("the ticket is retired");
    };
    assert!(until >= begin + pause);
}
