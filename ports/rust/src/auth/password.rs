use std::fs::File;
use std::io::{IsTerminal, Read};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{AuthError, Lent, Refusal, TokenSource};
use crate::log;

const ATTEMPT: Duration = Duration::from_secs(30);
const POLL_EVERY: Duration = Duration::from_millis(10);
// Leave time for a TGS exchange; an open breaker must answer promptly
// (BREAKER-1 and 4).
const FILE_WAIT: Duration = Duration::from_millis(500);
const RECHECK: Duration = Duration::from_mins(5);
/// The largest password file, line end included.
const MAX_PASSWORD: usize = 4096;

pub type Password = Zeroizing<Vec<u8>>;

pub enum Secret {
    File(PathBuf),
    /// A pipe supplied at start-up cannot be rewound for the proof.
    Pipe(Password),
    Typed(Password),
}

impl Secret {
    pub fn open(path: &str) -> Result<Self, String> {
        if !path.is_empty() {
            let path = PathBuf::from(path);
            let (password, pipe) = read_file(&path, None)?;
            return Ok(if pipe {
                Secret::Pipe(password)
            } else {
                Secret::File(path)
            });
        }
        if !std::io::stdin().is_terminal() {
            return Err("no password file specified and stdin is not a terminal".into());
        }
        eprint!("Password: ");
        let typed =
            rpassword::read_password().map_err(|e| format!("failed to read password: {e}"))?;
        Ok(Secret::Typed(Zeroizing::new(typed.into_bytes())))
    }

    fn describe(&self) -> &'static str {
        match self {
            Secret::File(_) | Secret::Pipe(_) => "password file",
            Secret::Typed(_) => "terminal input at start-up",
        }
    }
}

fn read_file(path: &Path, deadline: Option<Instant>) -> Result<(Password, bool), String> {
    // At start-up wait for the pipe's writer. After start-up a blocking
    // open would pin the reader to an old FIFO even after a file rename.
    let mut options = File::options();
    if deadline.is_some() {
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .read(true)
        .open(path)
        .map_err(|e| format!("failed to open password file: {e}"))?;
    let info = file
        .metadata()
        .map_err(|e| format!("failed to stat password file: {e}"))?;
    let mode = info.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "password file {} has insecure permissions {mode:04o}; must not be accessible by group or others (e.g. 0600)",
            path.display()
        ));
    }
    // Room for the largest password so the buffer never grows and leaves a copy.
    let mut password = Zeroizing::new(Vec::with_capacity(2 * MAX_PASSWORD));
    let pipe = info.file_type().is_fifo();
    let mut input = file.take(MAX_PASSWORD as u64 + 1);
    loop {
        match input.read_to_end(&mut password) {
            // Wait for the FIFO; never accept a partial password.
            Ok(0) if pipe && password.is_empty() && deadline.is_some() => {}
            Err(e) if pipe && e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => break,
            Err(e) => return Err(format!("failed to read password file: {e}")),
        }
        let Some(left) = deadline.and_then(|end| end.checked_duration_since(Instant::now())) else {
            return Err("password file timed out".into());
        };
        std::thread::sleep(left.min(POLL_EVERY));
    }
    // A password cut short would be a wrong one, which counts towards a lockout.
    if password.len() > MAX_PASSWORD {
        return Err(format!(
            "password file {} is larger than {MAX_PASSWORD} bytes",
            path.display()
        ));
    }
    while password.last().is_some_and(|b| matches!(b, b'\r' | b'\n')) {
        password.pop();
    }
    Ok((password, pipe))
}

/// File opens and reads can block in the kernel indefinitely. Only this detached
/// thread touches the file after start-up; it owns no tickets or login state.
struct FileReader {
    request: mpsc::Sender<Instant>,
    reply: mpsc::Receiver<Option<Password>>,
    pending: bool,
}

impl FileReader {
    fn start(path: PathBuf) -> Result<Self, ()> {
        let (request, work) = mpsc::channel::<Instant>();
        let (send, reply) = mpsc::channel();
        std::thread::Builder::new()
            .name("password-file".into())
            .spawn(move || {
                for deadline in work {
                    let value = read_file(&path, Some(deadline))
                        .ok()
                        .map(|(password, _)| password);
                    let result = if Instant::now() < deadline {
                        value
                    } else {
                        None
                    };
                    if send.send(result).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| ())?;
        Ok(Self {
            request,
            reply,
            pending: false,
        })
    }

    fn read(&mut self, deadline: Instant, stop: &CancellationToken) -> Option<Password> {
        let deadline = deadline.min(Instant::now() + FILE_WAIT);
        // Share a previous caller's pending read, but never reuse its value
        // for a new check or proof.
        if self.pending {
            let _ = self.receive(deadline, stop);
        }
        if self.pending || stop.is_cancelled() || Instant::now() >= deadline {
            return None;
        }
        self.request.send(deadline).ok()?;
        self.pending = true;
        self.receive(deadline, stop)
    }

    fn receive(&mut self, deadline: Instant, stop: &CancellationToken) -> Option<Password> {
        while !stop.is_cancelled() {
            let left = deadline.checked_duration_since(Instant::now())?;
            match self.reply.recv_timeout(left.min(POLL_EVERY)) {
                Ok(value) => {
                    self.pending = false;
                    return value.filter(|_| Instant::now() < deadline && !stop.is_cancelled());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        None
    }
}

struct Input {
    secret: Secret,
    reader: Option<FileReader>,
    stop: CancellationToken,
}

impl Input {
    fn read(&mut self, deadline: Instant) -> Option<Password> {
        match &self.secret {
            Secret::File(path) => {
                if self.reader.is_none() {
                    self.reader = Some(FileReader::start(path.clone()).ok()?);
                }
                self.reader.as_mut()?.read(deadline, &self.stop)
            }
            Secret::Pipe(password) | Secret::Typed(password) => Some(password.clone()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    /// The KDC looked at the password and refused it.
    Rejected(String),
    /// Anything else, such as a KDC that cannot be reached. The password may be right.
    Failed(String),
    Declined(String),
    Configuration(String),
    Retired(String),
    Doubt(String),
    Barred(String),
}

pub trait Login {
    type Tickets: Tickets;

    /// Makes exactly one login.
    fn login(&self, proof: &mut Proof, deadline: Instant) -> Result<Self::Tickets, LoginError>;
}

pub trait Tickets {
    fn refresh_at(&self) -> SystemTime;

    fn expires(&self) -> SystemTime {
        self.refresh_at()
    }

    fn token(&mut self, deadline: Instant) -> Result<Vec<u8>, LoginError>;

    fn lend(&self) -> Option<Lent> {
        None
    }
}

pub fn refresh_deadline(issued: SystemTime, expires: SystemTime) -> SystemTime {
    let life = expires.duration_since(issued).unwrap_or_default();
    expires.checked_sub(life / 6).unwrap_or(expires)
}

struct Rejection {
    /// Keyed digest of the refused password. The key is process-local, so the digest
    /// does not help guessing the password.
    fingerprint: hmac::Tag,
    warn_at: Instant,
}

pub struct Proof<'a> {
    input: &'a mut Input,
    deadline: Instant,
    key: &'a hmac::Key,
    rejection: Option<&'a Rejection>,
    fingerprint: Option<hmac::Tag>,
    pub sent: bool,
    pub(super) accepted: bool,
    pub(super) tried: bool,
}

impl Proof<'_> {
    pub fn read(&mut self) -> Result<Password, LoginError> {
        let password = checked(self.input, self.deadline, self.key, self.rejection)
            .map_err(LoginError::Barred)?;
        self.fingerprint = Some(hmac::sign(self.key, &password));
        Ok(password)
    }
}

fn checked(
    input: &mut Input,
    deadline: Instant,
    key: &hmac::Key,
    rejection: Option<&Rejection>,
) -> Result<Password, String> {
    let password = input
        .read(deadline)
        .ok_or("failed to get password: check password input and file permissions")?;
    if password.is_empty() || password.contains(&0) {
        return Err("missing or invalid password".into());
    }
    if rejection.is_some_and(|r| hmac::verify(key, &password, r.fingerprint.as_ref()).is_ok()) {
        return Err(format!(
            "KDC rejected the configured password; refusing Kerberos logins until the password changes (source: {})",
            input.secret.describe()
        ));
    }
    Ok(password)
}

struct Budget {
    limit: u32,
    pause: Duration,
    spent: u32,
    reset: Option<Instant>,
    raised: bool,
}

impl Budget {
    fn blocked(&mut self, now: Instant) -> Option<Instant> {
        if !self.raised && self.reset.is_some_and(|at| now >= at) {
            self.spent = 0;
            self.reset = None;
        }
        self.reset.filter(|_| self.spent >= self.limit)
    }

    fn charge(&mut self) {
        if self.limit != 0 {
            self.spent += 1;
            self.raised = true;
        }
    }
}

/// How a login ends that leaves a TGT to use.
#[must_use]
#[derive(PartialEq, Eq)]
enum Tgt {
    New,
    /// The KDC gave no new one, and the old one has not expired.
    Kept,
}

pub struct PasswordSource<L: Login> {
    login: L,
    input: Input,
    key: hmac::Key,
    tickets: Option<L::Tickets>,
    doubtful: bool,
    proven: bool,
    service: Option<Lent>,
    rejection: Option<Rejection>,
    budget: Budget,
    closed: bool,
}

impl<L: Login> PasswordSource<L> {
    pub fn new(login: L, secret: Secret) -> Self {
        Self::with_limits(login, secret, 4, Duration::from_mins(17))
    }

    pub fn with_limits(login: L, secret: Secret, limit: u32, pause: Duration) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        crate::random::fill(&mut *key);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*key);
        Self {
            login,
            input: Input {
                secret,
                reader: None,
                stop: CancellationToken::new(),
            },
            key,
            tickets: None,
            service: None,
            doubtful: false,
            proven: false,
            rejection: None,
            closed: false,
            budget: Budget {
                limit,
                pause,
                spent: 0,
                reset: None,
                raised: false,
            },
        }
    }

    #[must_use]
    pub fn with_stop(mut self, stop: CancellationToken) -> Self {
        self.input.stop = stop;
        self
    }

    fn warn_rejected(&self) {
        log!(Warn, "KDC rejected the configured password; refusing Kerberos logins until the password changes",
            "password_source" => self.input.secret.describe(), "recheck_interval" => "5m0s");
    }

    fn login_bar(&mut self, now: Instant, deadline: Instant) -> Option<Refusal> {
        let paused = self.budget.blocked(now);
        if let Err(message) = checked(
            &mut self.input,
            deadline,
            &self.key,
            self.rejection.as_ref(),
        ) {
            return Some(Refusal(AuthError::Credential(message)));
        }
        paused.map(|until| {
            Refusal(AuthError::Temporary {
                message: "password proofs exhausted".into(),
                negotiation: false,
                until,
            })
        })
    }

    fn log_in(&mut self, deadline: Instant) -> Result<Tgt, AuthError> {
        let mut proof = Proof {
            input: &mut self.input,
            deadline,
            key: &self.key,
            rejection: self.rejection.as_ref(),
            fingerprint: None,
            sent: false,
            accepted: false,
            tried: false,
        };
        let outcome = self.login.login(&mut proof, deadline);
        if proof.tried || proof.sent {
            self.doubtful = false;
        }
        if proof.sent {
            let accepted = proof.accepted || outcome.is_ok();
            if !accepted {
                self.budget.charge();
            }
            if matches!(outcome, Err(LoginError::Rejected(_))) {
                self.rejection = proof.fingerprint.map(|fingerprint| Rejection {
                    fingerprint,
                    warn_at: Instant::now() + RECHECK,
                });
                self.warn_rejected();
            } else if accepted && self.rejection.take().is_some() {
                log!(Info, "password changed; resuming Kerberos logins", "password_source" => self.input.secret.describe());
            }
        }
        match outcome {
            Ok(tickets) => {
                self.tickets = Some(tickets);
                self.proven = false;
                Ok(Tgt::New)
            }
            Err(
                LoginError::Rejected(_)
                | LoginError::Barred(_)
                | LoginError::Configuration(_)
                | LoginError::Declined(_),
            ) if self
                .tickets
                .as_ref()
                .is_some_and(|t| SystemTime::now() < t.expires()) =>
            {
                Ok(Tgt::Kept)
            }
            Err(error) => Err(self.failure(error, false)),
        }
    }

    fn attempt(&mut self, start: Instant) -> Result<String, AuthError> {
        let deadline = start + ATTEMPT;
        let login = self.tickets.is_none()
            || ((self.doubtful || self.due().is_some_and(|at| SystemTime::now() >= at))
                && self.login_bar(Instant::now(), deadline).is_none());
        if login {
            let _ = self.log_in(deadline)?;
        }
        loop {
            let tickets = self
                .tickets
                .as_mut()
                .expect("admitted with a TGT or logged in");
            match tickets.token(deadline) {
                Ok(token) => {
                    self.proven = true;
                    self.service = tickets.lend();
                    return Ok(STANDARD.encode(token));
                }
                Err(error @ (LoginError::Retired(_) | LoginError::Doubt(_)))
                    if self.proven && !login =>
                {
                    let failure = self.failure(error, true);
                    if self.login_bar(Instant::now(), deadline).is_some() {
                        return Err(failure);
                    }
                    if self.log_in(deadline)? == Tgt::Kept {
                        return Err(failure);
                    }
                }
                Err(error) => return Err(self.failure(error, true)),
            }
        }
    }

    fn failure(&mut self, error: LoginError, negotiation: bool) -> AuthError {
        let message = match error {
            LoginError::Configuration(m) => {
                return if negotiation {
                    AuthError::Negotiation(m)
                } else {
                    AuthError::Credential(m)
                };
            }
            LoginError::Barred(m) | LoginError::Rejected(m) if self.tickets.is_none() => {
                return AuthError::Credential(m);
            }
            LoginError::Retired(m) => {
                self.tickets = None;
                m
            }
            LoginError::Doubt(m) => {
                self.doubtful = true;
                m
            }
            LoginError::Failed(m)
            | LoginError::Declined(m)
            | LoginError::Rejected(m)
            | LoginError::Barred(m) => m,
        };
        let now = Instant::now();
        let until = if self.tickets.is_none() {
            self.budget.blocked(now).unwrap_or(now)
        } else {
            now
        };
        AuthError::Temporary {
            message,
            negotiation,
            until,
        }
    }
}

impl<L: Login> TokenSource for PasswordSource<L> {
    fn barred(&mut self, now: Instant, due_refresh: bool) -> Option<Refusal> {
        if self.closed {
            return Some(Refusal(AuthError::Credential(
                "token provider is closed".into(),
            )));
        }
        if self
            .tickets
            .as_ref()
            .is_some_and(|t| SystemTime::now() < t.expires())
        {
            if !due_refresh {
                return None;
            }
        } else {
            self.tickets = None;
        }
        self.login_bar(now, now + ATTEMPT)
    }

    fn token(&mut self) -> Result<String, AuthError> {
        let now = Instant::now();
        match self.barred(now, false) {
            Some(Refusal(error)) => Err(error),
            None => self.token_at(now),
        }
    }

    fn token_at(&mut self, start: Instant) -> Result<String, AuthError> {
        let mut result = self.attempt(start);
        if std::mem::take(&mut self.budget.raised) {
            // The pause starts after any fallback TGS using the previous ticket.
            let reset = Instant::now() + self.budget.pause;
            self.budget.reset = Some(reset);
            if self.budget.spent >= self.budget.limit
                && self.tickets.is_none()
                && let Err(AuthError::Temporary { until, .. }) = &mut result
            {
                *until = reset;
            }
        }
        result
    }

    fn due(&self) -> Option<SystemTime> {
        Some(
            self.tickets
                .as_ref()
                .map_or(SystemTime::UNIX_EPOCH, Tickets::refresh_at),
        )
    }

    fn lend(&self) -> Option<Lent> {
        self.service.clone()
    }

    fn next_check(&self) -> Option<Instant> {
        self.rejection.as_ref().map(|rejection| rejection.warn_at)
    }

    fn check(&mut self) {
        if let Some(rejection) = &mut self.rejection {
            rejection.warn_at = Instant::now() + RECHECK;
            let deadline = Instant::now() + FILE_WAIT;
            if checked(&mut self.input, deadline, &self.key, Some(rejection)).is_err() {
                self.warn_rejected();
            }
        }
    }

    fn close(&mut self) -> Result<(), AuthError> {
        self.closed = true;
        self.tickets = None;
        self.service = None;
        self.rejection = None;
        self.input.reader = None;
        if let Secret::Typed(password) | Secret::Pipe(password) = &mut self.input.secret {
            *password = Zeroizing::default();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::krb5::KerberosTickets;

    #[test]
    fn a_late_file_result_is_shared_but_never_used_for_a_new_proof() {
        let (request, work) = mpsc::channel();
        let (send, reply) = mpsc::channel();
        let mut reader = FileReader {
            request,
            reply,
            pending: false,
        };
        let stop = CancellationToken::new();
        for _ in 0..2 {
            let end = Instant::now() + Duration::from_millis(20);
            assert!(reader.read(end, &stop).is_none());
        }
        assert_eq!(work.try_iter().count(), 1);
        send.send(Some(Zeroizing::new(b"old".to_vec()))).unwrap();
        let file = std::thread::spawn(move || {
            work.recv().unwrap();
            send.send(Some(Zeroizing::new(b"new".to_vec()))).unwrap();
        });
        let password = reader.read(Instant::now() + ATTEMPT, &stop).unwrap();
        assert_eq!(password.as_slice(), b"new");
        file.join().unwrap();
    }

    struct LocalRefusal;

    impl Login for LocalRefusal {
        type Tickets = KerberosTickets;

        fn login(&self, proof: &mut Proof<'_>, _: Instant) -> Result<Self::Tickets, LoginError> {
            proof.read()?;
            proof.sent = true;
            proof.accepted = true;
            Err(LoginError::Failed("ticket outside clockskew".into()))
        }
    }

    #[test]
    fn locally_refused_grant_does_not_spend_a_password_try() {
        let mut source = PasswordSource::with_limits(
            LocalRefusal,
            Secret::Typed(Zeroizing::new(b"test".to_vec())),
            1,
            Duration::from_secs(60),
        );
        for _ in 0..2 {
            assert!(matches!(source.token(), Err(AuthError::Temporary { .. })));
            assert!(source.barred(Instant::now(), false).is_none());
            assert!(source.tickets.is_none());
        }
    }
}
