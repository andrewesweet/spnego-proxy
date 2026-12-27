//! Password logins, and the rule that keeps a wrong password from locking the account.
//!
//! Once the KDC has rejected a password, that password is not sent again. The file is read again
//! at every refused request and every five minutes, and logins resume when its content differs.

use std::fs::File;
use std::io::{IsTerminal, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::{hmac, rand};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::{AuthError, Lent, TokenSource};
use crate::log;

const RECHECK: Duration = Duration::from_mins(5);
/// The largest password file, line end included.
const MAX_PASSWORD: usize = 4096;

pub type Password = Zeroizing<Vec<u8>>;

/// Where the password comes from.
pub enum Secret {
    File(PathBuf),
    /// Typed at a terminal when the proxy started. It cannot change.
    Typed(Password),
}

impl Secret {
    /// Checks at start-up that there is a usable password.
    pub fn open(path: &str) -> Result<Self, String> {
        if !path.is_empty() {
            let path = PathBuf::from(path);
            read_file(&path)?;
            return Ok(Secret::File(path));
        }
        if !std::io::stdin().is_terminal() {
            return Err("no password file specified and stdin is not a terminal".into());
        }
        eprint!("Password: ");
        let typed =
            rpassword::read_password().map_err(|e| format!("failed to read password: {e}"))?;
        Ok(Secret::Typed(Zeroizing::new(typed.into_bytes())))
    }

    fn read(&self) -> Result<Password, String> {
        match self {
            Secret::File(path) => read_file(path),
            Secret::Typed(password) => Ok(password.clone()),
        }
    }

    fn describe(&self) -> &'static str {
        match self {
            Secret::File(_) => "password file",
            Secret::Typed(_) => "terminal input at start-up",
        }
    }
}

fn read_file(path: &Path) -> Result<Password, String> {
    let file = File::open(path).map_err(|e| format!("failed to open password file: {e}"))?;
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
    // Room for the largest password, so that no smaller copy is left behind by growing.
    let mut password = Zeroizing::new(Vec::with_capacity(2 * MAX_PASSWORD));
    file.take(MAX_PASSWORD as u64 + 1)
        .read_to_end(&mut password)
        .map_err(|e| format!("failed to read password file: {e}"))?;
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
    Ok(password)
}

/// Why a login failed.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    /// The KDC looked at the password and refused it.
    Rejected(String),
    /// Anything else, such as a KDC that cannot be reached. The password may be right.
    Failed(String),
}

/// Kerberos as this module needs it.
pub trait Login {
    type Tickets: Tickets;

    /// Makes exactly one login.
    fn login(&self, password: &[u8]) -> Result<Self::Tickets, LoginError>;
}

/// The tickets one login brought.
pub trait Tickets {
    /// When to log in again rather than use these.
    fn refresh_at(&self) -> SystemTime;

    /// Makes a fresh SPNEGO token without the password.
    fn token(&mut self) -> Result<Vec<u8>, String>;

    /// Lets others make tokens from these until they are dropped.
    fn lend(&self) -> Option<Lent> {
        None
    }
}

/// When to replace a ticket: five sixths of the way through its life.
pub fn refresh_deadline(issued: SystemTime, expires: SystemTime) -> SystemTime {
    let life = expires.duration_since(issued).unwrap_or_default();
    expires.checked_sub(life / 6).unwrap_or(expires)
}

struct Rejection {
    /// A keyed digest of the refused password. The key lives only in this process, so the digest
    /// is no help in guessing the password.
    fingerprint: hmac::Tag,
    warn_at: Instant,
}

pub struct PasswordSource<L: Login> {
    login: L,
    secret: Secret,
    key: hmac::Key,
    tickets: Option<L::Tickets>,
    rejection: Option<Rejection>,
    closed: bool,
}

impl<L: Login> PasswordSource<L> {
    pub fn new(login: L, secret: Secret) -> Self {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &rand::SystemRandom::new())
            .expect("the operating system provides random numbers");
        Self {
            login,
            secret,
            key,
            tickets: None,
            rejection: None,
            closed: false,
        }
    }

    /// Reads the password to log in with. It is refused while it is the one the KDC rejected.
    ///
    /// The caller must use this copy: the file may change back before another read.
    fn usable_password(&mut self) -> Result<Password, AuthError> {
        let Some(rejection) = &self.rejection else {
            return self.secret.read().map_err(|_| {
                AuthError::Credential(
                    "failed to get password: check password input and file permissions".into(),
                )
            });
        };
        let password = self.secret.read().map_err(|_| {
            AuthError::Credential("KDC rejected the configured password and the password cannot be re-read to check for a correction; check password input and file permissions".into())
        })?;
        if hmac::verify(&self.key, &password, rejection.fingerprint.as_ref()).is_ok() {
            return Err(AuthError::Credential(format!(
                "KDC rejected the configured password; refusing Kerberos logins until the password changes (source: {})",
                self.secret.describe()
            )));
        }
        self.rejection = None;
        log!(Info, "password changed; resuming Kerberos logins",
            "password_source" => self.secret.describe());
        Ok(password)
    }

    fn warn_rejected(&self) {
        log!(Warn, "KDC rejected the configured password; refusing Kerberos logins until the password changes",
            "password_source" => self.secret.describe(), "recheck_interval" => "5m0s");
    }

    fn log_in(&mut self) -> Result<L::Tickets, AuthError> {
        let password = self.usable_password()?;
        self.login.login(&password).map_err(|error| {
            let (LoginError::Rejected(message) | LoginError::Failed(message)) = &error;
            let message = format!("could not acquire client credential: {message}");
            if matches!(error, LoginError::Rejected(_)) {
                self.rejection = Some(Rejection {
                    fingerprint: hmac::sign(&self.key, &password),
                    warn_at: Instant::now() + RECHECK,
                });
                self.warn_rejected();
            }
            AuthError::Credential(message)
        })
    }
}

impl<L: Login> TokenSource for PasswordSource<L> {
    fn token(&mut self) -> Result<String, AuthError> {
        if self.closed {
            return Err(AuthError::Credential("token provider is closed".into()));
        }
        let mut tickets = match self.tickets.take() {
            Some(tickets) if SystemTime::now() < tickets.refresh_at() => tickets,
            _ => self.log_in()?,
        };
        let token = tickets.token();
        self.tickets = Some(tickets);
        token
            .map(|token| STANDARD.encode(token))
            .map_err(|e| AuthError::Negotiation(format!("could not initialize context: {e}")))
    }

    fn lend(&self) -> Option<Lent> {
        self.tickets.as_ref()?.lend()
    }

    fn next_check(&self) -> Option<Instant> {
        self.rejection.as_ref().map(|rejection| rejection.warn_at)
    }

    /// Looks for a corrected password without waiting for traffic, and repeats the warning.
    fn check(&mut self) {
        let _ = self.usable_password();
        if let Some(rejection) = &mut self.rejection {
            rejection.warn_at = Instant::now() + RECHECK;
            self.warn_rejected();
        }
    }

    fn close(&mut self) -> Result<(), AuthError> {
        self.closed = true;
        self.tickets = None;
        self.rejection = None;
        if let Secret::Typed(password) = &mut self.secret {
            *password = Zeroizing::default();
        }
        Ok(())
    }
}
