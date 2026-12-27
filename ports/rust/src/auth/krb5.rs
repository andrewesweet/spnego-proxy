//! Kerberos logins and SPNEGO tokens through MIT `libkrb5`.
//!
//! This is the only module that calls C. The tickets live in a `MEMORY:` cache, never in a file.
//! The bindings are written by hand from `krb5.h`.
//!
//! The first token of a GSSAPI exchange is an AP-REQ in a fixed wrapping, which this module writes
//! itself. GSSAPI would read krb5.conf again and set up a whole context for every token.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::password::{Login, LoginError, Tickets, refresh_deadline};
use super::{Lent, Mint};

/// Types and functions as the C headers declare them on 64-bit Linux.
mod ffi {
    use super::{c_char, c_void};

    pub type Code = i32;
    pub type Context = *mut c_void;
    pub type Principal = *mut c_void;
    pub type Cache = *mut c_void;
    pub type InitCreds = *mut c_void;
    pub type AuthContext = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TicketTimes {
        pub auth: i32,
        pub start: i32,
        pub end: i32,
        pub renew_till: i32,
    }

    /// `krb5_data`, and `krb5_keyblock` without its encryption type.
    #[repr(C)]
    pub struct Data {
        pub magic: i32,
        pub length: u32,
        pub data: *mut c_char,
    }

    impl Data {
        pub const EMPTY: Self = Self {
            magic: 0,
            length: 0,
            data: std::ptr::null_mut(),
        };
    }

    #[repr(C)]
    pub struct Creds {
        magic: i32,
        pub client: Principal,
        pub server: Principal,
        key_magic: i32,
        key_type: i32,
        key_length: u32,
        key: *mut u8,
        pub times: TicketTimes,
        is_session_key: u32,
        flags: i32,
        addresses: *mut *mut c_void,
        ticket: Data,
        second_ticket: Data,
        auth_data: *mut *mut c_void,
    }

    // Measured with the C compiler. libkrb5 writes the whole struct.
    const _: () = assert!(size_of::<Creds>() == 120);
    const _: () = assert!(std::mem::offset_of!(Creds, times) == 48);

    pub const PREAUTH_FAILED: Code = -1_765_328_360;
    /// No host name lookups: the name in the flag is the name of the service.
    pub const NT_UNKNOWN: i32 = 0;
    pub const AP_OPTS_USE_SUBKEY: i32 = 1;
    pub const AUTH_CONTEXT_DO_SEQUENCE: i32 = 4;
    /// The checksum type of GSSAPI, whose content is not a checksum but flags (RFC 4121 §4.1.1).
    pub const GSS_CHECKSUM: i32 = 0x8003;

    unsafe extern "C" {
        pub fn krb5_init_context(context: *mut Context) -> Code;
        pub fn krb5_free_context(context: Context);
        pub fn krb5_get_error_message(context: Context, code: Code) -> *const c_char;
        pub fn krb5_free_error_message(context: Context, message: *const c_char);
        pub fn krb5_parse_name(context: Context, name: *const c_char, out: *mut Principal) -> Code;
        pub fn krb5_sname_to_principal(
            context: Context,
            host: *const c_char,
            service: *const c_char,
            kind: i32,
            out: *mut Principal,
        ) -> Code;
        pub fn krb5_free_principal(context: Context, principal: Principal);
        pub fn krb5_init_creds_init(
            context: Context,
            client: Principal,
            prompter: *mut c_void,
            data: *mut c_void,
            start_time: i32,
            options: *mut c_void,
            out: *mut InitCreds,
        ) -> Code;
        pub fn krb5_init_creds_set_password(
            context: Context,
            login: InitCreds,
            password: *const c_char,
        ) -> Code;
        pub fn krb5_init_creds_get(context: Context, login: InitCreds) -> Code;
        pub fn krb5_init_creds_get_creds(
            context: Context,
            login: InitCreds,
            out: *mut Creds,
        ) -> Code;
        pub fn krb5_init_creds_free(context: Context, login: InitCreds);
        pub fn krb5_free_cred_contents(context: Context, creds: *mut Creds);
        pub fn krb5_cc_new_unique(
            context: Context,
            kind: *const c_char,
            hint: *const c_char,
            out: *mut Cache,
        ) -> Code;
        pub fn krb5_cc_initialize(context: Context, cache: Cache, client: Principal) -> Code;
        pub fn krb5_cc_store_cred(context: Context, cache: Cache, creds: *mut Creds) -> Code;
        pub fn krb5_cc_destroy(context: Context, cache: Cache) -> Code;
        pub fn krb5_get_credentials(
            context: Context,
            options: i32,
            cache: Cache,
            wanted: *mut Creds,
            out: *mut *mut Creds,
        ) -> Code;
        pub fn krb5_free_creds(context: Context, creds: *mut Creds);
        pub fn krb5_auth_con_init(context: Context, out: *mut AuthContext) -> Code;
        pub fn krb5_auth_con_free(context: Context, exchange: AuthContext) -> Code;
        pub fn krb5_auth_con_setflags(context: Context, exchange: AuthContext, flags: i32) -> Code;
        pub fn krb5_auth_con_set_req_cksumtype(
            context: Context,
            exchange: AuthContext,
            kind: i32,
        ) -> Code;
        pub fn krb5_mk_req_extended(
            context: Context,
            exchange: *mut AuthContext,
            options: i32,
            checksum: *mut Data,
            ticket: *mut Creds,
            out: *mut Data,
        ) -> Code;
        pub fn krb5_free_data_contents(context: Context, data: *mut Data);
    }
}

/// 1.3.6.1.5.5.2 (SPNEGO) and 1.2.840.113554.1.2.2 (Kerberos) in DER.
const SPNEGO: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const KERBEROS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// What GSSAPI puts in place of a checksum: the length and value of the hash of the channel
/// bindings, of which there are none, and the flags for confidentiality, integrity and transfer.
const GSS_FLAGS: [u8; 24] = [
    16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30, 0x01, 0, 0,
];

/// A libkrb5 context. Shared by everything made from it, and used by one thread at a time.
struct Context(ffi::Context);

impl Context {
    fn new() -> Result<Rc<Self>, String> {
        let mut raw = ptr::null_mut();
        // SAFETY: `raw` is a valid place for the new context.
        let code = unsafe { ffi::krb5_init_context(&raw mut raw) };
        if code != 0 {
            return Err(format!("krb5_init_context failed with code {code}"));
        }
        Ok(Rc::new(Self(raw)))
    }

    /// Turns a libkrb5 result into a `Result` with the library's own message.
    fn check(&self, code: ffi::Code) -> Result<(), Error> {
        if code == 0 {
            return Ok(());
        }
        // SAFETY: the context is live. The message is a NUL-terminated string that stays valid
        // until it is freed, once, after being copied.
        let message = unsafe {
            let raw = ffi::krb5_get_error_message(self.0, code);
            let message = CStr::from_ptr(raw).to_string_lossy().into_owned();
            ffi::krb5_free_error_message(self.0, raw);
            message
        };
        Err(Error { code, message })
    }

    fn parse_name(self: &Rc<Self>, name: &CStr) -> Result<Principal, Error> {
        let mut raw = ptr::null_mut();
        // SAFETY: the context is live, `name` is NUL-terminated and `raw` can hold the result.
        self.check(unsafe { ffi::krb5_parse_name(self.0, name.as_ptr(), &raw mut raw) })?;
        Ok(Principal(raw, Rc::clone(self)))
    }

    /// The principal of a service, in the realm krb5.conf gives its host.
    fn service(self: &Rc<Self>, service: &CStr, host: &CStr) -> Result<Principal, Error> {
        let mut raw = ptr::null_mut();
        // SAFETY: the context is live, both names are NUL-terminated and `raw` can hold the result.
        self.check(unsafe {
            ffi::krb5_sname_to_principal(
                self.0,
                host.as_ptr(),
                service.as_ptr(),
                ffi::NT_UNKNOWN,
                &raw mut raw,
            )
        })?;
        Ok(Principal(raw, Rc::clone(self)))
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context is live, and everything made from it holds an `Rc` of it, so
        // nothing uses it afterwards.
        unsafe { ffi::krb5_free_context(self.0) };
    }
}

struct Error {
    code: ffi::Code,
    message: String,
}

impl From<Error> for LoginError {
    fn from(error: Error) -> Self {
        if error.code == ffi::PREAUTH_FAILED {
            LoginError::Rejected(format!("KDC_ERR_PREAUTH_FAILED: {}", error.message))
        } else {
            LoginError::Failed(error.message)
        }
    }
}

struct Principal(ffi::Principal, Rc<Context>);

impl Drop for Principal {
    fn drop(&mut self) {
        // SAFETY: the principal came from this context and is freed once.
        unsafe { ffi::krb5_free_principal(self.1.0, self.0) };
    }
}

/// One login in progress.
struct InitCreds(ffi::InitCreds, Rc<Context>);

impl Drop for InitCreds {
    fn drop(&mut self) {
        // SAFETY: the login came from this context and is freed once.
        unsafe { ffi::krb5_init_creds_free(self.1.0, self.0) };
    }
}

struct Creds(ffi::Creds, Rc<Context>);

impl Drop for Creds {
    fn drop(&mut self) {
        // SAFETY: the contents were filled in by this context and are freed once.
        unsafe { ffi::krb5_free_cred_contents(self.1.0, &raw mut self.0) };
    }
}

/// A `MEMORY:` ticket cache.
struct Cache(ffi::Cache, Rc<Context>);

impl Cache {
    fn holding(creds: &mut Creds, client: &Principal) -> Result<Self, Error> {
        let context = Rc::clone(&creds.1);
        let mut raw = ptr::null_mut();
        // SAFETY: the context is live, the type is NUL-terminated and `raw` can hold the result.
        context.check(unsafe {
            ffi::krb5_cc_new_unique(context.0, c"MEMORY".as_ptr(), ptr::null(), &raw mut raw)
        })?;
        let cache = Self(raw, context);
        let context = &cache.1;
        // SAFETY: cache, client and credentials are live and belong to this context. Storing
        // copies the credentials.
        unsafe {
            context.check(ffi::krb5_cc_initialize(context.0, cache.0, client.0))?;
            context.check(ffi::krb5_cc_store_cred(
                context.0,
                cache.0,
                &raw mut creds.0,
            ))?;
        }
        Ok(cache)
    }

    /// Finds a ticket for `service`, or asks the KDC for one.
    fn ticket(&self, client: &Principal, service: &Principal) -> Result<Ticket, Error> {
        // SAFETY: `Creds` is plain integers and pointers, for which zero is a valid value.
        let mut wanted: ffi::Creds = unsafe { std::mem::zeroed() };
        (wanted.client, wanted.server) = (client.0, service.0);
        let mut raw = ptr::null_mut();
        // SAFETY: the context, the cache and both principals are live. The call copies `wanted`,
        // which does not own the principals, and `raw` can hold the result.
        self.1.check(unsafe {
            ffi::krb5_get_credentials(self.1.0, 0, self.0, &raw mut wanted, &raw mut raw)
        })?;
        Ok(Ticket(raw, Rc::clone(&self.1)))
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: the cache came from this context. Destroying it also closes the handle. For a
        // `MEMORY:` cache that always succeeds.
        unsafe { ffi::krb5_cc_destroy(self.1.0, self.0) };
    }
}

/// A service ticket with its session key.
struct Ticket(*mut ffi::Creds, Rc<Context>);

impl Ticket {
    fn expires(&self) -> SystemTime {
        // SAFETY: the ticket is live and only this value refers to it.
        timestamp(unsafe { (*self.0).times.end })
    }

    /// Makes a new AP-REQ, as GSSAPI would for an exchange without mutual authentication.
    fn request(&self) -> Result<Request, Error> {
        let context = &self.1;
        let mut raw = ptr::null_mut();
        // SAFETY: the context is live and `raw` can hold the result.
        context.check(unsafe { ffi::krb5_auth_con_init(context.0, &raw mut raw) })?;
        let mut exchange = AuthContext(raw, Rc::clone(context));
        let mut flags = GSS_FLAGS;
        let mut checksum = ffi::Data {
            magic: 0,
            length: 24,
            data: flags.as_mut_ptr().cast(),
        };
        let mut out = Request(ffi::Data::EMPTY, Rc::clone(context));
        // SAFETY: context, exchange and ticket are live, `checksum` describes `flags`, which the
        // call only reads, and `out` can hold the result.
        unsafe {
            context.check(ffi::krb5_auth_con_setflags(
                context.0,
                exchange.0,
                ffi::AUTH_CONTEXT_DO_SEQUENCE,
            ))?;
            context.check(ffi::krb5_auth_con_set_req_cksumtype(
                context.0,
                exchange.0,
                ffi::GSS_CHECKSUM,
            ))?;
            context.check(ffi::krb5_mk_req_extended(
                context.0,
                &raw mut exchange.0,
                ffi::AP_OPTS_USE_SUBKEY,
                &raw mut checksum,
                self.0,
                &raw mut out.0,
            ))?;
        }
        Ok(out)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        // SAFETY: the ticket came from this context and is freed once.
        unsafe { ffi::krb5_free_creds(self.1.0, self.0) };
    }
}

/// The state of one exchange with a service.
struct AuthContext(ffi::AuthContext, Rc<Context>);

impl Drop for AuthContext {
    fn drop(&mut self) {
        // SAFETY: the state came from this context and is freed once.
        unsafe { ffi::krb5_auth_con_free(self.1.0, self.0) };
    }
}

/// An AP-REQ that libkrb5 allocated.
struct Request(ffi::Data, Rc<Context>);

impl Request {
    fn bytes(&self) -> &[u8] {
        if self.0.data.is_null() {
            return &[];
        }
        // SAFETY: libkrb5 set `data` to `length` bytes that live until they are freed, which needs
        // `self` to be dropped.
        unsafe { std::slice::from_raw_parts(self.0.data.cast(), self.0.length as usize) }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: the data is empty or came from libkrb5, and is freed once.
        unsafe { ffi::krb5_free_data_contents(self.1.0, &raw mut self.0) };
    }
}

/// One DER element, whose content is the concatenation of `parts`.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(length + 6);
    out.push(tag);
    let bytes = length.to_be_bytes();
    let digits = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
    if length >= 0x80 {
        out.push(0x80 | u8::try_from(digits.len()).unwrap_or_default());
        out.extend_from_slice(digits);
    } else {
        out.push(bytes[bytes.len() - 1]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Wraps an AP-REQ in a Kerberos token (RFC 4121 §4.1) and that in a `NegTokenInit` that offers
/// only Kerberos (RFC 4178 §4.2.1).
fn first_token(request: &[u8]) -> Vec<u8> {
    let kerberos = der(0x60, &[KERBEROS, &[0x01, 0x00], request]);
    let offered = der(0xa0, &[&der(0x30, &[KERBEROS])]);
    let token = der(0xa2, &[&der(0x04, &[&kerberos])]);
    let init = der(0xa0, &[&der(0x30, &[&offered, &token])]);
    der(0x60, &[SPNEGO, &init])
}

/// Logs one user in with a password.
pub struct Kerberos {
    client: CString,
    service: CString,
    host: CString,
}

impl Kerberos {
    /// `spn` is `service/host` or `service@host`.
    pub fn new(user: &str, realm: &str, spn: &str) -> Result<Self, String> {
        let text = |s: &str| CString::new(s).map_err(|_| format!("{s:?} contains a NUL byte"));
        let spn = normalize_spn(spn);
        let (service, host) = spn.split_once('/').unwrap_or(("HTTP", &spn));
        Ok(Self {
            client: text(&format!("{user}@{realm}"))?,
            service: text(service)?,
            host: text(host)?,
        })
    }

    /// Checks that libkrb5 can read its configuration.
    pub fn check_config(path: &Path) -> Result<(), String> {
        std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|_| Context::new().map(drop))
            .map_err(|e| format!("failed to load kerberos config: {e}"))
    }
}

/// The service principal in the form Kerberos uses, `service/host`.
pub fn normalize_spn(spn: &str) -> String {
    if spn.contains('/') {
        spn.to_owned()
    } else {
        spn.replacen('@', "/", 1)
    }
}

impl Login for Kerberos {
    type Tickets = KerberosTickets;

    /// Makes one AS exchange.
    ///
    /// `krb5_init_creds_get` is used rather than `krb5_get_init_creds_password`, which asks the
    /// primary KDC again when a replica rejects the password: two failed logins for one attempt.
    fn login(&self, password: &[u8]) -> Result<KerberosTickets, LoginError> {
        let mut terminated = Zeroizing::new(Vec::with_capacity(password.len() + 1));
        terminated.extend_from_slice(password);
        terminated.push(0);
        let password = CStr::from_bytes_with_nul(&terminated)
            .map_err(|_| LoginError::Failed("the password contains a NUL byte".into()))?;

        let context = Context::new().map_err(LoginError::Failed)?;
        let client = context.parse_name(&self.client)?;
        let mut raw = ptr::null_mut();
        // SAFETY: context and client are live, `raw` can hold the result, and null arguments mean
        // no prompting and default options.
        context.check(unsafe {
            ffi::krb5_init_creds_init(
                context.0,
                client.0,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut raw,
            )
        })?;
        let login = InitCreds(raw, Rc::clone(&context));
        // SAFETY: context and login are live. The password is NUL-terminated and copied.
        unsafe {
            context.check(ffi::krb5_init_creds_set_password(
                context.0,
                login.0,
                password.as_ptr(),
            ))?;
            context.check(ffi::krb5_init_creds_get(context.0, login.0))?;
        }
        // SAFETY: `Creds` is plain integers and pointers, for which zero is a valid value.
        let mut creds = Creds(unsafe { std::mem::zeroed() }, Rc::clone(&context));
        // SAFETY: context and login are live, and `creds` has the layout of `krb5_creds`.
        context.check(unsafe {
            ffi::krb5_init_creds_get_creds(context.0, login.0, &raw mut creds.0)
        })?;

        let times = creds.0.times;
        let refresh_at = refresh_deadline(timestamp(times.auth), timestamp(times.end));
        let press = Press {
            cache: Cache::holding(&mut creds, &client)?,
            service: context.service(&self.service, &self.host)?,
            client,
            ticket: None,
            refresh_at,
        };
        Ok(KerberosTickets {
            press: Arc::new(Mutex::new(press)),
            refresh_at,
        })
    }
}

/// libkrb5 keeps times in 32 bits and reads them as unsigned, which lasts until 2106.
fn timestamp(seconds: i32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds.cast_unsigned().into())
}

/// The tickets of one login.
pub struct KerberosTickets {
    press: Arc<Mutex<Press>>,
    refresh_at: SystemTime,
}

/// The tickets of one login and the libkrb5 context they belong to.
struct Press {
    cache: Cache,
    client: Principal,
    service: Principal,
    /// The service ticket, once it has been needed.
    ticket: Option<Ticket>,
    refresh_at: SystemTime,
}

// SAFETY: libkrb5 lets any thread use a context and what was made from it, as long as only one
// does so at a time. A `Press` owns its context and every reference to it: `login` leaves none
// behind, and no method hands one out.
unsafe impl Send for Press {}

impl Press {
    fn ticket(&self) -> Option<&Ticket> {
        self.ticket
            .as_ref()
            .filter(|ticket| SystemTime::now() < ticket.expires())
    }
}

impl Mint for Press {
    fn mint(&mut self) -> Option<String> {
        if SystemTime::now() >= self.refresh_at {
            return None;
        }
        let request = self.ticket()?.request().ok()?;
        Some(STANDARD.encode(first_token(request.bytes())))
    }
}

impl Tickets for KerberosTickets {
    fn refresh_at(&self) -> SystemTime {
        self.refresh_at
    }

    /// Makes the first token of a SPNEGO exchange. The service ticket is fetched the first time
    /// and used again until it expires.
    fn token(&mut self) -> Result<Vec<u8>, String> {
        let mut press = self.press.lock().unwrap_or_else(PoisonError::into_inner);
        if press.ticket().is_none() {
            press.ticket = None;
            let ticket = press.cache.ticket(&press.client, &press.service);
            press.ticket = Some(ticket.map_err(|e| e.message)?);
        }
        let ticket = press.ticket.as_ref().ok_or("the ticket has expired")?;
        let request = ticket.request().map_err(|e| e.message)?;
        Ok(first_token(request.bytes()))
    }

    fn lend(&self) -> Option<Lent> {
        let press: Weak<Mutex<Press>> = Arc::downgrade(&self.press);
        Some(press)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_name_may_be_written_with_an_at_sign() {
        for (written, used) in [
            ("HTTP@proxy.test", "HTTP/proxy.test"),
            ("HTTP/proxy.test", "HTTP/proxy.test"),
            ("HTTP/proxy.test@REALM", "HTTP/proxy.test@REALM"),
            ("HTTP@proxy@test", "HTTP/proxy@test"),
            ("proxy.test", "proxy.test"),
        ] {
            assert_eq!(normalize_spn(written), used);
        }
    }

    #[test]
    fn only_a_refused_password_counts_as_a_rejection() {
        // Clock skew, unknown client, expired password, and no KDC in reach.
        for code in [
            -1_765_328_347,
            -1_765_328_378,
            -1_765_328_361,
            -1_765_328_228,
        ] {
            let message = "KDC_ERR_PREAUTH_FAILED in the text does not matter".to_owned();
            let error = LoginError::from(Error { code, message });
            assert!(matches!(error, LoginError::Failed(_)), "{code}");
        }
        let error = LoginError::from(Error {
            code: ffi::PREAUTH_FAILED,
            message: String::new(),
        });
        assert!(matches!(error, LoginError::Rejected(m) if m.contains("KDC_ERR_PREAUTH_FAILED")));
    }
    #[test]
    fn the_wrapping_of_a_token_is_der_whatever_its_length() {
        // Checked by hand against RFC 4178 §4.2.1.
        let expected = [
            &[0x60, 0x33][..],
            SPNEGO,
            &[0xa0, 0x29, 0x30, 0x27, 0xa0, 0x0d, 0x30, 0x0b],
            KERBEROS,
            &[0xa2, 0x16, 0x04, 0x14, 0x60, 0x12],
            KERBEROS,
            &[0x01, 0x00],
            b"AP-RE",
        ]
        .concat();
        assert_eq!(first_token(b"AP-RE"), expected);

        for (length, header) in [
            (0x7f, &[0x04, 0x7f][..]),
            (0x80, &[0x04, 0x81, 0x80]),
            (0xff, &[0x04, 0x81, 0xff]),
            (0x100, &[0x04, 0x82, 0x01, 0x00]),
            (0x1_0000, &[0x04, 0x83, 0x01, 0x00, 0x00]),
        ] {
            let element = der(0x04, &[&vec![7; length]]);
            assert_eq!(element[..element.len() - length], *header);
        }
    }
}
