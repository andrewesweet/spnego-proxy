//! Kerberos logins and SPNEGO tokens through MIT `libkrb5` and `libgssapi_krb5`.
//!
//! This is the only module that calls C. The tickets live in a `MEMORY:` cache, never in a file.
//! The bindings are written by hand from `krb5.h`, `gssapi.h` and `gssapi_ext.h`.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::ptr;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::password::{Login, LoginError, Tickets, refresh_deadline};

/// Types and functions as the C headers declare them on 64-bit Linux.
mod ffi {
    use super::{c_char, c_int, c_void};

    pub type Code = i32;
    pub type Context = *mut c_void;
    pub type Principal = *mut c_void;
    pub type Cache = *mut c_void;
    pub type InitCreds = *mut c_void;
    pub type GssName = *mut c_void;
    pub type GssCred = *mut c_void;
    pub type GssContext = *mut c_void;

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
        magic: i32,
        length: u32,
        data: *mut c_char,
    }

    #[repr(C)]
    pub struct Creds {
        magic: i32,
        client: Principal,
        server: Principal,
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

    #[repr(C)]
    pub struct Buffer {
        pub length: usize,
        pub value: *mut c_void,
    }

    #[repr(C)]
    pub struct Oid {
        pub length: u32,
        pub elements: *const c_void,
    }

    #[repr(C)]
    pub struct KeyValue {
        pub key: *const c_char,
        pub value: *const c_char,
    }

    #[repr(C)]
    pub struct KeyValues {
        pub count: u32,
        pub elements: *const KeyValue,
    }

    pub const PREAUTH_FAILED: Code = -1_765_328_360;
    /// No host name lookups: the name in the flag is the name of the service.
    pub const NT_UNKNOWN: i32 = 0;
    pub const GSS_COMPLETE: u32 = 0;
    pub const GSS_CONTINUE: u32 = 1;
    pub const GSS_INITIATE: c_int = 1;
    pub const GSS_INDEFINITE: u32 = u32::MAX;
    pub const GSS_CONF_AND_INTEG: u32 = 16 | 32;
    pub const GSS_STATUS_MAJOR: c_int = 1;
    pub const GSS_STATUS_MECH: c_int = 2;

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
        pub fn krb5_unparse_name(context: Context, name: Principal, out: *mut *mut c_char) -> Code;
        pub fn krb5_free_unparsed_name(context: Context, name: *mut c_char);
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
        pub fn krb5_cc_get_full_name(context: Context, cache: Cache, out: *mut *mut c_char)
        -> Code;
        pub fn krb5_free_string(context: Context, text: *mut c_char);
        pub fn krb5_cc_destroy(context: Context, cache: Cache) -> Code;

        /// `gss_OID`, a pointer to the descriptor.
        pub static GSS_KRB5_NT_PRINCIPAL_NAME: *const Oid;
        pub fn gss_import_name(
            minor: *mut u32,
            name: *const Buffer,
            kind: *const Oid,
            out: *mut GssName,
        ) -> u32;
        pub fn gss_release_name(minor: *mut u32, name: *mut GssName) -> u32;
        pub fn gss_acquire_cred_from(
            minor: *mut u32,
            name: GssName,
            lifetime: u32,
            mechanisms: *mut c_void,
            usage: c_int,
            store: *const KeyValues,
            out: *mut GssCred,
            actual_mechanisms: *mut *mut c_void,
            lifetime_out: *mut u32,
        ) -> u32;
        pub fn gss_release_cred(minor: *mut u32, cred: *mut GssCred) -> u32;
        pub fn gss_init_sec_context(
            minor: *mut u32,
            cred: GssCred,
            context: *mut GssContext,
            target: GssName,
            mechanism: *const Oid,
            flags: u32,
            lifetime: u32,
            bindings: *mut c_void,
            input: *const Buffer,
            actual_mechanism: *mut *const Oid,
            output: *mut Buffer,
            flags_out: *mut u32,
            lifetime_out: *mut u32,
        ) -> u32;
        pub fn gss_delete_sec_context(
            minor: *mut u32,
            context: *mut GssContext,
            output: *mut Buffer,
        ) -> u32;
        pub fn gss_release_buffer(minor: *mut u32, buffer: *mut Buffer) -> u32;
        pub fn gss_display_status(
            minor: *mut u32,
            status: u32,
            kind: c_int,
            mechanism: *const Oid,
            more: *mut u32,
            out: *mut Buffer,
        ) -> u32;
    }
}

/// 1.3.6.1.5.5.2 in DER.
const SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

/// A libkrb5 context. Shared by everything made from it, and used on one thread only.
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

    /// The full principal name of a service, with the realm krb5.conf gives its host.
    fn service_name(self: &Rc<Self>, service: &CStr, host: &CStr) -> Result<CString, Error> {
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
        let principal = Principal(raw, Rc::clone(self));
        let mut text = ptr::null_mut();
        // SAFETY: context and principal are live and `text` can hold the result.
        self.check(unsafe { ffi::krb5_unparse_name(self.0, principal.0, &raw mut text) })?;
        // SAFETY: `text` is the NUL-terminated string just returned. It is freed once, after
        // being copied.
        Ok(unsafe {
            let name = CStr::from_ptr(text).to_owned();
            ffi::krb5_free_unparsed_name(self.0, text);
            name
        })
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

    fn name(&self) -> Result<CString, Error> {
        let mut raw = ptr::null_mut();
        // SAFETY: context and cache are live and `raw` can hold the result.
        let code = unsafe { ffi::krb5_cc_get_full_name(self.1.0, self.0, &raw mut raw) };
        self.1.check(code)?;
        // SAFETY: `raw` is the NUL-terminated string just returned. It is freed once, after
        // being copied.
        Ok(unsafe {
            let name = CStr::from_ptr(raw).to_owned();
            ffi::krb5_free_string(self.1.0, raw);
            name
        })
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: the cache came from this context. Destroying it also closes the handle. For a
        // `MEMORY:` cache that always succeeds.
        unsafe { ffi::krb5_cc_destroy(self.1.0, self.0) };
    }
}

/// A GSSAPI name.
struct Name(ffi::GssName);

impl Name {
    fn principal(name: &CStr) -> Result<Self, String> {
        let buffer = ffi::Buffer {
            length: name.count_bytes(),
            value: name.as_ptr().cast_mut().cast(),
        };
        let mut raw = ptr::null_mut();
        // SAFETY: `buffer` describes `name`, which GSSAPI copies and does not write to. The name
        // type is a constant of the library.
        gss(|minor| unsafe {
            ffi::gss_import_name(
                minor,
                &raw const buffer,
                ffi::GSS_KRB5_NT_PRINCIPAL_NAME,
                &raw mut raw,
            )
        })?;
        Ok(Self(raw))
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        // SAFETY: the name is live and released once.
        unsafe { ffi::gss_release_name(&mut 0, &raw mut self.0) };
    }
}

/// GSSAPI credentials that read one ticket cache.
struct Cred(ffi::GssCred);

impl Cred {
    fn from_cache(name: &CStr) -> Result<Self, String> {
        let element = ffi::KeyValue {
            key: c"ccache".as_ptr(),
            value: name.as_ptr(),
        };
        let store = ffi::KeyValues {
            count: 1,
            elements: &raw const element,
        };
        let mut raw = ptr::null_mut();
        // SAFETY: `store` and the strings it points to outlive the call, which copies them. The
        // null arguments ask for the defaults.
        gss(|minor| unsafe {
            ffi::gss_acquire_cred_from(
                minor,
                ptr::null_mut(),
                ffi::GSS_INDEFINITE,
                ptr::null_mut(),
                ffi::GSS_INITIATE,
                &raw const store,
                &raw mut raw,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        })?;
        Ok(Self(raw))
    }
}

impl Drop for Cred {
    fn drop(&mut self) {
        // SAFETY: the credentials are live and released once.
        unsafe { ffi::gss_release_cred(&mut 0, &raw mut self.0) };
    }
}

/// Memory that GSSAPI allocated.
struct Output(ffi::Buffer);

impl Output {
    fn new() -> Self {
        Self(ffi::Buffer {
            length: 0,
            value: ptr::null_mut(),
        })
    }

    fn bytes(&self) -> &[u8] {
        if self.0.value.is_null() {
            return &[];
        }
        // SAFETY: GSSAPI set `value` to `length` bytes that live until they are released, which
        // needs `self` to be dropped.
        unsafe { std::slice::from_raw_parts(self.0.value.cast(), self.0.length) }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        // SAFETY: the buffer is empty or was filled by GSSAPI, and is released once.
        unsafe { ffi::gss_release_buffer(&mut 0, &raw mut self.0) };
    }
}

/// Runs a GSSAPI call, turning a failure into the library's text.
fn gss(call: impl FnOnce(*mut u32) -> u32) -> Result<(), String> {
    let mut minor = 0;
    let major = call(&raw mut minor);
    if matches!(major, ffi::GSS_COMPLETE | ffi::GSS_CONTINUE) {
        return Ok(());
    }
    let mut text = status_text(major, ffi::GSS_STATUS_MAJOR);
    if minor != 0 {
        text = format!("{text}: {}", status_text(minor, ffi::GSS_STATUS_MECH));
    }
    Err(text)
}

fn status_text(status: u32, kind: c_int) -> String {
    let mut parts = Vec::new();
    let mut more = 0;
    loop {
        let mut out = Output::new();
        // SAFETY: every pointer is to a live local, and a null mechanism means the default.
        let major = unsafe {
            ffi::gss_display_status(
                &mut 0,
                status,
                kind,
                ptr::null(),
                &raw mut more,
                &raw mut out.0,
            )
        };
        if major != ffi::GSS_COMPLETE {
            parts.push(format!("status {status:#x}"));
            break;
        }
        parts.push(String::from_utf8_lossy(out.bytes()).into_owned());
        if more == 0 {
            break;
        }
    }
    parts.join(", ")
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
        let cache = Cache::holding(&mut creds, &client)?;
        let cred = Cred::from_cache(&cache.name()?).map_err(LoginError::Failed)?;
        let service = context.service_name(&self.service, &self.host)?;
        let target = Name::principal(&service).map_err(LoginError::Failed)?;
        Ok(KerberosTickets {
            cred,
            target,
            refresh_at: refresh_deadline(timestamp(times.auth), timestamp(times.end)),
            _cache: cache,
        })
    }
}

/// libkrb5 keeps times in 32 bits and reads them as unsigned, which lasts until 2106.
fn timestamp(seconds: i32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds.cast_unsigned().into())
}

/// The tickets of one login. Fields are dropped in order: the credentials before their cache.
pub struct KerberosTickets {
    cred: Cred,
    target: Name,
    refresh_at: SystemTime,
    _cache: Cache,
}

impl Tickets for KerberosTickets {
    fn refresh_at(&self) -> SystemTime {
        self.refresh_at
    }

    /// Makes the first token of a SPNEGO exchange. The service ticket is fetched the first time
    /// and comes from the cache after that.
    fn token(&mut self) -> Result<Vec<u8>, String> {
        let mechanism = ffi::Oid {
            length: 6,
            elements: SPNEGO.as_ptr().cast(),
        };
        let mut context = ptr::null_mut();
        let mut output = Output::new();
        // SAFETY: credentials, target and mechanism are live for the call. `context` starts null,
        // which asks for a new exchange, and `output` is empty. Null arguments mean the defaults.
        let result = gss(|minor| unsafe {
            ffi::gss_init_sec_context(
                minor,
                self.cred.0,
                &raw mut context,
                self.target.0,
                &raw const mechanism,
                ffi::GSS_CONF_AND_INTEG,
                0,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                &raw mut output.0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        });
        if !context.is_null() {
            // SAFETY: the context is live and deleted once. The server's answer is not checked,
            // so nothing needs it after this.
            unsafe { ffi::gss_delete_sec_context(&mut 0, &raw mut context, ptr::null_mut()) };
        }
        result?;
        match output.bytes() {
            [] => Err("GSSAPI returned an empty token".into()),
            token => Ok(token.to_vec()),
        }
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
}
