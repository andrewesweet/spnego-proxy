//! Tickets live in a `MEMORY:` cache, never in a file. The bindings follow `krb5.h`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::password::{Login, LoginError, Password, Proof, Tickets, refresh_deadline};
use super::{Lent, Mint};

mod der;
mod discovery;
mod key;
mod seal;
mod stamp;
mod template;
use der::encode as der;
use discovery::Kdcs;
use seal::Seal;
use stamp::Clock;
use template::{Fresh, Template};

/// Types and functions as the C headers declare them on 64-bit Linux.
mod ffi {
    use super::{c_char, c_void};

    pub type Code = i32;
    pub type Context = *mut c_void;
    pub type Principal = *mut c_void;
    pub type Cache = *mut c_void;
    pub type Keytab = *mut c_void;
    pub type InitCreds = *mut c_void;
    pub type AuthContext = *mut c_void;
    pub type Key = *mut c_void;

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
    pub struct KeyBlock {
        pub magic: i32,
        pub kind: i32,
        pub length: u32,
        pub contents: *mut u8,
    }

    impl KeyBlock {
        pub fn bytes(&self) -> &[u8] {
            if self.contents.is_null() {
                return &[];
            }
            // SAFETY: whoever set `contents` keeps `length` bytes there as long as `self` lives.
            unsafe { std::slice::from_raw_parts(self.contents, self.length as usize) }
        }
    }

    /// `krb5_keytab_entry`.
    #[repr(C)]
    pub struct KeytabEntry {
        pub magic: i32,
        pub principal: Principal,
        pub timestamp: i32,
        pub version: u32,
        pub key: KeyBlock,
    }

    /// `krb5_enc_data`.
    #[repr(C)]
    pub struct Encrypted {
        pub magic: i32,
        pub kind: i32,
        pub key_version: u32,
        pub text: Data,
    }

    #[repr(C)]
    pub struct Creds {
        magic: i32,
        pub client: Principal,
        pub server: Principal,
        pub key: KeyBlock,
        pub times: TicketTimes,
        is_session_key: u32,
        flags: i32,
        addresses: *mut *mut c_void,
        pub ticket: Data,
        second_ticket: Data,
        auth_data: *mut *mut c_void,
    }

    // Measured with the C compiler; libkrb5 writes the whole struct.
    const _: () = assert!(size_of::<Creds>() == 120);
    const _: () = assert!(std::mem::offset_of!(Creds, times) == 48);
    const _: () = assert!(size_of::<Encrypted>() == 32);
    const _: () = assert!(size_of::<KeytabEntry>() == 48);

    pub const PREAUTH_FAILED: Code = -1_765_328_360;
    pub const KDCREP_SKEW: Code = -1_765_328_236;
    /// No host name lookups: the name in the flag is the name of the service.
    pub const NT_UNKNOWN: i32 = 0;
    pub const AP_OPTS_USE_SUBKEY: i32 = 1;
    pub const AUTH_CONTEXT_DO_SEQUENCE: i32 = 4;
    pub const KEYUSAGE_AP_REQ_AUTH: i32 = 11;
    /// The checksum type of GSSAPI, whose content is not a checksum but flags (RFC 4121 §4.1.1).
    pub const GSS_CHECKSUM: i32 = 0x8003;

    /// Prefix of the MIT `krb5_error` structure through the protocol error code.
    #[repr(C)]
    pub struct KdcError {
        times: [i32; 5],
        pub code: u32,
    }

    unsafe extern "C" {
        pub fn krb5_rd_error(
            context: Context,
            data: *const Data,
            error: *mut *mut KdcError,
        ) -> Code;
        pub fn krb5_free_error(context: Context, error: *mut KdcError);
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
        pub fn krb5_init_creds_set_keytab(
            context: Context,
            login: InitCreds,
            keytab: Keytab,
        ) -> Code;
        pub fn krb5_principal2salt(context: Context, principal: Principal, out: *mut Data) -> Code;
        pub fn krb5_kt_resolve(context: Context, name: *const c_char, out: *mut Keytab) -> Code;
        pub fn krb5_kt_add_entry(context: Context, keytab: Keytab, entry: *mut KeytabEntry)
        -> Code;
        pub fn krb5_kt_close(context: Context, keytab: Keytab) -> Code;
        pub fn krb5_get_init_creds_opt_alloc(context: Context, opt: *mut *mut c_void) -> Code;
        pub fn krb5_get_init_creds_opt_set_renew_life(opt: *mut c_void, seconds: i32);
        pub fn krb5_get_init_creds_opt_free(context: Context, opt: *mut c_void);
        pub fn krb5_init_creds_step(
            context: Context,
            login: InitCreds,
            input: *mut Data,
            out: *mut Data,
            realm: *mut Data,
            flags: *mut u32,
        ) -> Code;
        pub fn krb5_get_profile(context: Context, profile: *mut *mut c_void) -> Code;
        pub fn profile_get_values(
            profile: *mut c_void,
            keys: *const *const c_char,
            out: *mut *mut *mut c_char,
        ) -> std::ffi::c_long;
        pub fn profile_get_boolean(
            profile: *mut c_void,
            section: *const c_char,
            key: *const c_char,
            subkey: *const c_char,
            default: i32,
            value: *mut i32,
        ) -> std::ffi::c_long;
        pub fn profile_get_integer(
            profile: *mut c_void,
            section: *const c_char,
            key: *const c_char,
            subkey: *const c_char,
            default: i32,
            value: *mut i32,
        ) -> std::ffi::c_long;
        pub fn profile_release(profile: *mut c_void);
        pub fn profile_free_list(list: *mut *mut c_char);
        pub fn krb5_set_debugging_time(context: Context, seconds: i32, micros: i32) -> Code;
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
        pub fn krb5_tkt_creds_init(
            context: Context,
            cache: Cache,
            wanted: *mut Creds,
            options: i32,
            out: *mut *mut c_void,
        ) -> Code;
        pub fn krb5_tkt_creds_step(
            context: Context,
            tgs: *mut c_void,
            input: *mut Data,
            out: *mut Data,
            realm: *mut Data,
            flags: *mut u32,
        ) -> Code;
        pub fn krb5_tkt_creds_get_creds(
            context: Context,
            tgs: *mut c_void,
            creds: *mut Creds,
        ) -> Code;
        pub fn krb5_tkt_creds_free(context: Context, tgs: *mut c_void);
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
        pub fn krb5_k_create_key(context: Context, key: *const KeyBlock, out: *mut Key) -> Code;
        pub fn krb5_k_free_key(context: Context, key: Key);
        pub fn krb5_k_encrypt(
            context: Context,
            key: Key,
            usage: i32,
            state: *const Data,
            input: *const Data,
            output: *mut Encrypted,
        ) -> Code;
        pub fn krb5_k_decrypt(
            context: Context,
            key: Key,
            usage: i32,
            state: *const Data,
            input: *const Encrypted,
            output: *mut Data,
        ) -> Code;
        pub fn krb5_c_encrypt_length(
            context: Context,
            kind: i32,
            input: usize,
            output: *mut usize,
        ) -> Code;
        pub fn krb5_c_make_random_key(context: Context, kind: i32, out: *mut KeyBlock) -> Code;
        pub fn krb5_free_keyblock_contents(context: Context, key: *mut KeyBlock);
        pub fn krb5_free_data_contents(context: Context, data: *mut Data);
    }
}

/// 1.3.6.1.5.5.2 (SPNEGO) and 1.2.840.113554.1.2.2 (Kerberos) in DER.
const SPNEGO: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const KERBEROS: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// In place of a checksum (RFC 4121 §4.1.1): the length and value of the hash of the channel
/// bindings, of which there are none, then the flags for confidentiality, integrity and transfer.
const GSS_FLAGS: [u8; 24] = [
    16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30, 0x01, 0, 0,
];

/// A libkrb5 context. Shared by everything made from it, and used by one thread at a time.
struct Context(ffi::Context, Arc<Network>);

impl Context {
    fn new() -> Result<Rc<Self>, String> {
        Self::with_network(Arc::default())
    }
    fn with_network(network: Arc<Network>) -> Result<Rc<Self>, String> {
        let mut raw = ptr::null_mut();
        // SAFETY: `raw` is a valid place for the new context.
        let code = unsafe { ffi::krb5_init_context(&raw mut raw) };
        if code != 0 {
            return Err(format!("krb5_init_context failed with code {code}"));
        }
        Ok(Rc::new(Self(raw, network)))
    }

    fn check(&self, code: ffi::Code) -> Result<(), Error> {
        if code == 0 {
            return Ok(());
        }
        // SAFETY: the context is live; the message is NUL-terminated and valid until freed.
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

struct Options(*mut c_void, Rc<Context>);
impl Drop for Options {
    fn drop(&mut self) {
        // SAFETY: the options belong to this context and outlive the login using them.
        unsafe { ffi::krb5_get_init_creds_opt_free(self.1.0, self.0) };
    }
}

struct Tgs(*mut c_void, Rc<Context>);
impl Drop for Tgs {
    fn drop(&mut self) {
        // SAFETY: this is the unique handle returned by krb5_tkt_creds_init.
        unsafe { ffi::krb5_tkt_creds_free(self.1.0, self.0) };
    }
}

enum Exchange<'a> {
    Login(&'a InitCreds, &'a Principal),
    Service(&'a Tgs),
}

impl Context {
    /// Let the MIT profile reader handle includes, substitutions and repeated KDCs.
    fn kdcs(&self, realm: &[u8]) -> Result<Kdcs, LoginError> {
        let realm = CString::new(realm).map_err(|e| LoginError::Failed(e.to_string()))?;
        let keys = [
            c"realms".as_ptr(),
            realm.as_ptr(),
            c"kdc".as_ptr(),
            ptr::null(),
        ];
        let mut profile = ptr::null_mut();
        let mut values = ptr::null_mut();
        let mut hosts = Vec::new();
        let mut lookup = 0;
        // SAFETY: keys and the returned list are null-terminated; both are released after use.
        unsafe {
            self.check(ffi::krb5_get_profile(self.0, &raw mut profile))?;
            let result = ffi::profile_get_values(profile, keys.as_ptr(), &raw mut values);

            if result == 0 && !values.is_null() {
                let mut cursor = values;
                while !(*cursor).is_null() {
                    hosts.push(CStr::from_ptr(*cursor).to_string_lossy().into_owned());
                    cursor = cursor.add(1);
                }
                ffi::profile_free_list(values);
            }
            // SAFETY: the profile is still live and lookup is an int output.
            if hosts.is_empty()
                && ffi::profile_get_boolean(
                    profile,
                    c"libdefaults".as_ptr(),
                    c"dns_lookup_kdc".as_ptr(),
                    ptr::null(),
                    0,
                    &raw mut lookup,
                ) != 0
            {
                lookup = 0;
            }
            ffi::profile_release(profile);
        }
        if lookup != 0 {
            let realm = realm
                .into_string()
                .map_err(|e| LoginError::Failed(e.to_string()))?;
            Ok(Kdcs::Dns(realm))
        } else {
            Ok(Kdcs::Listed(hosts))
        }
    }

    /// MIT can adjust its clock to the KDC; check each grant against local time.
    /// The tolerance applies only to the start and never extends the end.
    fn check_times(&self, times: ffi::TicketTimes) -> Result<(), LoginError> {
        let mut profile = ptr::null_mut();
        let mut skew = 0;
        // SAFETY: the profile belongs to this live context; strings are terminated and
        // the integer output lives through the call.
        let result = unsafe {
            self.check(ffi::krb5_get_profile(self.0, &raw mut profile))?;
            let result = ffi::profile_get_integer(
                profile,
                c"libdefaults".as_ptr(),
                c"clockskew".as_ptr(),
                ptr::null(),
                300,
                &raw mut skew,
            );
            ffi::profile_release(profile);
            result
        };
        if result != 0 || skew < 0 {
            return Err(LoginError::Configuration(
                "invalid Kerberos clockskew".into(),
            ));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        check_grant(times, now, skew.cast_unsigned()).map_err(|e| LoginError::Failed(e.into()))
    }

    fn error_number(&self, message: &ffi::Data) -> Result<u32, LoginError> {
        let mut error = ptr::null_mut();
        // SAFETY: the message is only read; the decoded error is read and freed on success.
        unsafe {
            self.check(ffi::krb5_rd_error(self.0, message, &raw mut error))?;
            let number = (*error).code;
            ffi::krb5_free_error(self.0, error);
            Ok(number)
        }
    }

    fn give(&self, login: &InitCreds, password: &Password) -> Result<(), LoginError> {
        let password = password.as_ptr().cast();
        // SAFETY: the password has no NUL but the one at its end, and MIT copies it.
        self.check(unsafe { ffi::krb5_init_creds_set_password(self.0, login.0, password) })?;
        Ok(())
    }

    /// The login needs the keytab for as long as it runs.
    fn prove(
        self: &Rc<Self>,
        login: &InitCreds,
        client: &Principal,
        mut password: Password,
        request: &[u8],
        reply: &[u8],
    ) -> Result<(Password, Option<(Keytab, key::Kind)>), LoginError> {
        let key = key::wanted(request, reply)
            .and_then(|wanted| Some((self.keytab(client, &wanted, &password)?, wanted.kind)));
        password.push(0);
        if let Some((keytab, _)) = &key {
            // SAFETY: context, login and keytab are live, and the caller keeps the keytab.
            self.check(unsafe { ffi::krb5_init_creds_set_keytab(self.0, login.0, keytab.0) })?;
        } else {
            self.give(login, &password)?;
        }
        Ok((password, key))
    }

    fn keytab(
        self: &Rc<Self>,
        client: &Principal,
        wanted: &key::Wanted<'_>,
        password: &[u8],
    ) -> Option<Keytab> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut usual = Request(ffi::Data::EMPTY, Rc::clone(self));
        if wanted.salt.is_none() {
            // SAFETY: context and principal are live, and `usual` can hold the result.
            let code = unsafe { ffi::krb5_principal2salt(self.0, client.0, &raw mut usual.0) };
            if code != 0 {
                return None;
            }
        }
        let mut key = key::derive(wanted, password, wanted.salt.unwrap_or(usual.bytes()))?;
        let name = format!("MEMORY:login-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let name = CString::new(name).ok()?;
        let mut raw = ptr::null_mut();
        // SAFETY: the context is live, the name is terminated, and `raw` can hold the result.
        if unsafe { ffi::krb5_kt_resolve(self.0, name.as_ptr(), &raw mut raw) } != 0 {
            return None;
        }
        let keytab = Keytab(raw, Rc::clone(self));
        let mut entry = ffi::KeytabEntry {
            magic: 0,
            principal: client.0,
            timestamp: 0,
            version: 0,
            key: ffi::KeyBlock {
                magic: 0,
                kind: wanted.kind as i32,
                length: key.len().try_into().ok()?,
                contents: key.as_mut_ptr(),
            },
        };
        // SAFETY: context and keytab are live; the call copies the entry and key.
        let code = unsafe { ffi::krb5_kt_add_entry(self.0, keytab.0, &raw mut entry) };
        (code == 0).then_some(keytab)
    }

    /// MIT builds and checks every message; we own transport so a proof is never
    /// retransmitted and AS and TGS share one deadline.
    fn exchange(
        self: &Rc<Self>,
        kind: &Exchange<'_>,
        mut proof: Option<&mut Proof<'_>>,
        deadline: Instant,
    ) -> Result<(), LoginError> {
        let mut reply = Vec::<u8>::new();
        let mut first = Vec::new();
        // The login needs its keytabs until the exchange ends.
        let mut keys = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(LoginError::Failed("KDC timeout".into()));
            }
            let mut input = ffi::Data {
                magic: 0,
                length: u32::try_from(reply.len()).expect("bounded reply"),
                data: reply.as_mut_ptr().cast(),
            };
            // Preserve the actual KDC error even if MIT maps it or tries another pre-auth method.
            let protocol = if reply.first() == Some(&0x7e) {
                Some(self.error_number(&input)?)
            } else {
                None
            };
            match (kind, protocol) {
                (Exchange::Service(_), Some(n @ (20 | 31 | 32 | 44))) => self.check(kdc_code(n))?,
                (Exchange::Login(..), Some(24)) if proof.as_ref().is_some_and(|p| p.sent) => {
                    self.check(ffi::PREAUTH_FAILED)?;
                }
                _ => {}
            }
            let mut out = Request(ffi::Data::EMPTY, Rc::clone(self));
            let mut realm = Request(ffi::Data::EMPTY, Rc::clone(self));
            let mut flags = 0;
            if let (Exchange::Login(login, client), Some(p)) = (kind, proof.as_deref_mut())
                && !reply.is_empty()
                && !p.sent
            {
                keys.push(self.prove(login, client, p.read()?, &first, &reply)?);
            }
            // A KDC may encrypt its answer for a type it did not ask for; only the
            // password has a key for that type.
            if let (Exchange::Login(login, _), Some((password, Some((_, kind))))) =
                (kind, keys.last())
                && reply.first() == Some(&key::AS_REP)
                && !key::answers(&reply, *kind)
            {
                self.give(login, password)?;
            }
            // SAFETY: the exchange belongs to this context, input borrows reply for this call
            // only, and both output buffers are freed by Request.
            let code = unsafe {
                match kind {
                    Exchange::Login(login, _) => ffi::krb5_init_creds_step(
                        self.0,
                        login.0,
                        &raw mut input,
                        &raw mut out.0,
                        &raw mut realm.0,
                        &raw mut flags,
                    ),
                    Exchange::Service(tgs) => ffi::krb5_tkt_creds_step(
                        self.0,
                        tgs.0,
                        &raw mut input,
                        &raw mut out.0,
                        &raw mut realm.0,
                        &raw mut flags,
                    ),
                }
            };
            if code != 0
                && let Some(n @ 1..=127) = protocol
            {
                self.check(kdc_code(n))?;
            }
            // With kdc_timesync off, MIT may reject a decrypted AS reply for skew
            // itself. A KDC error or unreadable reply is different.
            if code == ffi::KDCREP_SKEW
                && reply.first() == Some(&0x6b)
                && let Some(p) = proof.as_deref_mut()
            {
                p.accepted = true;
            }
            self.check(code)?;
            if flags & 1 == 0 {
                return Ok(());
            }
            // MORE_PREAUTH_DATA_REQUIRED continues the same proof (e.g. SPAKE).
            let with_proof = !reply.is_empty() && proof.is_some();
            if proof.as_ref().is_some_and(|p| p.sent) && protocol != Some(91) {
                return Err(LoginError::Failed(
                    "additional password proof refused".into(),
                ));
            }
            let hosts = self.kdcs(realm.bytes())?;
            if first.is_empty() {
                first.extend_from_slice(out.bytes());
            }
            reply = self.1.request(
                hosts,
                out.bytes(),
                proof.as_deref_mut(),
                with_proof,
                deadline,
            )?;
        }
    }
}

fn kdc_code(number: u32) -> i32 {
    -1_765_328_384 + number.cast_signed()
}

#[derive(Default)]
struct Network {
    resolver: Option<std::net::SocketAddr>,
    preferred: Mutex<Option<String>>,
    stop: tokio_util::sync::CancellationToken,
}

impl Network {
    fn request(
        &self,
        kdcs: Kdcs,
        message: &[u8],
        proof: Option<&mut Proof<'_>>,
        with_proof: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>, LoginError> {
        // The resolver spawns transport tasks. Own their executor on the login
        // thread so dropping it also stops retries when the attempt ends.
        let runtime = if matches!(kdcs, Kdcs::Dns(_)) {
            Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| LoginError::Failed(e.to_string()))?,
            )
        } else {
            None
        };
        let run = async {
            let request = self.send(kdcs, message, proof, with_proof, deadline);
            tokio::select! {
                biased;
                () = self.stop.cancelled() => Err(LoginError::Failed("proxy stopping".into())),
                result = tokio::time::timeout_at(deadline.into(), request) =>
                    result.map_err(|_| LoginError::Failed("KDC timeout".into()))?
                        .map_err(|e| LoginError::Failed(e.to_string()))
            }
        };
        match runtime {
            Some(rt) => rt.block_on(run),
            None => tokio::runtime::Handle::current().block_on(run),
        }
    }

    /// Divide the remaining deadline among configured KDCs. Retry on a lost
    /// reply only before a password proof, or for a service ticket.
    async fn send(
        &self,
        kdcs: Kdcs,
        message: &[u8],
        mut proof: Option<&mut Proof<'_>>,
        with_proof: bool,
        deadline: Instant,
    ) -> std::io::Result<Vec<u8>> {
        const MOST_PER_KDC: Duration = Duration::from_secs(3);
        use std::io::{Error, ErrorKind};
        use tokio::time::timeout;
        let mut last = Error::new(ErrorKind::NotFound, "no TCP KDC configured for realm");
        let hosts = self.locate(kdcs).await?;
        let length = u32::try_from(message.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let frame = [length.to_be_bytes().as_slice(), message].concat();
        for (i, host) in hosts.iter().enumerate() {
            let count = u32::try_from(hosts.len() - i).unwrap_or(u32::MAX);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let share = if count == 1 {
                remaining
            } else {
                (remaining / count).min(MOST_PER_KDC)
            };
            let end = tokio::time::Instant::now() + share;
            let mut tcp = match tokio::time::timeout_at(end, host.connect(end))
                .await
                .unwrap_or_else(|e| Err(e.into()))
            {
                Ok(stream) => stream,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            let exchange = async {
                tcp.write_all(&frame).await?;
                if let Some(p) = proof.as_deref_mut() {
                    p.tried = true;
                    p.sent |= with_proof;
                }
                let length = tcp.read_u32().await? as usize;
                if !(1..=16 * 1024 * 1024).contains(&length) {
                    return Err(ErrorKind::InvalidData.into());
                }
                let mut reply = vec![0; length];
                tcp.read_exact(&mut reply).await?;
                Ok(reply)
            };
            let result = if with_proof {
                exchange.await
            } else {
                timeout(share, exchange)
                    .await
                    .unwrap_or_else(|e| Err(e.into()))
            };
            match result {
                Ok(reply) => {
                    if let discovery::Host::Listed(name) = host {
                        *self.preferred.lock().unwrap() = Some(name.clone());
                    }
                    return Ok(reply);
                }
                Err(e) if with_proof => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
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
        match error.code {
            ffi::PREAUTH_FAILED => {
                LoginError::Rejected(format!("KDC_ERR_PREAUTH_FAILED: {}", error.message))
            }
            -1_765_328_378 | -1_765_328_377 | -1_765_328_361 => {
                LoginError::Configuration(error.message)
            }
            -1_765_328_364 | -1_765_328_352 => LoginError::Retired(error.message),
            -1_765_328_353 | -1_765_328_340 => LoginError::Doubt(error.message),
            -1_765_328_384..=-1_765_328_257 => LoginError::Declined(error.message),
            _ => LoginError::Failed(error.message),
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

struct InitCreds(ffi::InitCreds, Rc<Context>);

impl Drop for InitCreds {
    fn drop(&mut self) {
        // SAFETY: the login came from this context and is freed once.
        unsafe { ffi::krb5_init_creds_free(self.1.0, self.0) };
    }
}

/// A `MEMORY:` keytab. The library wipes its keys at the end.
struct Keytab(ffi::Keytab, Rc<Context>);

impl Drop for Keytab {
    fn drop(&mut self) {
        // SAFETY: the keytab came from this context and is closed once.
        unsafe { ffi::krb5_kt_close(self.1.0, self.0) };
    }
}

struct Creds(ffi::Creds, Rc<Context>);

impl Drop for Creds {
    fn drop(&mut self) {
        // SAFETY: the contents were filled in by this context and are freed once.
        unsafe { ffi::krb5_free_cred_contents(self.1.0, &raw mut self.0) };
    }
}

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
        // SAFETY: cache, client and credentials are live and belong to this context.
        // Storing copies the credentials.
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

    /// Always fetch a fresh ticket. The old one belongs to the serving threads.
    fn ticket(
        &self,
        client: &Principal,
        service: &Principal,
        clock: &Arc<Clock>,
        deadline: Instant,
    ) -> Result<Ticket, LoginError> {
        const NO_STORE: i32 = 8;
        // SAFETY: all fields are integers or raw pointers and zero is valid for each.
        let mut wanted: ffi::Creds = unsafe { std::mem::zeroed() };
        (wanted.client, wanted.server) = (client.0, service.0);
        let mut raw = ptr::null_mut();
        let context = &self.1;
        // SAFETY: the principals and the cache outlive the TGS exchange. The library copies wanted.
        context.check(unsafe {
            ffi::krb5_tkt_creds_init(context.0, self.0, &raw mut wanted, NO_STORE, &raw mut raw)
        })?;
        let tgs = Tgs(raw, Rc::clone(context));
        context.exchange(&Exchange::Service(&tgs), None, deadline)?;
        // The token issuer needs its own context, independent of this cache and its TGT.
        let issuer = Context::new().map_err(LoginError::Failed)?;
        // SAFETY: the library copies the completed exchange into an empty krb5_creds.
        let mut creds = Creds(unsafe { std::mem::zeroed() }, issuer);
        // SAFETY: tgs is complete and creds has the krb5_creds layout and owns the copy.
        let code = unsafe { ffi::krb5_tkt_creds_get_creds(context.0, tgs.0, &raw mut creds.0) };
        context.check(code)?;
        context.check_times(creds.0.times)?;
        Ok(Ticket {
            creds,
            clock: Arc::clone(clock),
            shared: None,
        })
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: the cache came from this context; destroying it closes the handle.
        // For a `MEMORY:` cache that always succeeds.
        unsafe { ffi::krb5_cc_destroy(self.1.0, self.0) };
    }
}

struct Ticket {
    shared: Option<(Template, Key)>,
    creds: Creds,
    clock: Arc<Clock>,
}

// SAFETY: the service credential owns the only reference to its separate context. Its
// methods never give out a reference to it and a mutex serialises all calls.
unsafe impl Send for Ticket {}

impl Ticket {
    fn expires(&self) -> SystemTime {
        timestamp(self.creds.0.times.end)
    }

    /// Makes a new AP-REQ, as GSSAPI would for an exchange without mutual authentication.
    fn request(&mut self) -> Result<Request, Error> {
        let context = &self.creds.1;
        // Assign the authenticator time ourselves. MIT normally guards only consecutive
        // timestamps, which is insufficient when the wall clock moves backwards.
        let (second, micros) = self.clock.stamp();
        // SAFETY: only this token uses this context. MIT's fixed clock is set anew per AP-REQ.
        context.check(unsafe {
            ffi::krb5_set_debugging_time(context.0, second.cast_signed(), micros.cast_signed())
        })?;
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
        // SAFETY: context, exchange and ticket are live; `checksum` describes `flags`,
        // which is only read, and `out` can hold the result.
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
                &raw mut self.creds.0,
                &raw mut out.0,
            ))?;
        }
        Ok(out)
    }

    fn learn(&mut self, request: &[u8]) {
        let key = Key::new(&self.creds.1, &self.creds.0.key);
        self.shared = key
            .and_then(|key| Some((Template::learn(request, |cipher| key.decrypt(cipher))?, key)));
    }

    fn repeat(&mut self) -> Option<String> {
        let (template, key) = self.shared.as_mut()?;
        let (second, micros) = self.clock.stamp();
        // Any octets are an AES or Camellia key; the library makes the others.
        let (length, made) = match template.subkey_type {
            17 | 19 | 25 => (16, None),
            18 | 20 | 26 => (32, None),
            other => (0, Some(Subkey::new(&key.1, other)?)),
        };
        let mut random = Zeroizing::new([0; 16 + 4 + 32]);
        let random = &mut random[..16 + 4 + length];
        crate::random::fill(random);
        let (first, random) = random.split_first_chunk()?;
        let (sequence, subkey) = random.split_first_chunk()?;
        let plain = template.authenticator(&Fresh {
            second,
            micros,
            subkey_type: template.subkey_type,
            subkey: made.as_ref().map_or(subkey, Subkey::bytes),
            // As in the library: positive, and room to count on without passing 32 bits.
            sequence: (u32::from_ne_bytes(*sequence) & 0x3fff_ffff).max(1),
        });
        let cipher = match &key.3 {
            Some(seal) => seal.encrypt(first, plain.bytes()),
            None => key.encrypt(plain.bytes()),
        };
        Some(template.token(&cipher?))
    }
}

/// The session key and the keys derived from it. Used by one thread at a time.
struct Key(ffi::Key, Rc<Context>, i32, Option<Seal>);

impl Key {
    fn new(context: &Rc<Context>, block: &ffi::KeyBlock) -> Option<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: context and key are live; the call copies the key, and raw can hold the result.
        let code = unsafe { ffi::krb5_k_create_key(context.0, block, &raw mut raw) };
        if code != 0 {
            return None;
        }
        let mut key = Self(raw, Rc::clone(context), block.kind, None);
        // The library has to be able to read what the other one writes.
        let probe = *b"some twenty octets..";
        key.3 = key::Kind::of(key.2)
            .and_then(|kind| Seal::new(kind, block.bytes()))
            .filter(|seal| {
                let text = seal.encrypt(&[7; 16], &probe);
                text.and_then(|text| key.decrypt(&text))
                    .is_some_and(|plain| *plain == probe)
            });
        Some(key)
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut length = 0;
        // SAFETY: the context is live and `length` can hold the result.
        let code =
            unsafe { ffi::krb5_c_encrypt_length(self.1.0, self.2, plain.len(), &raw mut length) };
        if code != 0 {
            return None;
        }
        let mut out = vec![0; length];
        let mut encrypted = self.encrypted(&out)?;
        encrypted.text.data = out.as_mut_ptr().cast();
        // SAFETY: context and key are live; `plain` is only read and `encrypted`
        // describes `out`, which has the requested length.
        let code = unsafe {
            ffi::krb5_k_encrypt(
                self.1.0,
                self.0,
                ffi::KEYUSAGE_AP_REQ_AUTH,
                ptr::null(),
                &data(plain)?,
                &raw mut encrypted,
            )
        };
        out.truncate(encrypted.text.length as usize);
        (code == 0).then_some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0; cipher.len()]);
        let mut plain = data(&out)?;
        plain.data = out.as_mut_ptr().cast();
        // SAFETY: context and key are live; `cipher` is only read and `plain`
        // describes `out`, which is long enough.
        let code = unsafe {
            ffi::krb5_k_decrypt(
                self.1.0,
                self.0,
                ffi::KEYUSAGE_AP_REQ_AUTH,
                ptr::null(),
                &self.encrypted(cipher)?,
                &raw mut plain,
            )
        };
        out.truncate(plain.length as usize);
        (code == 0).then_some(out)
    }

    fn encrypted(&self, text: &[u8]) -> Option<ffi::Encrypted> {
        Some(ffi::Encrypted {
            magic: 0,
            kind: self.2,
            key_version: 0,
            text: data(text)?,
        })
    }
}

fn data(bytes: &[u8]) -> Option<ffi::Data> {
    Some(ffi::Data {
        magic: 0,
        length: bytes.len().try_into().ok()?,
        data: bytes.as_ptr().cast_mut().cast(),
    })
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key came from this context and is freed once.
        unsafe { ffi::krb5_k_free_key(self.1.0, self.0) };
    }
}

struct Subkey<'a>(ffi::KeyBlock, &'a Rc<Context>);

impl<'a> Subkey<'a> {
    fn new(context: &'a Rc<Context>, kind: u32) -> Option<Self> {
        let mut out = Self(
            ffi::KeyBlock {
                magic: 0,
                kind: 0,
                length: 0,
                contents: ptr::null_mut(),
            },
            context,
        );
        // SAFETY: the context is live and `out` can hold the result.
        let code =
            unsafe { ffi::krb5_c_make_random_key(context.0, kind.cast_signed(), &raw mut out.0) };
        (code == 0).then_some(out)
    }

    fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }
}

impl Drop for Subkey<'_> {
    fn drop(&mut self) {
        // SAFETY: the contents are empty or came from this context, and are freed once.
        unsafe { ffi::krb5_free_keyblock_contents(self.1.0, &raw mut self.0) };
    }
}

impl Mint for Ticket {
    fn usable(&self) -> bool {
        SystemTime::now() < self.expires()
    }

    fn mint(&mut self) -> Option<String> {
        if !self.usable() {
            return None;
        }
        self.repeat()
            .or_else(|| Some(STANDARD.encode(first_token(self.request().ok()?.bytes()))))
    }
}

struct AuthContext(ffi::AuthContext, Rc<Context>);

impl Drop for AuthContext {
    fn drop(&mut self) {
        // SAFETY: the state came from this context and is freed once.
        unsafe { ffi::krb5_auth_con_free(self.1.0, self.0) };
    }
}

struct Request(ffi::Data, Rc<Context>);

impl Request {
    fn bytes(&self) -> &[u8] {
        if self.0.data.is_null() {
            return &[];
        }
        // SAFETY: libkrb5 set `data` to `length` bytes that live until `self` is dropped.
        unsafe { std::slice::from_raw_parts(self.0.data.cast(), self.0.length as usize) }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: the data is empty or came from libkrb5, and is freed once.
        unsafe { ffi::krb5_free_data_contents(self.1.0, &raw mut self.0) };
    }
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

pub struct Kerberos {
    network: Arc<Network>,
    client: CString,
    service: CString,
    host: CString,
    clock: Arc<Clock>,
}

impl Kerberos {
    pub fn cancellation(&self) -> tokio_util::sync::CancellationToken {
        self.network.stop.clone()
    }

    /// `spn` is `service/host` or `service@host`.
    pub fn new(user: &str, realm: &str, spn: &str) -> Result<Self, String> {
        let text = |s: &str| CString::new(s).map_err(|_| format!("{s:?} contains a NUL byte"));
        let spn = normalize_spn(spn);
        let (service, host) = spn.split_once('/').unwrap_or(("HTTP", &spn));
        Ok(Self {
            network: Arc::default(),
            client: text(&format!("{user}@{realm}"))?,
            service: text(service)?,
            host: text(host)?,
            clock: Arc::default(),
        })
    }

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

    fn login(
        &self,
        proof: &mut Proof<'_>,
        deadline: Instant,
    ) -> Result<KerberosTickets, LoginError> {
        let context =
            Context::with_network(Arc::clone(&self.network)).map_err(LoginError::Failed)?;
        let client = context.parse_name(&self.client)?;
        let mut raw = ptr::null_mut();
        let mut opt = ptr::null_mut();
        // SAFETY: the context is live; opt and raw can hold the results, the options
        // outlive the login, and zero requests a non-renewable TGT.
        let options = unsafe {
            context.check(ffi::krb5_get_init_creds_opt_alloc(context.0, &raw mut opt))?;
            ffi::krb5_get_init_creds_opt_set_renew_life(opt, 0);
            Options(opt, Rc::clone(&context))
        };
        // SAFETY: the client and options are live, null means no interactive prompt.
        context.check(unsafe {
            ffi::krb5_init_creds_init(
                context.0,
                client.0,
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                options.0,
                &raw mut raw,
            )
        })?;
        let login = InitCreds(raw, Rc::clone(&context));
        context.exchange(&Exchange::Login(&login, &client), Some(proof), deadline)?;
        // The AS exchange succeeded even if local policy rejects the grant.
        proof.accepted = true;
        // SAFETY: `Creds` is plain integers and pointers, for which zero is a valid value.
        let mut creds = Creds(unsafe { std::mem::zeroed() }, Rc::clone(&context));
        // SAFETY: context and login are live, and `creds` has the layout of `krb5_creds`.
        context.check(unsafe {
            ffi::krb5_init_creds_get_creds(context.0, login.0, &raw mut creds.0)
        })?;

        let times = creds.0.times;
        context.check_times(times)?;
        let refresh_at = refresh_deadline(timestamp(times.auth), timestamp(times.end));
        Ok(KerberosTickets {
            cache: Cache::holding(&mut creds, &client)?,
            service: context.service(&self.service, &self.host)?,
            client,
            clock: Arc::clone(&self.clock),
            ticket: None,
            refresh_at,
            expires: timestamp(times.end),
        })
    }
}

fn check_grant(times: ffi::TicketTimes, now: u64, skew: u32) -> Result<(), &'static str> {
    // A ticket without a separate start time starts at authentication.
    let start = if times.start == 0 {
        times.auth
    } else {
        times.start
    };
    if now.abs_diff(u64::from(start.cast_unsigned())) > u64::from(skew) {
        return Err("ticket start time outside configured clockskew");
    }
    if u64::from(times.end.cast_unsigned()) <= now {
        return Err("ticket has already expired");
    }
    Ok(())
}

/// libkrb5 keeps times in 32 bits and reads them as unsigned, which lasts until 2106.
fn timestamp(seconds: i32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds.cast_unsigned().into())
}

pub struct KerberosTickets {
    cache: Cache,
    client: Principal,
    service: Principal,
    clock: Arc<Clock>,
    ticket: Option<Lent>,
    refresh_at: SystemTime,
    expires: SystemTime,
}

impl Tickets for KerberosTickets {
    fn refresh_at(&self) -> SystemTime {
        self.refresh_at
    }
    fn expires(&self) -> SystemTime {
        self.expires
    }

    fn token(&mut self, deadline: Instant) -> Result<Vec<u8>, LoginError> {
        let mut ticket = self
            .cache
            .ticket(&self.client, &self.service, &self.clock, deadline)?;
        // Hold it only once its session key has made a token.
        let request = ticket.request()?;
        let token = first_token(request.bytes());
        ticket.learn(request.bytes());
        self.ticket = Some(Arc::new(Mutex::new(ticket)));
        Ok(token)
    }

    fn lend(&self) -> Option<Lent> {
        self.ticket.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libkrb5_reads_what_the_seal_writes() {
        let context = Rc::new(Context::new().unwrap());
        for (kind, length) in [(17, 16), (18, 32), (19, 16), (20, 32), (25, 16), (26, 32)] {
            let mut contents: Vec<u8> = (100..100 + length).collect();
            let block = ffi::KeyBlock {
                magic: 0,
                kind,
                length: length.into(),
                contents: contents.as_mut_ptr(),
            };
            let key = Key::new(&context, &block).unwrap();
            assert_eq!(key.3.is_some(), kind <= 20, "type {kind}");
            let text: Vec<u8> = (0..100).collect();
            for plain in (0..text.len()).map(|end| &text[..end]) {
                let theirs = key.encrypt(plain).unwrap();
                assert_eq!(*key.decrypt(&theirs).unwrap(), plain);
                let Some(seal) = &key.3 else { continue };
                let mut ours = seal.encrypt(&[3; 16], plain).unwrap();
                assert_eq!(ours.len(), theirs.len(), "type {kind}");
                assert_eq!(*key.decrypt(&ours).unwrap(), plain, "type {kind}");
                assert_ne!(ours, seal.encrypt(&[4; 16], plain).unwrap());
                ours[17 * plain.len() / 100] ^= 1;
                assert!(key.decrypt(&ours).is_none(), "type {kind}");
            }
        }
    }

    #[test]
    fn ticket_start_uses_local_time_in_both_directions() {
        let mut times = ffi::TicketTimes {
            auth: 1000,
            end: 9000,
            ..Default::default()
        };
        let within_skew = |times, now, skew| check_grant(times, now, skew).is_ok();
        for now in [910, 1090] {
            assert!(!within_skew(times, now, 5));
            assert!(within_skew(times, now, 180));
        }
        times.start = 5000;
        assert!(within_skew(times, 5005, 5));
        assert!(!within_skew(times, 4994, 5));
        assert!(!within_skew(times, 1000, 5));
        times.end = 5010;
        assert!(within_skew(times, 5009, 300));
        assert!(!within_skew(times, 5010, 300));
    }

    #[tokio::test]
    async fn fail_over_before_a_proof_and_remember_the_working_kdc() {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hosts = vec![
            first.local_addr().unwrap().to_string(),
            good.local_addr().unwrap().to_string(),
        ];
        let network = Network::default();
        let reply = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut conn, _) = good.accept().await.unwrap();
                assert_eq!(conn.read_u32().await.unwrap(), 1);
                assert_eq!(conn.read_u8().await.unwrap(), 42);
                conn.write_all(&[0, 0, 0, 1, 7]).await.unwrap();
            }
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let drop_first = async {
            drop(first.accept().await.unwrap());
        };
        let (result, ()) = tokio::join!(
            network.send(Kdcs::Listed(hosts.clone()), &[42], None, false, deadline),
            drop_first
        );
        assert_eq!(result.unwrap(), [7]);
        assert_eq!(
            network
                .send(Kdcs::Listed(hosts), &[42], None, true, deadline)
                .await
                .unwrap(),
            [7]
        );
        reply.await.unwrap();
    }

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
        for code in [
            -1_765_328_347,
            -1_765_328_378,
            -1_765_328_361,
            -1_765_328_228,
        ] {
            let message = "KDC_ERR_PREAUTH_FAILED in the text does not matter".to_owned();
            let error = LoginError::from(Error { code, message });
            assert!(!matches!(error, LoginError::Rejected(_)), "{code}");
        }
        let error = LoginError::from(Error {
            code: ffi::PREAUTH_FAILED,
            message: String::new(),
        });
        assert!(matches!(error, LoginError::Rejected(m) if m.contains("KDC_ERR_PREAUTH_FAILED")));
    }

    fn ticket(context: &Rc<Context>, kind: i32, key: &mut [u8], sealed: &mut Vec<u8>) -> Ticket {
        let text = |tag, text: &[u8]| der(tag, &[&der(0x1b, &[text])]);
        let number = |tag, number| der(tag, &[&[2, 1, number]]);
        let name = der(
            0x30,
            &[
                &number(0xa0, 2),
                &der(
                    0xa1,
                    &[&der(
                        0x30,
                        &[&der(0x1b, &[b"HTTP"]), &der(0x1b, &[b"proxy"])],
                    )],
                ),
            ],
        );
        let secret = der(
            0x30,
            &[&number(0xa0, 18), &der(0xa2, &[&der(4, &[&[7; 900]])])],
        );
        let fields = [
            number(0xa0, 5),
            text(0xa1, b"TEST"),
            der(0xa2, &[&name]),
            der(0xa3, &[&secret]),
        ];
        *sealed = der(0x61, &[&der(0x30, &[&fields.concat()])]);
        // SAFETY: zero is a valid value for each field.
        let mut raw: ffi::Creds = unsafe { std::mem::zeroed() };
        raw.key.kind = kind;
        raw.key.length = key.len().try_into().unwrap();
        raw.key.contents = key.as_mut_ptr();
        raw.ticket = data(sealed).unwrap();
        raw.times.end = i32::MAX;
        for (place, name) in [
            (&mut raw.client, c"some.user/admin@TEST"),
            (&mut raw.server, c"HTTP/proxy@TEST"),
        ] {
            let name = std::mem::ManuallyDrop::new(context.parse_name(name).ok().unwrap());
            *place = name.0;
        }
        Ticket {
            shared: None,
            creds: Creds(raw, Rc::clone(context)),
            clock: Arc::default(),
        }
    }

    #[test]
    fn a_token_from_the_template_is_one_of_the_library() {
        let context = Context::new().unwrap();
        for (kind, length) in [(17, 16), (18, 32), (19, 16), (20, 32)] {
            let (mut key, mut sealed) = (vec![9; length], Vec::new());
            let mut ticket =
                std::mem::ManuallyDrop::new(ticket(&context, kind, &mut key, &mut sealed));
            let request = ticket.request().ok().unwrap();
            assert!(ticket.shared.is_none());
            ticket.learn(request.bytes());
            assert!(ticket.shared.is_some(), "type {kind}");
            let mut seen = std::collections::HashSet::new();
            for _ in 0..300 {
                let token = STANDARD.decode(ticket.repeat().unwrap()).unwrap();
                let at = token.windows(2).position(|w| w == [1, 0]).unwrap() + 2;
                assert_eq!(token, first_token(&token[at..]));
                let key = &ticket.shared.as_ref().unwrap().1;
                let mut plain = Zeroizing::new(Vec::new());
                let again = Template::learn(&token[at..], |cipher| {
                    plain = key.decrypt(cipher)?;
                    Some(plain.clone())
                });
                assert_eq!(again.unwrap().subkey_type, kind.cast_unsigned());
                assert!(seen.insert(plain.to_vec()));
            }
        }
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
