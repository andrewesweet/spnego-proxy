//! Kerberos against a KDC that this file plays, so that a test decides what each grant holds. The
//! KDC knows every key and can read the authenticators that the proxy makes.

use std::collections::{HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use spnego_proxy::auth::AuthError;
use spnego_proxy::auth::breaker::Breaker;
use spnego_proxy::auth::krb5::Kerberos;
use spnego_proxy::auth::password::{PasswordSource, Secret};
use spnego_proxy::auth::queue::{self, Tokens, Worker};
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

/// The part of libk5crypto that a KDC needs, as the C headers declare it on 64-bit Linux.
mod ffi {
    use std::ffi::c_void;

    #[repr(C)]
    pub struct Data {
        pub magic: i32,
        pub length: u32,
        pub data: *mut u8,
    }

    #[repr(C)]
    pub struct Key {
        pub magic: i32,
        pub kind: i32,
        pub length: u32,
        pub contents: *mut u8,
    }

    #[repr(C)]
    pub struct Sealed {
        pub magic: i32,
        pub kind: i32,
        pub version: u32,
        pub text: Data,
    }

    #[link(name = "k5crypto")]
    unsafe extern "C" {
        pub fn krb5_c_encrypt(
            context: *mut c_void,
            key: *const Key,
            usage: i32,
            state: *const Data,
            input: *const Data,
            output: *mut Sealed,
        ) -> i32;
        pub fn krb5_c_decrypt(
            context: *mut c_void,
            key: *const Key,
            usage: i32,
            state: *const Data,
            input: *const Sealed,
            output: *mut Data,
        ) -> i32;
        pub fn krb5_c_string_to_key(
            context: *mut c_void,
            kind: i32,
            text: *const Data,
            salt: *const Data,
            key: *mut Key,
        ) -> i32;
    }
}

const AES128: i32 = 17;
const AES256: i32 = 18;
/// What encryption adds: a block of confounder and a truncated HMAC.
const OVERHEAD: usize = 28;

fn data(bytes: &mut [u8]) -> ffi::Data {
    ffi::Data {
        magic: 0,
        length: u32::try_from(bytes.len()).unwrap(),
        data: bytes.as_mut_ptr(),
    }
}

fn key(bytes: &mut [u8]) -> ffi::Key {
    ffi::Key {
        magic: 0,
        kind: if bytes.len() == 16 { AES128 } else { AES256 },
        length: u32::try_from(bytes.len()).unwrap(),
        contents: bytes.as_mut_ptr(),
    }
}

fn sealed(bytes: &mut [u8], kind: i32) -> ffi::Sealed {
    ffi::Sealed {
        magic: 0,
        kind,
        version: 0,
        text: data(bytes),
    }
}

fn encrypt(secret: &[u8], usage: i32, plain: &[u8]) -> Vec<u8> {
    let (mut secret, mut plain) = (secret.to_vec(), plain.to_vec());
    let mut out = vec![0; plain.len() + OVERHEAD];
    let key = key(&mut secret);
    let (input, mut output) = (data(&mut plain), sealed(&mut out, key.kind));
    // SAFETY: libk5crypto ignores the context. Every pointer is to a live buffer of its length.
    let code = unsafe {
        ffi::krb5_c_encrypt(
            std::ptr::null_mut(),
            &raw const key,
            usage,
            std::ptr::null(),
            &raw const input,
            &raw mut output,
        )
    };
    assert_eq!(code, 0);
    out
}

fn decrypt(secret: &[u8], usage: i32, text: &[u8]) -> Vec<u8> {
    let (mut secret, mut text) = (secret.to_vec(), text.to_vec());
    let mut out = vec![0; text.len()];
    let key = key(&mut secret);
    let (input, mut output) = (sealed(&mut text, key.kind), data(&mut out));
    // SAFETY: as in `encrypt`.
    let code = unsafe {
        ffi::krb5_c_decrypt(
            std::ptr::null_mut(),
            &raw const key,
            usage,
            std::ptr::null(),
            &raw const input,
            &raw mut output,
        )
    };
    assert_eq!(code, 0, "the key does not fit");
    let length = output.length as usize;
    out.truncate(length);
    out
}

fn password_key(password: &str, salt: &str, kind: i32) -> Vec<u8> {
    let (mut password, mut salt) = (password.as_bytes().to_vec(), salt.as_bytes().to_vec());
    let mut out = vec![0; 32];
    let (text, salt, mut made) = (data(&mut password), data(&mut salt), key(&mut out));
    // SAFETY: as in `encrypt`. The library puts a new allocation into `made`, which is copied. The
    // test process does not free it.
    unsafe {
        let code = ffi::krb5_c_string_to_key(
            std::ptr::null_mut(),
            kind,
            &raw const text,
            &raw const salt,
            &raw mut made,
        );
        assert_eq!(code, 0);
        std::slice::from_raw_parts(made.contents, made.length as usize).to_vec()
    }
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    [&[tag, 0x82], &length[..], &content].concat()
}

/// A SEQUENCE of numbered fields.
fn sequence(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let fields: Vec<_> = fields.iter().map(|(n, v)| der(0xa0 | n, &[v])).collect();
    der(0x30, &[&fields.concat()])
}

fn integer(value: u8) -> Vec<u8> {
    vec![2, 1, value]
}

fn time(at: SystemTime) -> Vec<u8> {
    let at = Timestamp::try_from(at).unwrap();
    der(0x18, &[at.strftime("%Y%m%d%H%M%SZ").to_string().as_bytes()])
}

/// The tag and the content of the first element, and what follows it.
fn split(text: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, start) = match text[1] {
        long @ 0x81.. => {
            let end = 2 + usize::from(long & 0x7f);
            let length = text[2..end].iter().fold(0, |n, &b| n << 8 | usize::from(b));
            (length, end)
        }
        short => (usize::from(short), 2),
    };
    (
        text[0],
        &text[start..start + length],
        &text[start + length..],
    )
}

fn inside(text: &[u8]) -> &[u8] {
    split(text).1
}

/// The element in a numbered field of a SEQUENCE.
fn field(text: &[u8], number: u8) -> &[u8] {
    let mut rest = inside(text);
    while !rest.is_empty() {
        let (tag, content, next) = split(rest);
        if tag == 0xa0 | number {
            return content;
        }
        rest = next;
    }
    panic!("no field {number}")
}

fn cipher(encrypted: &[u8]) -> &[u8] {
    inside(field(encrypted, 2))
}

fn encrypted(cipher: &[u8], kind: i32) -> Vec<u8> {
    sequence(&[
        (0, integer(kind.try_into().unwrap())),
        (2, der(4, &[cipher])),
    ])
}

/// What the KDC does next, and what it has seen.
struct Plan {
    realm: String,
    /// When a TGT starts and ends, in seconds from now.
    login: (i64, i64),
    /// The session keys of the service tickets to grant.
    service: VecDeque<Vec<u8>>,
    logins: usize,
    services: usize,
    /// Whether a login has to prove that it knows this password, with its AES256 key.
    proof: Option<&'static str>,
    /// The encryption type of the answer to a login.
    kind: i32,
}

/// The encrypted time of a login, if it brings one.
fn proof_of(message: &[u8]) -> Option<Vec<u8>> {
    let mut fields = inside(message);
    while split(fields).0 != 0xa3 {
        fields = split(fields).2;
        // The body comes after all proofs.
        if split(fields).0 == 0xa4 {
            return None;
        }
    }
    let mut methods = inside(inside(fields));
    while !methods.is_empty() {
        if inside(field(methods, 1)) == [2] {
            return Some(inside(field(methods, 2)).to_vec());
        }
        methods = split(methods).2;
    }
    None
}

/// `KDC_ERR_PREAUTH_REQUIRED` with the salt for both types.
fn asks_for_proof(realm: &str, salt: &str) -> Vec<u8> {
    let entry = |kind| sequence(&[(0, integer(kind)), (1, der(0x1b, &[salt.as_bytes()]))]);
    let entries = der(0x30, &[&entry(18), &entry(17)]);
    let method = |kind, value: &[u8]| sequence(&[(1, integer(kind)), (2, der(4, &[value]))]);
    let methods = der(0x30, &[&method(2, &[]), &method(19, &entries)]);
    let name = sequence(&[(0, integer(2)), (1, der(0x30, &[&der(0x1b, &[b"krbtgt"])]))]);
    let error = sequence(&[
        (0, integer(5)),
        (1, integer(30)),
        (4, time(SystemTime::now())),
        (5, integer(0)),
        (6, integer(25)),
        (9, der(0x1b, &[realm.as_bytes()])),
        (10, name),
        (12, der(4, &[&methods])),
    ]);
    der(0x7e, &[&error])
}

type Kdc = Arc<Mutex<Plan>>;

const SESSION: [u8; 32] = [7; 32];
const PASSWORD: &str = "correct horse";
const HOURS: i64 = 10 * 3600;

fn seconds_from_now(seconds: i64) -> SystemTime {
    let step = Duration::from_secs(seconds.unsigned_abs());
    if seconds < 0 {
        SystemTime::now() - step
    } else {
        SystemTime::now() + step
    }
}

impl Plan {
    fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        let login = request[0] == 0x6a;
        let message = inside(request);
        let body = field(message, 4);
        let (client, mut reply_key, usage, session, times) = if login {
            self.logins += 1;
            let salt = format!("{}user", self.realm);
            if let Some(password) = self.proof {
                let Some(proof) = proof_of(message) else {
                    return asks_for_proof(&self.realm, &salt);
                };
                // Any other password would panic here, and the login would get no answer.
                decrypt(&password_key(password, &salt, AES256), 1, cipher(&proof));
            }
            let key = password_key(PASSWORD, &salt, self.kind);
            let client = field(body, 1).to_vec();
            (client, key, 3, SESSION.to_vec(), self.login)
        } else {
            self.services += 1;
            // The proof of the TGT is the first pre-authentication element.
            let proof = inside(field(inside(field(message, 3)), 2));
            let authenticator = cipher(field(inside(proof), 4));
            let authenticator = decrypt(&SESSION, 7, authenticator);
            let authenticator = inside(&authenticator);
            let subkey = inside(field(field(authenticator, 6), 1)).to_vec();
            let client = field(authenticator, 2).to_vec();
            let session = self.service.pop_front().expect("no more service tickets");
            (client, subkey, 9, session, (0, HOURS))
        };
        let (realm, service) = (field(body, 2).to_vec(), field(body, 3).to_vec());
        let start = time(seconds_from_now(times.0));
        let part = sequence(&[
            (0, sequence(&[(0, integer(18)), (1, der(4, &[&session]))])),
            (
                1,
                der(0x30, &[&sequence(&[(0, integer(0)), (1, start.clone())])]),
            ),
            (2, field(body, 7).to_vec()),
            (4, vec![3, 5, 0, 0, 0, 0, 0]),
            (5, start),
            (7, time(seconds_from_now(times.1))),
            (9, realm.clone()),
            (10, service.clone()),
        ]);
        let part = der(if login { 0x79 } else { 0x7a }, &[&part]);
        let ticket = sequence(&[
            (0, integer(5)),
            (1, realm.clone()),
            (2, service),
            (3, encrypted(b"only the service can read this", AES256)),
        ]);
        let kind = if login { 11 } else { 13 };
        let reply = sequence(&[
            (0, integer(5)),
            (1, integer(kind)),
            (3, realm),
            (4, client),
            (5, der(0x61, &[&ticket])),
            (
                6,
                encrypted(&encrypt(&reply_key, usage, &part), key(&mut reply_key).kind),
            ),
        ]);
        der(0x60 | kind, &[&reply])
    }
}

fn converse(stream: &mut TcpStream, plan: &Kdc) -> std::io::Result<()> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let mut request = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut request)?;
    let reply = plan.lock().unwrap().answer(&request);
    let length = u32::try_from(reply.len()).unwrap().to_be_bytes();
    stream.write_all(&[&length[..], &reply].concat())
}

/// One KDC for each test. libkrb5 finds them all in one file, named by the environment.
static KDCS: LazyLock<[Kdc; 4]> = LazyLock::new(|| {
    let mut realms = b"[libdefaults]\n dns_lookup_kdc = false\n[realms]\n".to_vec();
    let mut hosts = b"[domain_realm]\n".to_vec();
    let kdcs = std::array::from_fn(|n| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        writeln!(realms, " R{n}.TEST = {{\n  kdc = {address}\n }}").unwrap();
        writeln!(hosts, " proxy{n}.test = R{n}.TEST").unwrap();
        let plan = Arc::new(Mutex::new(Plan {
            realm: format!("R{n}.TEST"),
            login: (0, HOURS),
            service: VecDeque::new(),
            logins: 0,
            services: 0,
            proof: None,
            kind: AES256,
        }));
        let kdc = Arc::clone(&plan);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let _ = converse(&mut stream.unwrap(), &plan);
            }
        });
        kdc
    });
    let mut config = tempfile::NamedTempFile::new().unwrap();
    config.write_all(&[realms, hosts].concat()).unwrap();
    let (_, path) = config.keep().unwrap();
    // SAFETY: every test comes here before it does anything that reads the environment.
    unsafe { std::env::set_var("KRB5_CONFIG", path) };
    kdcs
});

/// What the system clock of this process shows, in seconds, or zero for the real time. A stopped
/// clock makes a repeated time likely.
static WALL: AtomicU64 = AtomicU64::new(0);

/// Takes the place of the C library's function for all Rust code in this process. libkrb5 keeps the
/// real time.
///
/// # Safety
///
/// As for the original: `time` can hold the result.
#[unsafe(no_mangle)]
unsafe extern "C" fn clock_gettime(clock: libc::clockid_t, time: *mut libc::timespec) -> i32 {
    let wall = WALL.load(Ordering::SeqCst);
    if clock == libc::CLOCK_REALTIME && wall != 0 {
        // SAFETY: the caller's promise.
        unsafe {
            (*time).tv_sec = wall.cast_signed();
            (*time).tv_nsec = 0;
        }
        return 0;
    }
    // SAFETY: the caller's promise, and the system call has the same arguments.
    let result = unsafe { libc::syscall(libc::SYS_clock_gettime, clock, time) };
    i32::try_from(result).unwrap_or(-1)
}

/// The tests share one clock, so one runs at a time. Ends with the real time.
struct Turn(#[allow(dead_code, reason = "held for its end")] MutexGuard<'static, ()>);

fn turn() -> Turn {
    static TURN: Mutex<()> = Mutex::new(());
    Turn(TURN.lock().unwrap_or_else(PoisonError::into_inner))
}

impl Drop for Turn {
    fn drop(&mut self) {
        WALL.store(0, Ordering::SeqCst);
    }
}

struct Proxy {
    kdc: Kdc,
    runtime: Runtime,
    tokens: Tokens,
    worker: Worker,
}

impl Proxy {
    fn start(number: usize, threshold: u32, cooldown: Duration) -> Self {
        let kdc = Arc::clone(&KDCS[number]);
        let service = format!("HTTP/proxy{number}.test");
        let login = Kerberos::new("user", &format!("R{number}.TEST"), &service).unwrap();
        let secret = Secret::Typed(Zeroizing::new(PASSWORD.into()));
        let runtime = Runtime::new().unwrap();
        let guard = runtime.enter();
        let (tokens, worker) = queue::start(move || {
            Breaker::new(PasswordSource::new(login, secret), threshold, cooldown)
        });
        drop(guard);
        Self {
            kdc,
            runtime,
            tokens,
            worker,
        }
    }

    /// The next service tickets have session keys of these lengths. Only 32 bytes can be used.
    fn grant(&self, keys: &[&[u8]]) {
        let mut plan = self.kdc.lock().unwrap();
        plan.service.extend(keys.iter().map(|key| key.to_vec()));
    }

    fn token(&self) -> Result<String, AuthError> {
        self.runtime.block_on(self.tokens.get())
    }

    /// How many TGTs and service tickets were asked for.
    fn traffic(&self) -> (usize, usize) {
        let plan = self.kdc.lock().unwrap();
        (plan.logins, plan.services)
    }

    fn stop(self) {
        drop(self.tokens);
        self.worker.join().unwrap();
    }
}

/// The second and the microsecond in the authenticator of a token.
fn stamp(token: &str, session: &[u8]) -> (u64, u32) {
    let token = STANDARD.decode(token).unwrap();
    let init = split(inside(&token)).2;
    let kerberos = inside(field(inside(init), 2));
    // The mechanism and the token type precede the AP-REQ.
    let request = &split(inside(kerberos)).2[2..];
    let authenticator = decrypt(session, 11, cipher(field(inside(request), 4)));
    let authenticator = inside(&authenticator);
    let micros = inside(field(authenticator, 4));
    let micros = micros.iter().fold(0, |n, &b| n << 8 | u32::from(b));
    let text = std::str::from_utf8(inside(field(authenticator, 5))).unwrap();
    let time = jiff::civil::DateTime::strptime("%Y%m%d%H%M%SZ", text).unwrap();
    let time = time.to_zoned(jiff::tz::TimeZone::UTC).unwrap();
    (time.timestamp().as_second().unsigned_abs(), micros)
}

const GOOD: &[u8] = &[1; 32];
const OTHER: &[u8] = &[2; 32];
const UNUSABLE: &[u8] = &[3; 5];

/// BREAKER-9 and 11. The clock runs hours ahead for a while and is then corrected.
#[test]
fn clock_steps() {
    const COOLDOWN: Duration = Duration::from_secs(2);
    let _turn = turn();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let (now, ahead) = (now.as_secs(), now.as_secs() + 3600);
    let step = |seconds| WALL.store(seconds, Ordering::SeqCst);
    // The KDC and libkrb5 agree on this time.
    step(now);
    let proxy = Proxy::start(0, 1, COOLDOWN);

    proxy.grant(&[UNUSABLE, GOOD]);
    assert!(proxy.token().is_err());
    let failed = Instant::now();
    // Neither a step to the end of the period nor one to long before it counts.
    for wall in [ahead, now - 3600] {
        step(wall);
        let refused = proxy.token();
        assert!(matches!(refused, Err(AuthError::BreakerOpen { .. })));
    }
    assert_eq!(proxy.traffic(), (1, 1));
    std::thread::sleep(COOLDOWN.saturating_sub(failed.elapsed()));

    let mut seen = HashSet::new();
    for wall in [now, ahead, now, ahead, now - 1, now] {
        step(wall);
        for _ in 0..3 {
            let stamp = stamp(&proxy.token().unwrap(), GOOD);
            assert_eq!(stamp.0, wall, "not the current time");
            assert!(seen.insert(stamp), "{stamp:?} was used before");
        }
    }
    assert_eq!(proxy.traffic(), (1, 2));
    proxy.stop();
}

/// BREAKER-8. libkrb5 accepts such a grant and then cannot make a token with its key.
#[test]
fn unusable_service_key() {
    const COOLDOWN: Duration = Duration::from_secs(1);
    let _turn = turn();
    let proxy = Proxy::start(1, 2, COOLDOWN);
    proxy.grant(&[UNUSABLE, UNUSABLE, GOOD, UNUSABLE, OTHER]);

    // Each is a failed attempt, and the second opens the breaker.
    let error = proxy.token().unwrap_err();
    assert!(matches!(error, AuthError::Temporary { .. }), "{error:?}");
    let error = proxy.token().unwrap_err();
    assert!(matches!(error, AuthError::BreakerOpen { .. }), "{error:?}");
    // A held ticket would serve this in spite of the breaker.
    assert!(proxy.token().is_err());
    assert_eq!(proxy.traffic(), (1, 2));

    std::thread::sleep(COOLDOWN);
    stamp(&proxy.token().unwrap(), GOOD);
    assert_eq!(proxy.traffic(), (1, 3));

    // The upstream refuses the ticket. Its replacement is unusable, so it stays.
    let issue = |retry| proxy.runtime.block_on(proxy.tokens.issue(retry)).unwrap();
    let (_, used) = issue(None);
    let (token, _) = issue(Some(used));
    stamp(&token, GOOD);
    assert_eq!(proxy.traffic(), (1, 4));
    std::thread::sleep(COOLDOWN);
    let (token, _) = issue(Some(used));
    stamp(&token, OTHER);
    assert_eq!(proxy.traffic(), (1, 5));
    proxy.stop();
}

/// LIBRARY-6. The clocks differ by less than the tolerance, which does not extend the lifetime.
#[test]
fn an_expired_tgt_asks_for_no_service_ticket() {
    let _turn = turn();
    let proxy = Proxy::start(2, 2, Duration::from_secs(60));
    proxy.kdc.lock().unwrap().login = (-90, -60);
    let error = proxy.token().unwrap_err();
    assert!(error.to_string().contains("expired"), "{error}");
    assert_eq!(proxy.traffic(), (1, 0));

    proxy.kdc.lock().unwrap().login = (-90, HOURS);
    proxy.grant(&[GOOD]);
    stamp(&proxy.token().unwrap(), GOOD);
    assert_eq!(proxy.traffic(), (2, 1));
    proxy.stop();
}

/// The proxy makes the key for the proof itself. A KDC may still encrypt its answer for another type
/// of the same password, and may ask for no proof at all.
#[test]
fn a_login_works_with_the_key_of_any_type() {
    let _turn = turn();
    for (round, (proof, kind)) in [
        (Some(PASSWORD), AES256),
        (Some(PASSWORD), AES128),
        (None, AES256),
        (None, AES128),
    ]
    .into_iter()
    .enumerate()
    {
        let proxy = Proxy::start(3, 2, Duration::from_secs(60));
        let (logins, services) = proxy.traffic();
        assert_eq!(services, round);
        {
            let mut plan = proxy.kdc.lock().unwrap();
            (plan.proof, plan.kind) = (proof, kind);
        }
        proxy.grant(&[GOOD]);
        stamp(&proxy.token().unwrap(), GOOD);
        // One question and one proof, or no question.
        let expected = if proof.is_some() { 2 } else { 1 };
        assert_eq!(proxy.traffic(), (logins + expected, services + 1));
        proxy.stop();
    }
}
