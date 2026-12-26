// Rust FFI spike: MIT libkrb5 + libgssapi_krb5 through hand-written bindings.
use base64::Engine;
use std::env;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::ptr;
use std::sync::Mutex;
use std::time::Instant;

type Krb5Context = *mut c_void;
type Krb5Ccache = *mut c_void;
type Krb5Principal = *mut c_void;
type GssCredId = *mut c_void;
type GssCtxId = *mut c_void;
type GssName = *mut c_void;
type GssOid = *const GssOidDesc;

#[repr(C)]
struct GssBuffer {
    length: usize,
    value: *mut c_void,
}

#[repr(C)]
struct GssOidDesc {
    length: u32,
    elements: *const u8,
}
unsafe impl Sync for GssOidDesc {}

const SPNEGO_OID_BYTES: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const HOSTBASED_OID_BYTES: [u8; 10] = [
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x01, 0x04,
];
static SPNEGO_OID: GssOidDesc = GssOidDesc {
    length: 6,
    elements: SPNEGO_OID_BYTES.as_ptr(),
};
static HOSTBASED_OID: GssOidDesc = GssOidDesc {
    length: 10,
    elements: HOSTBASED_OID_BYTES.as_ptr(),
};

const GSS_S_COMPLETE: u32 = 0;
const GSS_S_CONTINUE_NEEDED: u32 = 1;
const GSS_C_MUTUAL_FLAG: u32 = 2;
const GSS_C_INTEG_FLAG: u32 = 32;
const KRBPREAUTH_FAILED: i32 = -1765328360; // KRB5KDC_ERR_PREAUTH_FAILED

// krb5_creds is 120 bytes on x86-64 MIT 1.20; use an aligned opaque buffer.
#[repr(C, align(8))]
struct Krb5Creds {
    raw: [u8; 256],
}

extern "C" {
    fn krb5_init_context(ctx: *mut Krb5Context) -> i32;
    fn krb5_free_context(ctx: Krb5Context);
    fn krb5_parse_name(
        ctx: Krb5Context,
        name: *const c_char,
        princ: *mut Krb5Principal,
    ) -> i32;
    fn krb5_free_principal(ctx: Krb5Context, princ: Krb5Principal);
    fn krb5_get_init_creds_password(
        ctx: Krb5Context,
        creds: *mut Krb5Creds,
        client: Krb5Principal,
        password: *const c_char,
        prompter: *mut c_void,
        data: *mut c_void,
        start_time: i32,
        in_tkt_service: *const c_char,
        opts: *mut c_void,
    ) -> i32;
    fn krb5_free_cred_contents(ctx: Krb5Context, creds: *mut Krb5Creds);
    fn krb5_cc_new_unique(
        ctx: Krb5Context,
        type_: *const c_char,
        hint: *const c_char,
        id: *mut Krb5Ccache,
    ) -> i32;
    fn krb5_cc_initialize(
        ctx: Krb5Context,
        cc: Krb5Ccache,
        princ: Krb5Principal,
    ) -> i32;
    fn krb5_cc_store_cred(ctx: Krb5Context, cc: Krb5Ccache, creds: *mut Krb5Creds) -> i32;
    fn krb5_cc_close(ctx: Krb5Context, cc: Krb5Ccache) -> i32;
    fn krb5_cc_destroy(ctx: Krb5Context, cc: Krb5Ccache) -> i32;
    fn krb5_cc_get_name(ctx: Krb5Context, cc: Krb5Ccache) -> *const c_char;
    fn krb5_get_error_message(ctx: Krb5Context, code: i32) -> *const c_char;
    fn krb5_free_error_message(ctx: Krb5Context, msg: *const c_char);

    fn gss_acquire_cred(
        minor: *mut u32,
        desired_name: GssName,
        time_req: u32,
        desired_mechs: *mut c_void,
        cred_usage: c_int,
        output_cred: *mut GssCredId,
        actual_mechs: *mut *mut c_void,
        time_rec: *mut u32,
    ) -> u32;
    fn gss_krb5_ccache_name(
        minor: *mut u32,
        name: *const c_char,
        out_name: *mut *const c_char,
    ) -> u32;
    fn gss_krb5_import_cred(
        minor: *mut u32,
        cred: *mut c_void,
        keytab: *mut c_void,
        ccache: Krb5Ccache,
        cred_handle: *mut GssCredId,
    ) -> u32;
    fn gss_import_name(
        minor: *mut u32,
        name: *mut GssBuffer,
        name_type: GssOid,
        output_name: *mut GssName,
    ) -> u32;
    fn gss_init_sec_context(
        minor: *mut u32,
        cred_handle: GssCredId,
        context_handle: *mut GssCtxId,
        target_name: GssName,
        mech_type: GssOid,
        req_flags: u32,
        time_req: u32,
        input_chan_bindings: *mut c_void,
        input_token: *mut GssBuffer,
        actual_mech_type: *mut GssOid,
        output_token: *mut GssBuffer,
        ret_flags: *mut u32,
        time_rec: *mut u32,
    ) -> u32;
    fn gss_release_buffer(minor: *mut u32, buf: *mut GssBuffer) -> u32;
    fn gss_release_cred(minor: *mut u32, cred: *mut GssCredId) -> u32;
    fn gss_delete_sec_context(
        minor: *mut u32,
        ctx: *mut GssCtxId,
        output_token: *mut GssBuffer,
    ) -> u32;
    fn gss_release_name(minor: *mut u32, name: *mut GssName) -> u32;
    fn gss_display_status(
        minor: *mut u32,
        status_value: u32,
        status_type: c_int,
        mech_type: GssOid,
        message_context: *mut u32,
        status_string: *mut GssBuffer,
    ) -> u32;
}

struct State {
    ctx: Krb5Context,
    cc: Krb5Ccache,
    gss_cred: GssCredId,
}
unsafe impl Send for State {}

impl Drop for State {
    fn drop(&mut self) {
        unsafe {
            let mut min: u32 = 0;
            if !self.gss_cred.is_null() {
                gss_release_cred(&mut min, &mut self.gss_cred);
            }
            if !self.cc.is_null() {
                krb5_cc_destroy(self.ctx, self.cc);
            }
            if !self.ctx.is_null() {
                krb5_free_context(self.ctx);
            }
        }
    }
}

#[derive(Debug)]
enum AuthError {
    WrongPassword(i32, String),
    Other(i32, String),
}

fn krb5_msg(ctx: Krb5Context, rc: i32) -> String {
    unsafe {
        let p = krb5_get_error_message(ctx, rc);
        if p.is_null() {
            return format!("krb5 error {rc}");
        }
        let s = CStr::from_ptr(p).to_string_lossy().into_owned();
        krb5_free_error_message(ctx, p);
        s
    }
}

fn login(password: &str) -> Result<State, AuthError> {
    let mut ctx: Krb5Context = ptr::null_mut();
    let mut rc = unsafe { krb5_init_context(&mut ctx) };
    if rc != 0 {
        return Err(AuthError::Other(rc, "krb5_init_context failed".into()));
    }

    let realm = env::var("KRB5_REALM").unwrap_or_else(|_| "TEST.LOCAL".into());
    let user = env::var("KRB5_USER").unwrap_or_else(|_| "alice".into());
    let principal = CString::new(format!("{user}@{realm}")).unwrap();
    let mut princ: Krb5Principal = ptr::null_mut();
    rc = unsafe { krb5_parse_name(ctx, principal.as_ptr(), &mut princ) };
    if rc != 0 {
        let m = krb5_msg(ctx, rc);
        unsafe { krb5_free_context(ctx) };
        return Err(AuthError::Other(rc, m));
    }

    let pw = CString::new(password).unwrap();
    let mut creds = Krb5Creds { raw: [0u8; 256] };
    rc = unsafe {
        krb5_get_init_creds_password(
            ctx,
            &mut creds,
            princ,
            pw.as_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            ptr::null(),
            ptr::null_mut(),
        )
    };
    if rc != 0 {
        let msg = krb5_msg(ctx, rc);
        unsafe {
            krb5_free_principal(ctx, princ);
            krb5_free_context(ctx);
        }
        let wrong = rc == KRBPREAUTH_FAILED || msg.to_lowercase().contains("preauthentication failed");
        return Err(if wrong {
            AuthError::WrongPassword(rc, msg)
        } else {
            AuthError::Other(rc, msg)
        });
    }

    let file = CString::new("FILE").unwrap();
    let mut cc: Krb5Ccache = ptr::null_mut();
    rc = unsafe { krb5_cc_new_unique(ctx, file.as_ptr(), ptr::null(), &mut cc) };
    if rc == 0 {
        rc = unsafe { krb5_cc_initialize(ctx, cc, princ) };
    }
    if rc == 0 {
        rc = unsafe { krb5_cc_store_cred(ctx, cc, &mut creds) };
    }
    unsafe {
        krb5_free_cred_contents(ctx, &mut creds);
        krb5_free_principal(ctx, princ);
    }
    if rc != 0 {
        let m = krb5_msg(ctx, rc);
        unsafe {
            if !cc.is_null() {
                krb5_cc_close(ctx, cc);
            }
            krb5_free_context(ctx);
        }
        return Err(AuthError::Other(rc, format!("ccache: {m}")));
    }
    let cc_name = unsafe { CStr::from_ptr(krb5_cc_get_name(ctx, cc)) }
        .to_string_lossy()
        .into_owned();
    let cc_env = if cc_name.starts_with("FILE:") {
        cc_name.clone()
    } else {
        format!("FILE:{cc_name}")
    };
    std::env::set_var("KRB5CCNAME", &cc_env);
    let cc_c = CString::new(cc_env.as_str()).unwrap();
    let mut min: u32 = 0;
    let mut prev: *const c_char = ptr::null();
    let maj = unsafe { gss_krb5_ccache_name(&mut min, cc_c.as_ptr(), &mut prev) };
    if maj != GSS_S_COMPLETE {
        eprintln!("gss_krb5_ccache_name failed: major=0x{maj:x} minor=0x{min:x}");
    }

    let mut min: u32 = 0;
    let mut gss_cred: GssCredId = ptr::null_mut();
    let maj = unsafe {
        gss_acquire_cred(
            &mut min,
            ptr::null_mut(),
            0xffff_ffff,
            ptr::null_mut(),
            1, // GSS_C_INITIATE
            &mut gss_cred,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if maj != GSS_S_COMPLETE {
        unsafe {
            krb5_cc_close(ctx, cc);
            krb5_free_context(ctx);
        }
        return Err(AuthError::Other(
            min as i32,
            format!("gss_acquire_cred major=0x{maj:x} minor=0x{min:x} cc={cc_name}"),
        ));
    }

    Ok(State {
        ctx,
        cc,
        gss_cred,
    })
}

fn gss_error_text(maj: u32, min: u32) -> String {
    let mut out = format!("major=0x{maj:x} minor=0x{min:x}");
    for (status, ty) in [(maj, 1u32), (min, 2u32)] {
        // 1 = GSS_C_GSS_CODE, 2 = GSS_C_MECH_CODE
        let mut ctx: u32 = 0;
        loop {
            let mut buf = GssBuffer {
                length: 0,
                value: ptr::null_mut(),
            };
            let mut m: u32 = 0;
            let s = unsafe {
                gss_display_status(
                    &mut m,
                    status,
                    ty as c_int,
                    ptr::null(),
                    &mut ctx,
                    &mut buf,
                )
            };
            if s != GSS_S_COMPLETE {
                break;
            }
            let msg = unsafe {
                std::slice::from_raw_parts(buf.value as *const u8, buf.length)
            };
            out.push_str(&format!(" '{}'", String::from_utf8_lossy(msg)));
            unsafe { gss_release_buffer(&mut m, &mut buf) };
            if ctx == 0 {
                break;
            }
        }
    }
    out
}

fn token(st: &State) -> Result<String, String> {
    let host = env::var("KRB5_HOST").unwrap_or_else(|_| "localhost".into());
    let target = format!("HTTP@{host}");
    let mut tbuf = GssBuffer {
        length: target.len(),
        value: target.as_ptr() as *mut c_void,
    };
    let mut min: u32 = 0;
    let mut name: GssName = ptr::null_mut();
    let maj = unsafe { gss_import_name(&mut min, &mut tbuf, &HOSTBASED_OID, &mut name) };
    if maj != GSS_S_COMPLETE {
        return Err(gss_error_text(maj, min));
    }

    let mut ctx_id: GssCtxId = ptr::null_mut();
    let mut out = GssBuffer {
        length: 0,
        value: ptr::null_mut(),
    };
    let mut flags: u32 = 0;
    let mut t_rec: u32 = 0;
    let mut actual_mech: GssOid = ptr::null();
    let maj = unsafe {
        gss_init_sec_context(
            &mut min,
            st.gss_cred,
            &mut ctx_id,
            name,
            &SPNEGO_OID,
            GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut actual_mech,
            &mut out,
            &mut flags,
            &mut t_rec,
        )
    };
    let token_bytes = unsafe {
        if out.value.is_null() || out.length == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(out.value as *const u8, out.length).to_vec()
        }
    };
    if !out.value.is_null() {
        unsafe { gss_release_buffer(&mut min, &mut out) };
    }
    if !ctx_id.is_null() {
        unsafe { gss_delete_sec_context(&mut min, &mut ctx_id, ptr::null_mut()) };
    }
    unsafe { gss_release_name(&mut min, &mut name) };

    if maj != GSS_S_COMPLETE && maj != GSS_S_CONTINUE_NEEDED {
        return Err(gss_error_text(maj, min));
    }
    if token_bytes.is_empty() {
        return Err("empty token".into());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(token_bytes))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("token");
    let password = env::var("KRB5_PASSWORD").unwrap_or_else(|_| "correct-horse-1".into());

    match mode {
        "token" => match login(&password) {
            Ok(st) => match token(&st) {
                Ok(t) => println!("{t}"),
                Err(e) => {
                    eprintln!("token error: {e}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("login error: {e:?}");
                std::process::exit(1);
            }
        },
        "wrong" => {
            for i in 1..=2 {
                match login(&password) {
                    Ok(_) => println!("call {i}: ok=true"),
                    Err(AuthError::WrongPassword(rc, msg)) => {
                        println!("call {i}: ok=false wrong_password=true rc={rc} msg={msg}")
                    }
                    Err(AuthError::Other(rc, msg)) => {
                        println!("call {i}: ok=false wrong_password=false rc={rc} msg={msg}")
                    }
                }
            }
        }
        "bench" => {
            let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
            let rounds: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
            let st = match login(&password) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("login error: {e:?}");
                    std::process::exit(1);
                }
            };
            let mut results = Vec::new();
            for r in 0..rounds {
                let start = Instant::now();
                for _ in 0..n {
                    match token(&st) {
                        Ok(t) => {
                            if t.len() < 100 {
                                eprintln!("short token");
                                std::process::exit(1);
                            }
                        }
                        Err(e) => {
                            eprintln!("token error: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                let el = start.elapsed();
                let ns = el.as_nanos() as f64 / n as f64;
                results.push(ns);
                println!(
                    "round {}: {} tokens in {:?} = {:.0} ns/token",
                    r + 1,
                    n,
                    el,
                    ns
                );
            }
            results.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!(
                "median_ns_per_token={:.0} n={} rounds={}",
                results[rounds / 2],
                n,
                rounds
            );
        }
        "threads" => {
            let g: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(8);
            let st = match login(&password) {
                Ok(s) => Mutex::new(s),
                Err(e) => {
                    eprintln!("login error: {e:?}");
                    std::process::exit(1);
                }
            };
            let start = Instant::now();
            std::thread::scope(|s| {
                let mut handles = Vec::new();
                for _ in 0..g {
                    let st = &st;
                    handles.push(s.spawn(move || {
                        for _ in 0..100 {
                            let guard = st.lock().unwrap();
                            match token(&guard) {
                                Ok(t) if t.len() >= 100 => {}
                                Ok(_) => return Err("short token".to_string()),
                                Err(e) => return Err(e),
                            }
                        }
                        Ok(())
                    }));
                }
                for h in handles {
                    if let Err(e) = h.join().unwrap() {
                        eprintln!("thread error: {e}");
                        std::process::exit(1);
                    }
                }
            });
            println!(
                "threads={} tokens={} elapsed={:?} ok=true",
                g,
                g * 100,
                start.elapsed()
            );
        }
        _ => {
            eprintln!("usage: rust-ffi token|wrong|bench [n] [rounds]|threads [g]");
            std::process::exit(2);
        }
    }
}
