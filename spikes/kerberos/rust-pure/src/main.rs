// Pure-Rust Kerberos spike using the `krb5` crate (1.0.0, no C library).
// Gets a password TGT, a service ticket for HTTP/localhost, and emits a
// SPNEGO NegTokenInit per call.
use base64::Engine;
use krb5::initiator::{GSS_C_CONF_FLAG, GSS_C_INTEG_FLAG, GSS_C_MUTUAL_FLAG};
use krb5::spnego::SpnegoInitiator;
use krb5::{ClientError, Credentials, KdcClient, Principal};
use std::env;
use std::time::Instant;

const FLAGS: u32 = GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG | GSS_C_CONF_FLAG;

struct State {
    creds: Credentials,
}

fn env_or(k: &str, d: &str) -> String {
    env::var(k).unwrap_or_else(|_| d.into())
}

fn client_principal() -> Principal {
    let realm = env_or("KRB5_REALM", "TEST.LOCAL");
    let user = env_or("KRB5_USER", "alice");
    Principal::parse(&format!("{user}@{realm}")).expect("principal")
}

fn service_principal() -> Principal {
    let realm = env_or("KRB5_REALM", "TEST.LOCAL");
    let spn = env_or("KRB5_SPN", "HTTP/localhost");
    Principal::parse(&format!("{spn}@{realm}")).expect("spn")
}

fn kdc_client() -> KdcClient {
    let realm = env_or("KRB5_REALM", "TEST.LOCAL");
    let port = env::var("KDC_PORT").expect("KDC_PORT");
    KdcClient::new(realm, [format!("127.0.0.1:{port}")])
}

fn login(password: &str) -> Result<State, ClientError> {
    let kdc = kdc_client();
    let tgt = kdc.login_with_password(&client_principal(), password)?;
    let creds = kdc.service_ticket(&tgt, &service_principal())?;
    Ok(State { creds })
}

fn token(st: &State) -> String {
    let (_ctx, tok) = SpnegoInitiator::new(&st.creds, FLAGS).expect("spnego init");
    base64::engine::general_purpose::STANDARD.encode(tok)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("token");
    let password = env_or("KRB5_PASSWORD", "correct-horse-1");

    match mode {
        "token" => match login(&password) {
            Ok(st) => println!("{}", token(&st)),
            Err(e) => {
                eprintln!("token error: {e}");
                std::process::exit(1);
            }
        },
        "wrong" => {
            for i in 1..=2 {
                match kdc_client().login_with_password(&client_principal(), &password) {
                    Ok(_) => println!("call {i}: ok=true"),
                    Err(e) => {
                        let code = e.kdc_code();
                        println!(
                            "call {i}: ok=false kdc_code={:?} preauth_failed={} err={}",
                            code,
                            code == Some(24),
                            e
                        );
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
                    eprintln!("login error: {e}");
                    std::process::exit(1);
                }
            };
            let mut results = Vec::new();
            for r in 0..rounds {
                let start = Instant::now();
                for _ in 0..n {
                    let t = token(&st);
                    if t.len() < 100 {
                        eprintln!("short token");
                        std::process::exit(1);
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
                Ok(s) => s,
                Err(e) => {
                    eprintln!("login error: {e}");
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
                            let t = token(st);
                            if t.len() < 100 {
                                return Err("short token");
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
            eprintln!("usage: rust-pure token|wrong|bench [n] [rounds]|threads [g]");
            std::process::exit(2);
        }
    }
}
