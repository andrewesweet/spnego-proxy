//! Start-up: from parsed options to a running proxy.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::runtime::{Builder, Runtime};
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use crate::auth::breaker::Breaker;
use crate::auth::krb5::{Kerberos, normalize_spn};
use crate::auth::password::{PasswordSource, Secret};
use crate::auth::queue;
use crate::cli::{Options, usage, validate};
use crate::dial::{Dialer, Tls, Upstream, check_ca_file};
use crate::log;
use crate::net::{AllowList, ConnectPorts, NoProxy, host_of};
use crate::random;
use crate::server;
use crate::session::Config;

const NO_NATIVE_LOGIN: &str = "native GSS-API is only available on macOS; use -user, -realm, -config, and -password-file for password-based authentication";

/// Runs the proxy until a signal stops it. Every start-up error is logged and exits with 1.
pub fn run(options: &Options) -> ExitCode {
    if options.addr.is_empty() || options.proxy.is_empty() {
        log!(Error, "-addr and -proxy are required");
        eprint!("{}", usage());
        return ExitCode::FAILURE;
    }
    let threshold = match validate(options) {
        Ok(threshold) => threshold,
        Err(error) => {
            log!(Error, "invalid flag value", "error" => error);
            eprint!("{}", usage());
            return ExitCode::FAILURE;
        }
    };
    let (login, secret) = match credentials(options) {
        Ok(credentials) => credentials,
        Err(error) => {
            log!(Error, "failed to create token provider", "error" => error);
            return ExitCode::FAILURE;
        }
    };
    let runtime = match runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            log!(Error, "failed to start the runtime", "error" => error.to_string());
            return ExitCode::FAILURE;
        }
    };
    let cooldown = options.cb_timeout.limit().unwrap_or_default();
    let tries = u32::try_from(options.password_tries).expect("validated");
    let pause = options.password_pause.limit().expect("validated");
    let stop = login.cancellation();
    let stop_file = stop.clone();
    let guard = runtime.enter();
    let (tokens, worker) = queue::start(move || {
        Breaker::new(
            PasswordSource::with_limits(login, secret, tries, pause).with_stop(stop_file),
            threshold,
            cooldown,
        )
    });
    drop(guard);
    let end = runtime.block_on(serve(options, tokens));
    let Some(_) = end else {
        return ExitCode::FAILURE;
    };
    // Cancel the worker's file and KDC waits while its runtime can still drive timers. A runtime
    // without workers does that only inside `block_on`.
    stop.cancel();
    if let Err(error) = runtime.block_on(join(move || worker.join())) {
        log!(Error, "failed to close the token provider", "error" => error);
    }
    runtime.shutdown_background();
    ExitCode::SUCCESS
}

/// Waits for the end of a thread that may still need the timers of this runtime. That takes a
/// thread of its own: name lookups can hold all threads that tokio keeps for blocking work, and
/// nothing can cancel them.
async fn join<E>(wait: impl FnOnce() -> Result<(), E> + Send + 'static) -> Result<(), String>
where
    E: std::fmt::Display + Send + 'static,
{
    let (done, closed) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("join".into())
        .spawn(move || {
            let _ = done.send(wait().map_err(|error| error.to_string()));
        })
        .map_err(|error| error.to_string())?;
    closed.await.map_err(|error| error.to_string())?
}

/// With one worker there is nobody to share work with. Then the main thread does all of it, and
/// needs neither the queues between threads nor a second thread that wakes the first.
fn runtime() -> std::io::Result<Runtime> {
    let one = match std::env::var("TOKIO_WORKER_THREADS") {
        Ok(count) => count.trim() == "1",
        Err(_) => std::thread::available_parallelism().is_ok_and(|count| count.get() == 1),
    };
    if one {
        Builder::new_current_thread().enable_all().build()
    } else {
        Runtime::new()
    }
}

fn credentials(options: &Options) -> Result<(Kerberos, Secret), String> {
    if options.user.is_empty() {
        return Err(NO_NATIVE_LOGIN.into());
    }
    if options.config.is_empty() || options.realm.is_empty() {
        return Err(
            "-config and -realm are required when using password-based authentication".into(),
        );
    }
    let spn = if options.spn.is_empty() {
        let spn = format!("HTTP/{}", host_of(&options.proxy));
        log!(Info, "inferred service principal name", "spn" => spn);
        log!(Info, "if it's not correct use the -spn flag");
        spn
    } else {
        normalize_spn(&options.spn)
    };
    Kerberos::check_config(Path::new(&options.config))?;
    let secret =
        Secret::open(&options.password_file).map_err(|e| format!("failed to get password: {e}"))?;
    Ok((Kerberos::new(&options.user, &options.realm, &spn)?, secret))
}

/// Serves until a signal. Returns whether every session ended in time, or `None` if start-up
/// failed.
async fn serve(options: &Options, tokens: queue::Tokens) -> Option<bool> {
    let listener = match server::listen(&options.addr, options.keepalive.limit()).await {
        Ok(listener) => listener,
        Err(error) => {
            log!(Error, "failed to listen", "error" => error.to_string(), "addr" => options.addr);
            return None;
        }
    };
    let config = match config(options, tokens) {
        Ok(config) => Arc::new(config),
        Err((message, error)) => {
            log!(Error, message, "error" => error);
            return None;
        }
    };
    if config.allow_list.is_empty()
        && listener
            .local_addr()
            .is_ok_and(|addr| !addr.ip().to_canonical().is_loopback())
    {
        log!(
            Warn,
            "unrestricted listener, use -allowed-ips to restrict access"
        );
    }
    let shutdown = CancellationToken::new();
    let signals = [SignalKind::interrupt(), SignalKind::terminate()].map(signal);
    for received in signals {
        match received {
            Ok(mut received) => {
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    received.recv().await;
                    shutdown.cancel();
                });
            }
            Err(error) => {
                log!(Error, "failed to watch for signals", "error" => error.to_string());
                return None;
            }
        }
    }

    let max_conns = usize::try_from(options.max_conns).ok().filter(|&n| n > 0);
    if let Some(max) = max_conns {
        log!(Info, "listening", "addr" => options.addr, "proxy" => options.proxy,
            "via_pseudonym" => config.pseudonym, "max_conns" => max);
    } else {
        log!(Info, "listening", "addr" => options.addr, "proxy" => options.proxy,
            "via_pseudonym" => config.pseudonym);
    }
    // This function runs on the main thread, outside the runtime's workers. There, each new
    // connection would wake that thread, which would then have to wake a worker.
    let accepting = tokio::spawn(server::run(
        listener,
        config,
        max_conns,
        options.drain_timeout.limit(),
        shutdown,
    ));
    match accepting.await {
        Ok(drained) => Some(drained),
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// Builds what the sessions share. The error is a log message and its cause.
fn config(options: &Options, tokens: queue::Tokens) -> Result<Config, (&'static str, String)> {
    let allow_list =
        AllowList::parse(&options.allowed_ips).map_err(|e| ("invalid -allowed-ips", e))?;
    let from_env = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
    let (patterns, source) = if options.noproxy.is_empty() {
        let patterns = from_env("NO_PROXY").or_else(|| from_env("no_proxy"));
        (patterns.unwrap_or_default(), "env")
    } else {
        (options.noproxy.clone(), "flag")
    };
    if !patterns.is_empty() {
        log!(Info, "noproxy bypass configured", "patterns" => patterns, "source" => source);
    }

    let tls = if options.upstream_tls {
        Tls::new(
            &options.proxy,
            &options.upstream_ca,
            options.upstream_tls_insecure,
        )
        .map(Some)
    } else {
        check_ca_file(&options.upstream_ca).map(|()| None)
    }
    .map_err(|e| ("failed to build upstream TLS config", e))?;
    if options.upstream_tls_insecure {
        log!(Warn, "upstream TLS certificate verification is disabled");
    }

    Ok(Config {
        upstream: Upstream {
            address: options.proxy.as_str().into(),
            tls,
        },
        tokens,
        pseudonym: format!("spnego-proxy-{}", random::hex()),
        dialer: Dialer {
            timeout: options.dial_timeout.limit(),
            keepalive: options.keepalive.limit(),
        },
        read_timeout: options.read_timeout.limit(),
        response_timeout: options.response_timeout.limit(),
        idle_timeout: options.idle_timeout.limit(),
        tunnel_setup_timeout: options.tunnel_setup_timeout.limit(),
        connect_ports: ConnectPorts::parse(&options.connect_ports)
            .map_err(|e| ("invalid -connect-ports", e))?,
        allow_list,
        noproxy: NoProxy::parse(&patterns),
        forwarded: options.forwarded,
        x_forwarded_for: options.x_forwarded_for,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, TokenSource};

    /// TUNNEL-17. Name lookups may hold every thread that tokio has for blocking work.
    #[test]
    fn the_end_of_the_credential_thread_does_not_wait_for_blocking_work() {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel();
        runtime.spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = held.recv();
        });
        running.recv().unwrap();
        let end = runtime.block_on(async {
            let limit = std::time::Duration::from_secs(5);
            tokio::time::timeout(limit, join(|| Err("closing failed"))).await
        });
        assert_eq!(end.unwrap(), Err("closing failed".to_owned()));
        drop(release);
    }

    struct Unused;

    impl TokenSource for Unused {
        fn token(&mut self) -> Result<String, AuthError> {
            panic!("building the session configuration must not request a token")
        }
    }

    #[test]
    fn zero_disables_only_the_named_session_limit() {
        let (tokens, worker) = queue::start(|| Unused);
        let limits = |cfg: Config| {
            [
                ("dial-timeout", cfg.dialer.timeout),
                ("keepalive", cfg.dialer.keepalive),
                ("read-timeout", cfg.read_timeout),
                ("response-timeout", cfg.response_timeout),
                ("idle-timeout", cfg.idle_timeout),
                ("tunnel-setup-timeout", cfg.tunnel_setup_timeout),
            ]
        };
        let defaults = limits(config(&Options::default(), tokens.clone()).unwrap());
        for (flag, default) in defaults {
            assert!(default.is_some(), "{flag}");
            let options = crate::cli::parse([format!("-{flag}"), "0".into()]).unwrap();
            validate(&options).unwrap();
            let actual = limits(config(&options, tokens.clone()).unwrap());
            for ((name, value), (_, original)) in actual.into_iter().zip(defaults) {
                let expected = if name == flag { None } else { original };
                assert_eq!(value, expected, "-{flag} 0 changed {name} incorrectly");
            }
        }
        drop(tokens);
        worker.join().unwrap();
    }
}
