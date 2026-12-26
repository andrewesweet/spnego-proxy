use std::process::ExitCode;

use spnego_proxy::{app, cli, log};

fn main() -> ExitCode {
    let options = match cli::parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(cli::ParseError::Help) => {
            eprint!("{}", cli::usage());
            return ExitCode::SUCCESS;
        }
        Err(cli::ParseError::Usage(message)) => {
            eprint!("{message}\n{}", cli::usage());
            return ExitCode::from(2);
        }
    };
    if options.version {
        println!("{}", cli::version_string());
        return ExitCode::SUCCESS;
    }
    if options.debug {
        log::enable_debug();
    }
    // SAFETY: no other thread has started, so nothing can be reading the environment. This is the
    // only way to configure GSSAPI, which makes its own libkrb5 context.
    unsafe {
        if !options.config.is_empty() {
            std::env::set_var("KRB5_CONFIG", &options.config);
        }
        // With a ticket that ends within 30 seconds, GSSAPI logs in again by itself from the
        // machine's client keytab. Such a login would get past the circuit breaker and the check
        // for a rejected password. No keytab type is called NONE, so it finds none to try.
        std::env::set_var("KRB5_CLIENT_KTNAME", "NONE:");
    }
    app::run(&options)
}
