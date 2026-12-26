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
    if !options.config.is_empty() {
        // SAFETY: no other thread has started, so nothing can be reading the environment. This is
        // the only way to give GSSAPI, which makes its own libkrb5 context, a configuration file.
        unsafe { std::env::set_var("KRB5_CONFIG", &options.config) };
    }
    app::run(&options)
}
