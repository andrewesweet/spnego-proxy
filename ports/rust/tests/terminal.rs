//! The password prompt, in a terminal that `script` provides.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

/// Reads until `wanted` appears, and returns everything up to there.
fn read_until(output: &mut impl Read, wanted: &str) -> String {
    let mut seen = Vec::new();
    let mut byte = [0];
    while !String::from_utf8_lossy(&seen).contains(wanted) {
        let read = output.read(&mut byte).expect("read the terminal");
        assert_eq!(
            read,
            1,
            "no {wanted:?} in {:?}",
            String::from_utf8_lossy(&seen)
        );
        seen.push(byte[0]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

#[test]
fn a_typed_password_is_prompted_for_and_not_shown() {
    let config =
        std::env::temp_dir().join(format!("spnego-proxy-prompt-{}.conf", std::process::id()));
    std::fs::write(&config, "[libdefaults]\n default_realm = A.TEST\n").expect("write krb5.conf");
    // `script` hands this to a shell, so the paths go through the environment.
    let command = "exec \"$PROXY\" -addr 127.0.0.1:0 -proxy 127.0.0.1:9 -user u -realm A.TEST -config \"$KRB5\"";
    let mut terminal = Command::new("script")
        .args(["-qec", command, "/dev/null"])
        .env("PROXY", env!("CARGO_BIN_EXE_spnego-proxy"))
        .env("KRB5", &config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start script");
    let mut input = terminal.stdin.take().expect("stdin");
    let mut output = terminal.stdout.take().expect("stdout");

    read_until(&mut output, "Password: ");
    // The echo goes off just after the prompt, and nothing outside shows when.
    sleep(Duration::from_millis(300));
    input.write_all(b"hunter2\n").expect("type");
    let shown = read_until(&mut output, "\"msg\":\"listening\"");
    assert!(shown.starts_with("\r\n"), "{shown:?}");
    assert!(!shown.contains("hunter2"), "{shown:?}");

    input.write_all(b"\x03").expect("press Ctrl-C");
    assert!(terminal.wait().expect("wait").success());
    let _ = std::fs::remove_file(config);
}
