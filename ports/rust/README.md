# spnego-proxy in Rust

An entry in the [port comparison](../../docs/plans/port-comparison/plan.md). It takes the flags of
the Go binary and follows the [contract](../../lab/contract/README.md), including where the Go
binary does not.

## Build

Needs Rust 1.101.0 (rustup reads `rust-toolchain.toml`), a C compiler, CMake and the MIT Kerberos
1.20 headers (`libkrb5-dev` on Debian).

    cargo build --release

`TOKIO_WORKER_THREADS` sets the number of worker threads. The default is one per CPU.
`SPNEGO_PROXY_VERSION` and `SPNEGO_PROXY_COMMIT` at build time set what `-version` prints.

## Layout

| Module | Holds |
| --- | --- |
| `app`, `cli` | start-up and flags |
| `server` | accepting, the connection limit and draining |
| `session` | one client connection: checks, routing and errors |
| `exchange` | one request and its response, which may overlap |
| `http` | message heads (`head`), body framing (`body`) and copying (`wire`) |
| `tunnel` | the relay behind a CONNECT and its idle timeout |
| `dial` | outgoing connections and TLS |
| `auth` | `queue` (one thread owns the credentials), `breaker`, `password` (the rejection latch), `krb5` (the only calls into C) |

Every blocking Kerberos call happens on the one thread in `auth::queue`. So logins cannot overlap,
and no worker thread waits for the KDC.

## Tests

    cargo test
    cargo test --release --features loom --test loom
    cargo test --release --features shuttle --test shuttle
    cargo +nightly miri test --lib
    cargo +nightly fuzz run request        # also: response, chunked, noproxy

The first is part of `lab check`. The contract itself is tested with `lab conform -c rust`.
