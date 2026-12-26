# spnego-proxy in Rust

An entry in the [port comparison](../../docs/plans/port-comparison/plan.md). It takes the flags of
the Go binary and follows the [contract](../../lab/contract/README.md), including where the Go
binary does not.

## Build

Needs Rust 1.101.0 (rustup reads `rust-toolchain.toml`), a C compiler, CMake and the MIT Kerberos
1.20 headers (`libkrb5-dev` on Debian).

    cargo build --release

`TOKIO_WORKER_THREADS` sets the number of worker threads. The default is one per CPU. A connection
stays on the thread that had the fewest connections when it arrived.
`SPNEGO_PROXY_VERSION` and `SPNEGO_PROXY_COMMIT` at build time set what `-version` prints.

## Layout

| Module | Holds |
| --- | --- |
| `app`, `cli` | start-up and flags |
| `server` | accepting, the connection limit and draining |
| `workers` | the threads that serve connections, each with its own runtime |
| `session` | one client connection: checks, routing and errors |
| `exchange` | one request and its response, which may overlap |
| `http` | message heads (`head`), body framing (`body`) and copying (`wire`) |
| `tunnel` | the relay behind a CONNECT and its idle timeout |
| `splice`, `halves` | moving bulk data between sockets inside the kernel; using a connection from both sides at once |
| `dial` | outgoing connections and TLS |
| `auth` | `queue` (one thread owns the credentials), `breaker`, `password` (the rejection latch), `krb5` (all calls into libkrb5) |

Every Kerberos call that needs the KDC happens on the one thread in `auth::queue`. So logins cannot
overlap, and no worker thread waits for the KDC. That thread lends its tickets to the workers, which
make tokens from them until they are due for renewal.

## Tests

    cargo test
    cargo test --release --features loom --test loom
    cargo test --release --features shuttle --test shuttle
    cargo +nightly miri test --lib
    cargo +nightly fuzz run request        # also: response, chunked, noproxy

The first is part of `lab check`. The contract itself is tested with `lab conform -c rust`.
