# 03 — Kerberos auth and upstream TLS for Rust and Blood ports

**Answer.** Both ports can obtain a real SPNEGO token from a password, verify with MIT
GSSAPI, distinguish `KDC_ERR_PREAUTH_FAILED`, and speak TLS to an upstream with a custom
CA and hostname checks. Go's pure-Go `gokrb5` path, Rust's pure-Rust `krb5` crate, hand
written Rust FFI to MIT libkrb5/libgssapi_krb5, and Blood FFI via a small C shim all
produce verifier-accepted tokens. [MEASURED] `spikes/kerberos/run.sh` reruns all of it.

| Stack | Token size (decoded/base64) | Cached-token median ns/token | AS_REQ per login | Wrong password signal |
| --- | --- | --- | --- | --- |
| Go repo `Gokrb5TokenProvider` (gokrb5 v8.4.4) | 716 / 956 B | 218,801 (60,145–301,616 in 5 noisy rounds; 46,827 quiet) | 2 log lines | `KDC_ERR_PREAUTH_FAILED`, 2nd call refused locally |
| Rust pure `krb5` 1.0.0 | 739 / 988 B | 4,102 | 2 log lines | `kdc_code = Some(24)` `KDC_ERR_PREAUTH_FAILED` |
| Rust FFI MIT libkrb5/libgssapi_krb5 | 758 / 1012 B | 59,881 | 2 log lines | `rc = -1765328360` `Preauthentication failed` |
| Blood FFI → C shim → MIT libkrb5/libgssapi_krb5 | 758 / 1012 B | 83,453 | 2 log lines | `wrong_password=1`, `Preauthentication failed` |

[MEASURED] Benchmarks: 5 rounds × 1,000 tokens after one warm-up token, `run.sh` output on
the shared 12-vCPU host (load average ≈10 from other agents during the run: Go rounds spread
60–302 µs/token; an earlier quieter Go run measured 46,827 ns/token, Blood dev run 60,361
ns/token). Treat the exact medians as noisy, not as a clean cross-language score.
[MEASURED] All four tokens: 0x60 SPNEGO wrapper, SPNEGO OID `1.3.6.1.5.5.2`, mechTypes
only `1.2.840.113554.1.2.2` (krb5), `verify` printed
`OK client=alice@TEST.LOCAL mech={ 1 2 840 113554 1 2 2 } size=...`. [MEASURED] Each token
run did `AS_REQ +2` (NEEDED_PREAUTH + ISSUE) and `TGS_REQ +1`; 5,000 cached tokens added no
further AS_REQ/TGS_REQ (the warm-up token alone caused them).

## 1–2. Disposable KDC and verifier

[MEASURED] `spikes/kerberos/kdc.sh start [DIR] [PORT]` creates realm `TEST.LOCAL`, user
`alice` / `correct-horse-1` (+requires_preauth), service `HTTP/localhost`, and
`http.keytab`, all under its own temporary directory; port is ephemeral unless given.
`KRB5_CONFIG`, `KRB5_KDC_PROFILE`, `KRB5CCNAME`, `KRB5_KTNAME` are written to `DIR/env.sh`;
nothing under `/etc` is touched. `kdc.sh stop [DIR]` kills the pid from `DIR/kdc.pid`.
[MEASURED] Two KDCs can run in parallel with different dirs/ports (the script only uses
`DIR` paths and OS-assigned ports).

[MEASURED] `spikes/kerberos/verify.c` (`gcc ... -lgssapi_krb5 -lkrb5`) accepts a base64
`Negotiate` token with MIT GSSAPI using `KRB5_KTNAME`, calling
`gss_acquire_cred(GSS_C_ACCEPT)` and `gss_accept_sec_context`, and prints the client
principal + negotiated mechanism. `verify` accepted every token in the table above.

## 3. Go baseline

[MEASURED] `spikes/kerberos/go-baseline` imports this repo's `internal/proxy`
`NewGokrb5TokenProvider` (explicit SPN, password-file auth) and calls `GetToken()`.
Its token is 716 B decoded / 956 B base64; `inspect-token.py` shows outer `0x60` +
SPNEGO OID, `[0]` mechTypes with only `1.2.840.113554.1.2.2`, `[2]` mechToken 673 B
(the AP-REQ). [MEASURED] A fresh process sends AS_REQ×2 and TGS_REQ×1; 5,000 subsequent
cached tokens send none (gokrb5 caches the service ticket too). [MEASURED] Wrong password:
call 1 returns `KRB_Error: (24) KDC_ERR_PREAUTH_FAILED ... PREAUTH_FAILED`; call 2 is refused
before any KDC traffic with `KDC rejected the configured password; refusing Kerberos logins
until the password changes`, and the KDC log gained only the 2 AS_REQ lines for call 1.
[MEASURED] 8 goroutines × 100 tokens succeeded (`threads=8 tokens=800 ... ok=true`); the
provider's own mutex makes it safe. [MEASURED] AS_REQ counting from the KDC log matches
README rule “every login is counted” and the rejection latch in `auth_gokrb5.go`.

## 4. Rust

[MEASURED] `rust-ffi` uses hand-written `extern "C"` bindings to `libkrb5` and
`libgssapi_krb5` (no crates beyond base64; `krb5_get_init_creds_password` +
FILE ccache + `gss_acquire_cred(GSS_C_INITIATE)` + `gss_init_sec_context(SPNEGO OID)`).
It produced a verifier-accepted 758 B token; wrong password returned
`rc=-1765328360` (= `KRB5KDC_ERR_PREAUTH_FAILED`, -1765328360) and
`Preauthentication failed`; one login call = 2 AS_REQ lines. Its `State` (krb5 context,
ccache, GSS cred) is not `Sync`: the spike wraps it in `std::sync::Mutex`; 8×100 concurrent
calls succeeded. [MEASURED] Building `libgssapi-sys` (0.3.4) without pkg-config failed with
`no MIT or Heimdal gssapi library found. Set LIBGSSAPI_IMPL ...`; with
`LIBGSSAPI_IMPL=mit LIBGSSAPI_PREFIX=/usr` it built (bindgen + libclang 18). It is GSSAPI
only and has no password/AS-exchange safe API.

[MEASURED] `rust-pure` uses the pure-Rust `krb5` crate 1.0.0 (no C library): it logs in
with `KdcClient::login_with_password`, gets a service ticket, and emits a `SpnegoInitiator`
NegTokenInit per call. Verifier accepted 739 B; wrong password gave `kdc_code=Some(24)`,
`preauth_failed=true`. 8×100 concurrent calls succeeded with **no lock** (`&State` shared),
because token creation only reads `Credentials`; median 4,102 ns/token (≈14× faster than
the MIT FFI path here). Published 2026-10-16, 2,671 downloads, Rust 1.85, MIT/Apache —
recent/new crate. `sspi` 0.24.0 (2026-12-10, Devolutions, active) also contains a pure-Rust
Kerberos client/KDC module (DOCUMENTED from downloaded crate source + feature metadata);
not run here. Crates.io metadata (2026-12-26, API):
`libgssapi` 0.11.0 / `libgssapi-sys` 0.3.4 (updated 2026-05-30/29, ~700k recent downloads
each, safe GSSAPI binding + bindgen sys); `picky-krb` 0.14.0 (2026-12-16) is ASN.1
encode/decode only; `krb5-sys` 0.3.0 (2019-11-14) stale/incomplete; `gssapi` 0.0.1 /
`gssapi-sys` 0.2.1 (2018) stale; `kerberos-sys` 0.1.1 (2024-05-31) stale bindgen wrapper;
no `kerberos` crate on crates.io. [DOCUMENTED] Recommended Rust auth: pure-Rust `krb5`
1.0.0 for speed/no-FFI build simplicity, with risk review (young crate), or `libgssapi`
(+ manual krb5 password bindings) as fallback; pure-Rust `sspi` is the alternative to
evaluate if Devolutions' maintenance matters more.

## 5. Blood Kerberos FFI

[MEASURED] `blood-krb/package.blood` FFI stanza:
```blood
ffi: Ffi {
    symbols: ["shim_login", "shim_token", "shim_close", "shim_last_error", "shim_last_wrong", "shim_thread_stress"]
    common: Link { c_sources: ["shim.c"] libs: ["krb5", "gssapi_krb5", "pthread"] }
}
```
[DOCUMENTED] Blood `extern service` maps directly to C ABI (`--emit-header` / `Ffi` rules in
`blood guide ffi`), so a pure direct binding is technically possible. [MEASURED/INFERRED]
A C shim **is needed in practice** for libkrb5 password auth: `krb5_creds` is a 120-byte
opaque struct on MIT 1.20.1 (`sizeof` checked with gcc), `krb5_get_init_creds_password`
writes through out-params, and GSS allocates output buffers; Blood has no struct layout for
`krb5_creds` and raw pointer/out-param plumbing would be unsafe `std.Unsafe` work. Our
~180-line `shim.c` wraps login/token/close/error/thread test; Blood calls only `u64` handle
and `CStr`/buffer APIs. [MEASURED] Token verified (758 B); wrong password returns
`wrong_password=1 err=Preauthentication failed`; 2 calls = 4 AS_REQ lines because the shim,
like the Rust spikes, has no rejection latch (port must add Go's latch/breaker). Median
83,453 ns/token (release binary; shared-host noise); 8 pthreads × 100 tokens = 0 failures
(shim mutex serialises GSS/krb5; the Blood spike itself is single-threaded). [MEASURED]
5,000 tokens added only the warm-up AS_REQ×2 and TGS_REQ×1.

[INFERRED] Pure-Blood Kerberos client sizing (not written): no Kerberos package exists in
`blood guide packages`; a client covering password AS-REQ/TGS-REQ, AES-CTS/HMAC-SHA1
string-to-key/preauth (RFC 3961/3962), DER ASN.1, krb5.conf parsing, SPNEGO NegTokenInit,
and TGT caching would be roughly 4–6k LOC plus crypto review and negative tests; not
realistic for this port cycle.

## 6. Account-lockout rules in the ports

[MEASURED] Per password login the KDC log shows exactly 2 `AS_REQ` lines
(`NEEDED_PREAUTH`, then `ISSUE` or `PREAUTH_FAILED`) for all four stacks; cached-token
benchmarks send none. [DOCUMENTED/MEASURED] These login paths start no background renewal
thread; GSS holds only a passwordless ccache (Rust FFI/Blood) and the Rust pure crate
returns plain `Credentials`, so none of the stacks sent a background AS_REQ during the
5,000-token runs. TGT replacement at 5/6 lifetime is not implemented in these spikes; the
port must implement it from ticket times (`krb5_creds` `EndTime` minus lifetime/6, matching
Go's `tgtRefreshDeadline`) and must not call library renewal. The circuit breaker,
serialisation, and “refuse after PREAUTH_FAILED until password changes” latch are proxy
logic (`internal/proxy/circuit_breaker.go`, `auth_gokrb5.go`), not library features:
[MEASURED] Go's latch suppressed the second wrong call; [MEASURED] Rust/Blood spikes
without it sent 2 logins for 2 calls. The libraries do expose the distinct
`KDC_ERR_PREAUTH_FAILED` needed to build the same latch.

## 7. Upstream TLS against `openssl s_server`

[MEASURED] Self-signed test CA + server cert SAN `DNS:localhost`, `openssl s_server
-cert ... -key ... -www -tls1_3`; results:
- Rust `rustls` 0.23 (ring; custom `NoVerify` for insecure): custom CA OK, mismatch
  failed `invalid peer certificate: certificate not valid for name "wrong.example"`,
  insecure OK. No system OpenSSL needed.
- Rust `native-tls` 0.2.18 (OpenSSL 3.0.13): custom CA OK, mismatch failed
  `certificate verify failed ... (hostname mismatch)`, insecure OK.
  [MEASURED] `cargo build` initially failed because `openssl-sys` needs pkg-config
  (`pkg-config could not be found`); setting `OPENSSL_NO_PKG_CONFIG=1
  OPENSSL_INCLUDE_DIR=/usr/include OPENSSL_LIB_DIR=/usr/lib/x86_64-linux-gnu` built it.
- Blood `pkg/tls` (via `tls.io`) + `pkg/http/tls` (`http.ClientFetch`): custom CA OK,
  mismatch failed `Error.Cert { fault: CertError.NameMismatch, depth: 0 }`; HTTP fetch
  status 200, mismatch failed `tls hostname mismatch`; insecure **not supported**
  (`tls.ClientConfig` has only `server_name`, `roots`, `alpn`, `sig_schemes`).
  [DOCUMENTED] `pkg/tls` is early pre-alpha/unaudited; TLS 1.3 only; RFC 8446 suites,
  X25519/P-256, one HRR, ALPN; verifies chain, time, SAN DNS/IP (CN never); no resumption,
  0-RTT, client certs, OCSP/CRL; RSA-PSS + Ed25519/ECDSA leaf signatures. Its
  `std.sys.TlsRoots.Live` ignores `SSL_CERT_FILE`/`SSL_CERT_DIR` (documented), so the
  spike added a `PemRoots` `layer std.sys.TlsRoots` returning `RootSource.Pem`; direct
  `pkg/tls` used `TrustStore.from_pem`. `http.ClientFetchConfig` also requires
  `allow_private_ips: true` for 127.0.0.1.
- Blood direct FFI to OpenSSL 3 (`blood-openssl`, no C shim, `libssl`+`libcrypto`, SNI
  via `SSL_ctrl(55, 0, host)`, `SSL_set1_host`, `SSL_connect`): custom CA OK; mismatch
  failed `SSL_connect rc=-1 verify_result=62 ssl_error=1` (62 =
  `X509_V_ERR_HOSTNAME_MISMATCH`); insecure OK. [INFERRED] Raw FFI works but has risks:
  manual lifetime/buffer widths (slice length is the `int` arg), macro constants, no
  type safety; a thin C shim is safer for production.

## 8. Fairness: pure-Go gokrb5 vs C libkrb5 in the ports

[MEASURED] Two layers differ simultaneously: crypto/client implementation (Go gokrb5 vs
C MIT vs RustCrypto) and FFI boundary overhead. [MEASURED] Rust demonstrates the split:
pure-Rust `krb5` 4.1 µs/token vs MIT FFI 59.9 µs/token; pure `gokrb5` ~47 µs/token in a
quiet run. Affected scenarios: cached-token microbenchmark (pure-Rust wins by ~10×; C FFI
adds per-call GSS/FFI/alloc), cold AS/TGS exchanges (crypto + KDC RTT), CPU/memory/GC/TLS
throughput in the full proxy, build/dependency/cross-compile and CVE surface. [INFERRED]
Isolation: measure each layer separately (cold login, TGS fetch, cached token, TLS
handshake, tunnel throughput); keep identical KDC config/enctypes, same service-ticket
cache behaviour (verified by TGS_REQ counts), same TGT refresh policy, release builds,
perf/CPU-time and wall-clock on a pinned core; swap backends under one provider interface
(Go + cgo libkrb5, Rust pure vs `libgssapi`, Blood FFI vs pure TLS) and report both
columns. For the proxy benchmark, run an auth-cached workload and show the auth fraction
via profiling; otherwise FFI/crypto choice confounds language conclusions.

## Verdict, recommended stacks, risks

- **Go**: keep pure-Go gokrb5 + `crypto/tls`; baseline provider already has the strongest
  lockout controls and smallest token (716 B). Risk: gokrb5 is pure Go and has no C
  ecosystem; its password string cannot be scrubbed (documented CWE-316 caveat).
- **Rust**: auth via pure-Rust `krb5` 1.0.0 (fast, no FFI, `kdc_code()` distinguishes
  password failure) or, if maturity demands, FFI to MIT libgssapi (via `libgssapi` crate
  or hand-written bindings; use a mutex around shared krb5/GSS state, and add the
  breaker/latch). TLS via `rustls` 0.23 (pure Rust, explicit custom-CA/insecure verifier);
  `native-tls`/OpenSSL only if system trust/FIPS integration is required. Risks: `krb5`
  crate is new (Oct 2026) and not audited; `sspi` is the alternative; FFI adds C build
  deps and unsafe pointer risk; port must implement breaker/rejection latch/TGT refresh.
- **Blood**: auth via FFI to MIT libkrb5/libgssapi_krb5 with a small C shim (`ffi` stanza
  above); no realistic pure-Blood Kerberos client (4–6k LOC + crypto audit). TLS: use
  OpenSSL FFI (thin C shim recommended) for the full upstream feature set including
  insecure mode; `pkg/tls`/`pkg/http/tls` work for TLS 1.3 custom CA + hostname checks
  but are **unaudited**, lack insecure mode, TLS 1.2/resumption/client certs, and require
  a custom `TlsRoots` layer for private CAs. Risks: Blood pre-alpha/FFI ergonomics,
  manual memory/lifetime handling, pthread/serialisation required for shared GSS state,
  and all proxy-level lockout logic must be ported and tested against the KDC log.
