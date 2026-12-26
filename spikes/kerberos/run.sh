#!/usr/bin/env bash
# Re-runs the whole Kerberos + upstream-TLS port-comparison spike:
#   1. disposable MIT KDC (spikes/kerberos/kdc.sh)
#   2. Go baseline (repo Gokrb5TokenProvider), Rust pure crate, Rust FFI,
#      Blood FFI + C shim; every token checked by the MIT GSSAPI verifier
#   3. wrong-password distinction and AS_REQ counts from the KDC log
#   4. cached-TGT token benchmark (5 rounds x 1000 tokens) and thread check
#   5. TLS against openssl s_server: rustls, native-tls, Blood pkg/tls,
#      Blood pkg/http/tls, and Blood direct FFI to OpenSSL
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
S="$ROOT/spikes/kerberos"
WORK=$(mktemp -d /tmp/opencode-kerberos-run.XXXXXX)
KDC_DIR="$WORK/kdc"

cleanup() {
    if [ -f "$WORK/sserver.pid" ]; then
        kill "$(cat "$WORK/sserver.pid")" 2>/dev/null || true
    fi
    "$S/kdc.sh" stop "$KDC_DIR" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "ERROR: $*" >&2; exit 1; }

build() {
    local log="$WORK/build.log"
    if ! "$@" >"$log" 2>&1; then
        echo "build failed: $*" >&2
        cat "$log" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------- builds
echo "== builds"
build gcc -O2 -Wall -Wextra -o "$WORK/verify" "$S/verify.c" -lgssapi_krb5 -lkrb5
build bash -c "cd '$ROOT' && go build -o '$WORK/go-baseline' ./spikes/kerberos/go-baseline"
build bash -c "cd '$S/rust-pure' && cargo build --release --quiet"
build bash -c "cd '$S/rust-ffi' && cargo build --release --quiet"
build bash -c "cd '$S/rust-tls' && OPENSSL_NO_PKG_CONFIG=1 OPENSSL_INCLUDE_DIR=/usr/include OPENSSL_LIB_DIR=/usr/lib/x86_64-linux-gnu cargo build --release --quiet"
build bash -c "cd '$S/blood-krb' && blood build --release -o '$WORK/blood-krb'"
build bash -c "cd '$S/blood-tls' && blood build --release -o '$WORK/blood-tls'"
build bash -c "cd '$S/blood-openssl' && blood build --release -o '$WORK/blood-openssl'"

# ---------------------------------------------------------------- KDC
echo "== start disposable KDC"
KDC_DIR=$("$S/kdc.sh" start "$WORK/kdc") || fail "KDC start"
set -a
# shellcheck disable=SC1090
. "$KDC_DIR/env.sh"
set +a
unset KRB5CCNAME
export KDC_PORT

asreq() { grep -c 'AS_REQ' "$KDC_DIR/kdc.log" 2>/dev/null || true; }
tgreq() { grep -c 'TGS_REQ' "$KDC_DIR/kdc.log" 2>/dev/null || true; }

verify_token() {
    local label="$1" tok="$2"
    python3 "$S/inspect-token.py" "$tok" | sed "s/^/  [$label inspect] /"
    "$WORK/verify" "$tok" | sed "s/^/  [$label verify] /" || return 1
}

delta() {
    local label="$1" b_as="$2" b_tg="$3" a_as="$4" a_tg="$5"
    echo "  [$label counts] AS_REQ lines +$((a_as - b_as)), TGS_REQ lines +$((a_tg - b_tg))"
}

cat >"$WORK/wrong.txt" <<'EOF'
wrong-password
EOF
chmod 600 "$WORK/wrong.txt"

# ---------------------------------------------------------------- Go
echo "== Go baseline (repo internal/proxy Gokrb5TokenProvider, pure-Go gokrb5)"
b_as=$(asreq); b_tg=$(tgreq)
tok=$(KRB5_PASSWORD_FILE="$KDC_DIR/password.txt" "$WORK/go-baseline" token 2>"$WORK/go.err") || { cat "$WORK/go.err" >&2; fail "go token"; }
verify_token go "$tok" || fail "go token rejected"
a_as=$(asreq); a_tg=$(tgreq)
delta "go token" "$b_as" "$b_tg" "$a_as" "$a_tg"
echo "  [go] base64_len=${#tok}"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD_FILE="$WORK/wrong.txt" "$WORK/go-baseline" wrong 2>/dev/null | sed 's/^/  [go wrong] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "go wrong(password x2 calls)" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD_FILE="$KDC_DIR/password.txt" "$WORK/go-baseline" bench 1000 5 2>&1 | sed 's/^/  [go bench] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "go bench 5000 tokens" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD_FILE="$KDC_DIR/password.txt" "$WORK/go-baseline" threads 8 2>&1 | sed 's/^/  [go threads] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "go threads" "$b_as" "$b_tg" "$a_as" "$a_tg"

# ---------------------------------------------------------------- Rust pure
echo "== Rust pure (krb5 crate 1.0.0, no C library)"
b_as=$(asreq); b_tg=$(tgreq)
tok=$("$S/rust-pure/target/release/rust-pure" token 2>"$WORK/rp.err") || { cat "$WORK/rp.err" >&2; fail "rust-pure token"; }
verify_token rust-pure "$tok" || fail "rust-pure token rejected"
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-pure token" "$b_as" "$b_tg" "$a_as" "$a_tg"
echo "  [rust-pure] base64_len=${#tok}"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD=wrong-password "$S/rust-pure/target/release/rust-pure" wrong | sed 's/^/  [rust-pure wrong] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-pure wrong(x2 calls)" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$S/rust-pure/target/release/rust-pure" bench 1000 5 | sed 's/^/  [rust-pure bench] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-pure bench 5000 tokens" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$S/rust-pure/target/release/rust-pure" threads 8 2>&1 | sed 's/^/  [rust-pure threads] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-pure threads" "$b_as" "$b_tg" "$a_as" "$a_tg"

# ---------------------------------------------------------------- Rust FFI
echo "== Rust FFI (hand-written libkrb5 + libgssapi_krb5 bindings)"
b_as=$(asreq); b_tg=$(tgreq)
tok=$("$S/rust-ffi/target/release/rust-ffi" token 2>"$WORK/rf.err") || { cat "$WORK/rf.err" >&2; fail "rust-ffi token"; }
verify_token rust-ffi "$tok" || fail "rust-ffi token rejected"
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-ffi token" "$b_as" "$b_tg" "$a_as" "$a_tg"
echo "  [rust-ffi] base64_len=${#tok}"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD=wrong-password "$S/rust-ffi/target/release/rust-ffi" wrong | sed 's/^/  [rust-ffi wrong] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-ffi wrong(x2 calls)" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$S/rust-ffi/target/release/rust-ffi" bench 1000 5 | sed 's/^/  [rust-ffi bench] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-ffi bench 5000 tokens" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$S/rust-ffi/target/release/rust-ffi" threads 8 2>&1 | sed 's/^/  [rust-ffi threads] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "rust-ffi threads" "$b_as" "$b_tg" "$a_as" "$a_tg"

# ---------------------------------------------------------------- Blood FFI
echo "== Blood FFI (pkg krbspike -> C shim -> libkrb5 + libgssapi_krb5)"
b_as=$(asreq); b_tg=$(tgreq)
tok=$("$WORK/blood-krb" token 2>"$WORK/bk.err") || { cat "$WORK/bk.err" >&2; fail "blood token"; }
verify_token blood-ffi "$tok" || fail "blood token rejected"
a_as=$(asreq); a_tg=$(tgreq)
delta "blood-ffi token" "$b_as" "$b_tg" "$a_as" "$a_tg"
echo "  [blood-ffi] base64_len=${#tok}"

b_as=$(asreq); b_tg=$(tgreq)
KRB5_PASSWORD=wrong-password "$WORK/blood-krb" wrong 2>&1 | sed 's/^/  [blood wrong] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "blood-ffi wrong(x2 calls)" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$WORK/blood-krb" bench 1000 2>&1 | sed 's/^/  [blood bench] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "blood-ffi bench 5000 tokens" "$b_as" "$b_tg" "$a_as" "$a_tg"

b_as=$(asreq); b_tg=$(tgreq)
"$WORK/blood-krb" threads 2>&1 | sed 's/^/  [blood threads] /'
a_as=$(asreq); a_tg=$(tgreq)
delta "blood-ffi threads" "$b_as" "$b_tg" "$a_as" "$a_tg"

# ---------------------------------------------------------------- TLS
echo "== upstream TLS against openssl s_server"
mkdir -p "$WORK/tls"
(
    cd "$WORK/tls" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 \
        -subj "/CN=opencode test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
        -subj "/CN=localhost" >/dev/null 2>&1
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > ext.cnf
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
        -out server.pem -days 2 -extfile ext.cnf >/dev/null 2>&1
) || fail "generate TLS certs"
TLS_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
openssl s_server -accept "127.0.0.1:$TLS_PORT" -cert "$WORK/tls/server.pem" \
    -key "$WORK/tls/server.key" -www -tls1_3 >"$WORK/tls/server.log" 2>&1 &
echo $! >"$WORK/sserver.pid"
for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$TLS_PORT") 2>/dev/null; then
        exec 3>&- 3<&- || true
        break
    fi
    sleep 0.05
done
CA="$WORK/tls/ca.pem"

for stack in rustls native-tls; do
    for mode in custom mismatch insecure; do
        out=$("$S/rust-tls/target/release/rust-tls" "$stack" "$mode" "$CA" "$TLS_PORT" localhost 2>&1)
        rc=$?
        echo "  [rust-tls $stack $mode] rc=$rc: $out"
    done
done

for mode in tls-custom tls-mismatch http-custom http-mismatch; do
    out=$("$WORK/blood-tls" "$mode" "$TLS_PORT" "$CA" 2>&1)
    rc=$?
    echo "  [blood pkg/tls $mode] rc=$rc: $out"
done
echo "  [blood pkg/tls insecure] not supported: tls.ClientConfig has only server_name/roots/alpn/sig_schemes (no skip-verify option)"

for mode in custom mismatch insecure; do
    out=$("$WORK/blood-openssl" "$mode" "$TLS_PORT" "$CA" 2>&1)
    rc=$?
    echo "  [blood-openssl-ffi $mode] rc=$rc: $out"
done

echo "== done"
