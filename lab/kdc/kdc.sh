#!/usr/bin/env bash
# Disposable MIT Kerberos KDC for the spnego-proxy port comparison spikes.
#
# Usage:
#   kdc.sh start [DIR] [PORT]   start a KDC (defaults: a fresh /tmp dir, a free port)
#   kdc.sh stop  [DIR]          stop the KDC whose state is in DIR
#   kdc.sh asreq [DIR]          print the number of AS_REQ log lines so far
#   kdc.sh tgreq [DIR]          print the number of TGS_REQ log lines so far
#   kdc.sh setpass DIR PASSWORD change the user's KDC password while running
#
# Each start writes DIR/env.sh; source it to get KRB5_CONFIG, KRB5_KDC_PROFILE,
# KRB5CCNAME, KRB5_KTNAME and the realm/user/password/SPN.
# Nothing outside DIR (and the /tmp dir it creates) is touched.
set -euo pipefail

REALM=TEST.LOCAL
USER_NAME=alice
PASSWORD=correct-horse-1
SERVICE=HTTP/localhost

start() {
    local dir="${1:-}"
    local port="${2:-}"
    if [ -z "$dir" ]; then
        dir=$(mktemp -d /tmp/opencode-kdc.XXXXXX)
    fi
    mkdir -p "$dir"
    dir=$(cd "$dir" && pwd)
    if [ -f "$dir/kdc.pid" ] && kill -0 "$(cat "$dir/kdc.pid")" 2>/dev/null; then
        echo "KDC already running in $dir" >&2
        exit 1
    fi
    if [ -z "$port" ]; then
        port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
    fi

    cat >"$dir/kdc.conf" <<EOF
[kdcdefaults]
 kdc_listen = 127.0.0.1:$port
 kdc_tcp_listen = 127.0.0.1:$port

[realms]
 $REALM = {
  database_name = $dir/krb5kdc
  key_stash_file = $dir/.k5.$REALM
  acl_file = $dir/kadm5.acl
  max_life = 1d 0h 0m 0s
  max_renewable_life = 7d 0h 0m 0s
  master_key_type = aes256-cts-hmac-sha1-96
  supported_enctypes = aes256-cts-hmac-sha1-96:normal
  kdc_ports = $port
  kdc_tcp_ports = $port
 }

[logging]
 kdc = FILE:$dir/kdc.log
 admin_server = FILE:$dir/kadmin.log
 default = FILE:$dir/krb5lib.log
EOF

    cat >"$dir/krb5.conf" <<EOF
[libdefaults]
 default_realm = $REALM
 dns_lookup_realm = false
 dns_lookup_kdc = false
 udp_preference_limit = 1
 forwardable = true
 renew_lifetime = 7d
 default_tkt_enctypes = aes256-cts-hmac-sha1-96
 default_tgs_enctypes = aes256-cts-hmac-sha1-96
 permitted_enctypes = aes256-cts-hmac-sha1-96

[realms]
 $REALM = {
  kdc = 127.0.0.1:$port
 }

[domain_realm]
 .localhost = $REALM
 localhost = $REALM
EOF

    export KRB5_CONFIG="$dir/krb5.conf"
    export KRB5_KDC_PROFILE="$dir/kdc.conf"
    export KRB5CCNAME="FILE:$dir/ccache"

    kdb5_util create -s -r "$REALM" -P "master-$RANDOM-$RANDOM" >/dev/null
    kadmin.local -r "$REALM" -q "addprinc -pw $PASSWORD $USER_NAME" >/dev/null 2>&1
    kadmin.local -r "$REALM" -q "modprinc +requires_preauth $USER_NAME" >/dev/null 2>&1
    kadmin.local -r "$REALM" -q "addprinc -randkey $SERVICE" >/dev/null 2>&1
    kadmin.local -r "$REALM" -q "ktadd -norandkey -k $dir/http.keytab $SERVICE" >/dev/null 2>&1
    chmod 600 "$dir/http.keytab"
    # No admin ACL needed for local use, but keep a file present.
    : >"$dir/kadm5.acl"
    : >"$dir/kdc.log"

    krb5kdc -P "$dir/kdc.pid"
    wait_ready "$dir" "$port"

    cat >"$dir/env.sh" <<EOF
export KDC_DIR='$dir'
export KDC_PORT='$port'
export KRB5_CONFIG='$dir/krb5.conf'
export KRB5_KDC_PROFILE='$dir/kdc.conf'
export KRB5CCNAME='FILE:$dir/ccache'
export KRB5_KTNAME='$dir/http.keytab'
export KRB5_REALM='$REALM'
export KRB5_USER='$USER_NAME'
export KRB5_PASSWORD='$PASSWORD'
export KRB5_SPN='$SERVICE'
export KRB5_PASSWORD_FILE='$dir/password.txt'
EOF
    printf '%s' "$PASSWORD" >"$dir/password.txt"
    chmod 600 "$dir/password.txt"
    echo "$dir"
}

wait_ready() {
    local dir="$1" port="$2"
    for _ in $(seq 1 100); do
        if [ -f "$dir/kdc.pid" ] && kill -0 "$(cat "$dir/kdc.pid")" 2>/dev/null; then
            if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
                exec 3>&- 3<&- || true
                return 0
            fi
        fi
        sleep 0.05
    done
    echo "KDC failed to start; log:" >&2
    cat "$dir/kdc.log" >&2 || true
    exit 1
}

stop() {
    local dir="${1:-${KDC_DIR:-}}"
    if [ -z "$dir" ] || [ ! -d "$dir" ]; then
        echo "kdc.sh stop: need a DIR" >&2
        exit 1
    fi
    if [ -f "$dir/kdc.pid" ]; then
        local pid
        pid=$(cat "$dir/kdc.pid")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            for _ in $(seq 1 50); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.05
            done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$dir/kdc.pid"
    fi
}

count_log() {
    local dir="$1" kind="$2"
    grep -c "$kind" "$dir/kdc.log" 2>/dev/null || true
}

setpass() {
    local dir="${1:?DIR}" pw="${2:?PASSWORD}"
    KRB5_CONFIG="$dir/krb5.conf" KRB5_KDC_PROFILE="$dir/kdc.conf" \
        kadmin.local -r "$REALM" -q "cpw -pw $pw $USER_NAME" >/dev/null
}

case "${1:-}" in
    start) shift; start "$@" ;;
    stop) shift; stop "$@" ;;
    asreq) shift; count_log "${1:?DIR}" "AS_REQ" ;;
    tgreq) shift; count_log "${1:?DIR}" "TGS_REQ" ;;
    setpass) shift; setpass "$@" ;;
    *) echo "usage: $0 start [DIR] [PORT] | stop DIR | asreq DIR | tgreq DIR | setpass DIR PASSWORD" >&2; exit 2 ;;
esac
