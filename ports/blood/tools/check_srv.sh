#!/bin/sh
# Compares layouts.c with the headers and runs kdc_tests.blood with a KDC and a name server in a network and a file view of their own.
# With --asan the tests also count leaks. Needs Linux with user namespaces, a C compiler, python3
# and MIT Kerberos with its headers and its KDC.
set -eu
if [ "${KDC_ALONE:-}" != yes ]; then
    KDC_ALONE=yes exec unshare -rnm sh "$0" "$@"
fi
cc -fsyntax-only tools/layouts.c
tmp=$(mktemp -d)
kdc="$PWD"/../../spikes/kerberos/kdc.sh
trap 'kill "$far" 2>/dev/null || :; if test -f "$tmp/kdc/kdc.pid"; then "$kdc" stop "$tmp/kdc" >/dev/null; fi; rm -rf "$tmp"' EXIT
far=
ip link set lo up
echo 'nameserver 127.0.0.1' >"$tmp/resolv.conf"
echo 'hosts: files dns' >"$tmp/nsswitch.conf"
for f in resolv.conf nsswitch.conf; do mount --bind "$tmp/$f" "/etc/$f"; done

"$kdc" start "$tmp/kdc" >/dev/null
for len in 1500 1900; do
    KRB5_CONFIG="$tmp/kdc/krb5.conf" KRB5_KDC_PROFILE="$tmp/kdc/kdc.conf" \
        kadmin.local addprinc -pw correct-horse-1 "$(printf "%${len}s" '' | tr ' ' u)" >/dev/null 2>&1
done
config="$tmp/kdc/krb5.conf"
KDC_PORT=$(sed -n 's/^ *kdc = 127\.0\.0\.1://p' "$config")
sed 's/dns_lookup_kdc = false/dns_lookup_kdc = true/' "$config" >"$tmp/listed"
sed '/^ *kdc = /d' "$tmp/listed" >"$tmp/enabled"
sed '/^\[realms\]/,/^$/d' "$tmp/enabled" >"$tmp/no-realms"
sed '/dns_lookup_kdc/d' "$tmp/enabled" >"$tmp/default"
sed '/^ *kdc = /d' "$config" >"$tmp/disabled"
sed '/^\[libdefaults\]/a\ clockskew = 5' "$config" >"$tmp/short-skew"

python3 tools/far_side.py "$KDC_PORT" >"$tmp/ports" &
far=$!
until [ -s "$tmp/ports" ]; do kill -0 "$far"; sleep 0.05; done
for port in $(cat "$tmp/ports"); do export "${port?}"; done
export KDC_DIR="$tmp" KDC_PORT KRB5_KTNAME="$tmp/kdc/http.keytab" BLOOD_NO_VERDICT_CACHE=1
if [ "${1:-}" = --asan ]; then
    # The library loses the key of a password when it cannot open the answer.
    echo leak:krb5_c_string_to_key_with_params >"$tmp/leaks"
    export KDC_COUNTS_LEAKS=yes LSAN_OPTIONS="suppressions=$tmp/leaks:print_suppressions=0"
fi
mkdir "$tmp/blood"
cp ./*.blood package.lock "$tmp/blood"
cd "$tmp/blood"
# Everywhere else these tests have no KDC and are skipped.
sed -i '/^@skip("tools\/check_srv.sh/d' kdc_tests.blood
blood test "$@" kdc_tests.blood
echo "PASS KDC SRV: profile, priorities, weights, target, bounded names and deadline"
echo "PASS clock skew: AS and TGS grants in both directions"
