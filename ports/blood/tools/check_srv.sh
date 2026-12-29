#!/bin/sh
set -eu
tmp=$(mktemp -d)
kdc="$PWD"/../../spikes/kerberos/kdc.sh
trap 'if test -f "$tmp/kdc/kdc.pid"; then "$kdc" stop "$tmp/kdc" >/dev/null; fi; rm -rf "$tmp"' EXIT
room() { sed -n "s/$1//p" "$2"; }
test "$(room '^#define TOKEN_ROOM ' krb5_shim.c)" = "$(room '^const TOKEN_ROOM: u64 = ' krb5.blood)"
cc -O2 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -Wall -Wextra -Werror -pthread tools/kdc_srv_test.c \
    -Wl,--wrap=res_nquery,--wrap=arc4random_uniform,--wrap=getaddrinfo,--wrap=krb5_check_clockskew,--wrap=krb5_tkt_creds_get_creds,--wrap=krb5_mk_req_extended,--wrap=krb5_us_timeofday \
    -lkrb5 -lk5crypto -lresolv -o "$tmp/test"
"$kdc" start "$tmp/kdc" >/dev/null
for len in 1500 1900; do
    KRB5_CONFIG="$tmp/kdc/krb5.conf" KRB5_KDC_PROFILE="$tmp/kdc/kdc.conf" \
        kadmin.local addprinc -pw correct-horse-1 "$(printf "%${len}s" '' | tr ' ' u)" >/dev/null 2>&1
done
config="$tmp/kdc/krb5.conf"
port=$(sed -n 's/^ *kdc = 127\.0\.0\.1://p' "$config")
sed 's/dns_lookup_kdc = false/dns_lookup_kdc = true/' "$config" >"$tmp/listed"
sed '/^ *kdc = /d' "$tmp/listed" >"$tmp/enabled"
sed '/^\[realms\]/,/^$/d' "$tmp/enabled" >"$tmp/no-realms"
sed '/dns_lookup_kdc/d' "$tmp/enabled" >"$tmp/default"
sed '/^ *kdc = /d' "$config" >"$tmp/disabled"
sed '/^\[libdefaults\]/a\ clockskew = 5' "$config" >"$tmp/short-skew"
(
    cd "$tmp"
    KRB5_KTNAME="$tmp/kdc/http.keytab" ./test "$port"
)
