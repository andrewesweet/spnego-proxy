#!/usr/bin/env bash
# Prints a C program that compiles only if the numbers in the Goose sources are
# those of the C headers: constants.sh SRC
set -euo pipefail
cd "$1"
cat <<'C'
#define _GNU_SOURCE
#include <arpa/nameser.h>
#include <errno.h>
#include <fcntl.h>
#include <krb5.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/socket.h>
#include <linux/sockios.h>
#include <termios.h>
C
same() { # FILE PREFIX NAME...: FILE's NAME is PREFIXNAME in C
	local file=$1 prefix=$2 name value
	shift 2
	for name; do
		value=$(sed -n "s/^const $name *= *\([^;]*\);.*/\1/p" "$file.goose")
		[ -n "$value" ] || { echo "$file.goose has no $name" >&2; exit 1; }
		echo "_Static_assert((unsigned long)($prefix$name) == (unsigned long)($value), \"$file::$name\");"
	done
}
# shellcheck disable=SC2046
same sys "" $(sed -n 's/^const \([A-Z_0-9a-z]*\) *=.*/\1/p' sys.goose | grep -v '^SYS_')
while read -r file name there; do
	value=$(sed -n "s/^const $name *= *\([^;]*\);.*/\1/p" "$file.goose")
	[ -n "$value" ] || { echo "$file.goose has no $name" >&2; exit 1; }
	echo "_Static_assert((unsigned long)($there) == (unsigned long)($value), \"$file::$name\");"
done <<'TABLE'
sys SYS_IOCTL SYS_ioctl
sys SYS_FCNTL SYS_fcntl
tls TLS1_2 TLS1_2_VERSION
tls MODE_PARTIAL_AND_MOVING_WRITE SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
tls NO_PARTIAL_WILDCARDS_NEVER_SUBJECT X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
tls PARTIAL_CHAIN X509_V_FLAG_PARTIAL_CHAIN
tls REASON_MASK ERR_REASON_MASK
tls REASON_UNEXPECTED_EOF SSL_R_UNEXPECTED_EOF_WHILE_READING
tls REASON_VERIFY_FAILED SSL_R_CERTIFICATE_VERIFY_FAILED
tls ALERTS SSL_AD_REASON_OFFSET
krb CREDS sizeof(krb5_creds)
krb STEP_CONTINUE KRB5_INIT_CREDS_STEP_FLAG_CONTINUE
krb STEP_CONTINUE KRB5_TKT_CREDS_STEP_FLAG_CONTINUE
krb PRINCIPAL sizeof(krb5_principal_data)
krb DATA sizeof(krb5_data)
krb AP_REQ KRB5_AP_REQ
krb KEY_USE KRB5_KEYUSAGE_AP_REQ_AUTH
kdc POLLIN POLLIN
kdc POLLOUT POLLOUT
kdc TYPE_SRV ns_t_srv
attempt PREAUTH_FAILED KRB5KDC_ERR_PREAUTH_FAILED - KRB5KDC_ERR_NONE
attempt PREAUTH_REQUIRED KRB5KDC_ERR_PREAUTH_REQUIRED - KRB5KDC_ERR_NONE
attempt WRONG_REALM KRB5KDC_ERR_WRONG_REALM - KRB5KDC_ERR_NONE
attempt MORE_PREAUTH KRB5KDC_ERR_MORE_PREAUTH_DATA_REQUIRED - KRB5KDC_ERR_NONE
attempt KDC_ERRORS KRB5KDC_ERR_NONE
TABLE
same password "" O_NONBLOCK O_CLOEXEC O_RDWR S_IFMT S_IFREG S_IFIFO ECHO
same tls SSL_ VERIFY_PEER ERROR_WANT_READ ERROR_WANT_WRITE ERROR_SYSCALL ERROR_ZERO_RETURN CTRL_MODE \
	CTRL_SET_TLSEXT_HOSTNAME CTRL_SET_MIN_PROTO_VERSION
cat <<'C'
int main(void) { return 0; }
C
