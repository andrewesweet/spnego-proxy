/* The layouts that mit.blood and lookup.blood write down, against the headers of this machine.
 * `cc -fsyntax-only tools/layouts.c` fails if one differs. */
#define _GNU_SOURCE
#include <krb5.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <poll.h>
#include <profile.h>
#include <resolv.h>
#include <stddef.h>
#include <time.h>

#define SIZE(type, size) _Static_assert(sizeof(type) == size, #type)
#define AT(type, field, place) _Static_assert(offsetof(type, field) == place, #type "." #field)

SIZE(krb5_data, 16);
AT(krb5_data, length, 4);
AT(krb5_data, data, 8);
SIZE(krb5_keyblock, 24);
AT(krb5_keyblock, enctype, 4);
AT(krb5_keyblock, length, 8);
AT(krb5_keyblock, contents, 16);
SIZE(krb5_enc_data, 32);
AT(krb5_enc_data, enctype, 4);
AT(krb5_enc_data, kvno, 8);
AT(krb5_enc_data, ciphertext, 16);
SIZE(krb5_creds, 120);
AT(krb5_creds, client, 8);
AT(krb5_creds, server, 16);
AT(krb5_creds, keyblock, 24);
AT(krb5_creds, times.authtime, 48);
AT(krb5_creds, times.starttime, 52);
AT(krb5_creds, times.endtime, 56);
AT(krb5_creds, times.renew_till, 60);
AT(krb5_creds, is_skey, 64);
AT(krb5_creds, ticket_flags, 68);
AT(krb5_creds, addresses, 72);
AT(krb5_creds, ticket, 80);
AT(krb5_creds, second_ticket, 96);
AT(krb5_creds, authdata, 112);
AT(krb5_error, error, 20);
SIZE(krb5_keytab_entry, 48);
AT(krb5_keytab_entry, principal, 8);
AT(krb5_keytab_entry, timestamp, 16);
AT(krb5_keytab_entry, vno, 20);
AT(krb5_keytab_entry, key, 24);
SIZE(SHA_CTX, 96);
AT(SHA_CTX, h0, 0);
SIZE(AES_KEY, 244);
SIZE(krb5_authenticator, 56);
AT(krb5_authenticator, cusec, 24);
AT(krb5_authenticator, ctime, 28);
AT(krb5_authenticator, subkey, 32);
AT(krb5_authenticator, seq_number, 40);
SIZE(struct gaicb, 56);
AT(struct gaicb, ar_name, 0);
AT(struct gaicb, ar_service, 8);
AT(struct gaicb, ar_request, 16);
AT(struct gaicb, ar_result, 24);
SIZE(struct addrinfo, 48);
AT(struct addrinfo, ai_socktype, 8);
AT(struct addrinfo, ai_addrlen, 16);
AT(struct addrinfo, ai_addr, 24);
AT(struct addrinfo, ai_next, 40);
SIZE(struct __res_state, 568);
SIZE(struct timespec, 16);
AT(struct timespec, tv_nsec, 8);
SIZE(struct pollfd, 8);
AT(struct pollfd, events, 4);

_Static_assert(ERROR_TABLE_BASE_krb5 == -1765328384 && KRB5_KDC_UNREACH == -1765328228 && KRB5_REALM_UNKNOWN == -1765328230 &&
               KRB5KDC_ERR_PREAUTH_FAILED == -1765328360 && KRB5KDC_ERR_PREAUTH_REQUIRED == -1765328359 &&
               KRB5KDC_ERR_MORE_PREAUTH_DATA_REQUIRED == -1765328293 && KRB5KRB_ERR_FIELD_TOOLONG == -1765328323 &&
               KRB5_PARSE_MALFORMED == -1765328250 && KRB5_CC_NOMEM == -1765328186 &&
               PROF_NO_SECTION == -1429577726 && PROF_NO_RELATION == -1429577725, "error codes");
_Static_assert(KRB5_GC_NO_STORE == 8 && KRB5_AUTH_CONTEXT_DO_SEQUENCE == 4 && AP_OPTS_USE_SUBKEY == 1 &&
               KRB5_KEYUSAGE_AP_REQ_AUTH == 11, "options");
_Static_assert(AI_NUMERICHOST == 4 && AI_NUMERICSERV == 0x400 && GAI_NOWAIT == 1 && EAI_INPROGRESS == -100, "lookups");
_Static_assert(MSG_NOSIGNAL == 0x4000 && SO_ERROR == 4 && POLLIN == 1 && POLLOUT == 4, "sockets");
