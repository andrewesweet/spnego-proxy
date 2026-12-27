/* The one place that talks to MIT Kerberos.
 *
 * krb5_creds is opaque-sized, GSS allocates its own output buffers and both
 * libraries report errors through handles, none of which Blood's FFI can
 * describe. The policy (one login per call, when to log in again, the breaker)
 * lives in auth.blood; this file only does what it is told.
 *
 * Only the authentication task calls these functions, so they need no lock.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <krb5.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>

typedef struct {
    krb5_context ctx;
    krb5_ccache cc;
    gss_cred_id_t cred;
    gss_name_t target;
    krb5_principal service;
    /* What the short way to a token needs, taken from the first token. */
    krb5_creds *creds;
    uint8_t mechs[128];
    size_t mechs_len;
} ticket;

static const gss_OID_desc spnego = {6, (void *)"\x2b\x06\x01\x05\x05\x02"};

static void krb_error(krb5_context ctx, krb5_error_code rc, const char *what, char *err, size_t cap) {
    const char *msg = ctx ? krb5_get_error_message(ctx, rc) : NULL;
    snprintf(err, cap, "%s: %s", what, msg ? msg : "unknown error");
    if (msg) krb5_free_error_message(ctx, msg);
}

/* Points both libraries at the operator's krb5.conf and checks that it loads.
 * Runs before any thread starts, because setenv is not thread-safe. */
int32_t proxy_krb_setup(const char *config, char *err, size_t cap) {
    krb5_context ctx = NULL;
    if (setenv("KRB5_CONFIG", config, 1) != 0) {
        snprintf(err, cap, "setenv failed");
        return -1;
    }
    krb5_error_code rc = krb5_init_context(&ctx);
    if (rc) {
        krb_error(NULL, rc, "krb5_init_context", err, cap);
        return rc;
    }
    krb5_free_context(ctx);
    return 0;
}

int32_t proxy_krb_free(uint64_t handle) {
    ticket *t = (ticket *)(uintptr_t)handle;
    krb5_error_code rc = 0;
    OM_uint32 min;
    if (!t) return 0;
    if (t->target) gss_release_name(&min, &t->target);
    if (t->creds) krb5_free_creds(t->ctx, t->creds);
    if (t->service) krb5_free_principal(t->ctx, t->service);
    if (t->cred) gss_release_cred(&min, &t->cred);
    if (t->cc) rc = krb5_cc_destroy(t->ctx, t->cc);
    if (t->ctx) krb5_free_context(t->ctx);
    free(t);
    return rc;
}

/* Exactly one password login. krb5_get_init_creds_password would repeat a
 * refused login against the primary KDC and so count twice towards an account
 * lockout; krb5_init_creds_get never does. */
static krb5_error_code login(ticket *t, krb5_principal who, char *password, int64_t *times) {
    krb5_init_creds_context icc = NULL;
    krb5_creds creds;
    memset(&creds, 0, sizeof creds);
    krb5_error_code rc = krb5_init_creds_init(t->ctx, who, NULL, NULL, 0, NULL, &icc);
    if (!rc) rc = krb5_init_creds_set_password(t->ctx, icc, password);
    if (!rc) rc = krb5_init_creds_get(t->ctx, icc);
    if (!rc) rc = krb5_init_creds_get_creds(t->ctx, icc, &creds);
    if (icc) krb5_init_creds_free(t->ctx, icc);
    if (rc) return rc;
    times[0] = (int64_t)(uint32_t)creds.times.authtime;
    times[1] = (int64_t)(uint32_t)creds.times.endtime;
    rc = krb5_cc_new_unique(t->ctx, "MEMORY", NULL, &t->cc);
    if (!rc) rc = krb5_cc_initialize(t->ctx, t->cc, who);
    if (!rc) rc = krb5_cc_store_cred(t->ctx, t->cc, &creds);
    krb5_free_cred_contents(t->ctx, &creds);
    return rc;
}

/* A SPNEGO credential over our own cache. gss_krb5_import_cred would give a
 * Kerberos one, with which SPNEGO finds nothing to negotiate. */
static int acquire(ticket *t, char *err, size_t cap) {
    char *name = NULL;
    OM_uint32 maj, min = 0;
    if (krb5_cc_get_full_name(t->ctx, t->cc, &name)) {
        snprintf(err, cap, "krb5_cc_get_full_name failed");
        return -1;
    }
    gss_key_value_element_desc from = {"ccache", name};
    gss_key_value_set_desc store = {1, &from};
    gss_OID_set_desc mechs = {1, (gss_OID)&spnego};
    maj = gss_acquire_cred_from(&min, GSS_C_NO_NAME, GSS_C_INDEFINITE, &mechs, GSS_C_INITIATE,
                                &store, &t->cred, NULL, NULL);
    krb5_free_string(t->ctx, name);
    if (maj == GSS_S_COMPLETE) return 0;
    snprintf(err, cap, "gss_acquire_cred_from: major=0x%x minor=0x%x", maj, min);
    return -1;
}

/* service/host, in the realm that krb5.conf maps the host to. A host-based
 * GSS name would first look the host up in DNS. */
static int import_target(ticket *t, const char *spn) {
    char name[1024];
    char **realms = NULL;
    const char *host = strchr(spn, '/');
    const char *realm = "";
    if (host && !strchr(spn, '@') && krb5_get_host_realm(t->ctx, host + 1, &realms) == 0)
        realm = realms[0] ? realms[0] : "";
    int n = snprintf(name, sizeof name, "%s%s%s", spn, *realm ? "@" : "", realm);
    if (realms) krb5_free_host_realm(t->ctx, realms);
    if (n < 0 || (size_t)n >= sizeof name) return -1;
    if (krb5_parse_name(t->ctx, name, &t->service)) return -1;
    gss_buffer_desc buf = {(size_t)n, name};
    OM_uint32 min;
    return gss_import_name(&min, &buf, (gss_OID)GSS_KRB5_NT_PRINCIPAL_NAME, &t->target) == GSS_S_COMPLETE ? 0 : -1;
}

/* Logs in and returns 0, or the library's error code with a message in err.
 * out receives the handle, and times the start and end of the ticket. */
int32_t proxy_krb_login(const char *principal, const uint8_t *password, size_t password_len,
                        const char *spn, uint64_t *out, int64_t *times, char *err, size_t cap) {
    krb5_principal who = NULL;
    ticket *t = calloc(1, sizeof *t);
    char *secret = malloc(password_len + 1);
    krb5_error_code rc = (t && secret) ? krb5_init_context(&t->ctx) : KRB5_CC_NOMEM;
    if (!rc) {
        memcpy(secret, password, password_len);
        secret[password_len] = 0;
        rc = krb5_parse_name(t->ctx, principal, &who);
        if (!rc) rc = login(t, who, secret, times);
    }
    if (secret) explicit_bzero(secret, password_len + 1);
    free(secret);
    if (rc) {
        krb_error(t ? t->ctx : NULL, rc, "login", err, cap);
    } else if (acquire(t, err, cap) != 0) {
        rc = -1;
    } else if (import_target(t, spn) != 0) {
        snprintf(err, cap, "invalid service principal name");
        rc = -1;
    }
    if (who) krb5_free_principal(t->ctx, who);
    if (rc) {
        proxy_krb_free((uint64_t)(uintptr_t)t);
        return rc;
    }
    *out = (uint64_t)(uintptr_t)t;
    return 0;
}

/* Steps over one DER header with this tag. Returns the length of what it holds,
 * or -1 when it does not fit into the bytes up to end. */
static long der_enter(const uint8_t **at, const uint8_t *end, uint8_t tag) {
    const uint8_t *p = *at;
    if (end - p < 2 || *p++ != tag) return -1;
    size_t len = *p++;
    if (len > 0x80) {
        size_t n = len - 0x80;
        if (n > 2 || (size_t)(end - p) < n) return -1;
        for (len = 0; n > 0; n--) len = len << 8 | *p++;
    } else if (len == 0x80) {
        return -1;
    }
    if ((size_t)(end - p) < len) return -1;
    *at = p;
    return (long)len;
}

/* Puts a DER header for len bytes before p and returns its start. */
static uint8_t *der_wrap(uint8_t *p, uint8_t tag, size_t len) {
    if (len < 0x80) {
        *--p = (uint8_t)len;
    } else {
        size_t n = 0;
        for (size_t rest = len; rest; rest >>= 8, n++) *--p = (uint8_t)rest;
        *--p = (uint8_t)(0x80 | n);
    }
    *--p = tag;
    return p;
}

static const uint8_t spnego_oid[] = "\x06\x06\x2b\x06\x01\x05\x05\x02";
static const uint8_t ap_req_start[] = "\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x01\x00";

/* Remembers the service ticket and the list of mechanisms behind a token that
 * GSSAPI made. When anything is not as expected, GSSAPI makes the next token too. */
static void learn(ticket *t, const uint8_t *p, size_t len) {
    const uint8_t *end = p + len;
    const uint8_t *mechs;
    long n;
    if (der_enter(&p, end, 0x60) < 0 || (size_t)(end - p) < sizeof spnego_oid - 1 ||
        memcmp(p, spnego_oid, sizeof spnego_oid - 1) != 0)
        return;
    p += sizeof spnego_oid - 1;
    if (der_enter(&p, end, 0xa0) < 0 || der_enter(&p, end, 0x30) < 0) return;
    mechs = p;
    if ((n = der_enter(&p, end, 0xa0)) < 0) return;
    p += n;
    size_t mechs_len = (size_t)(p - mechs);
    if (mechs_len > sizeof t->mechs) return;
    if (der_enter(&p, end, 0xa2) < 0) return;
    n = der_enter(&p, end, 0x04);
    if (n != end - p) return;
    n = der_enter(&p, end, 0x60);
    if (n != end - p) return;
    if ((size_t)(end - p) < sizeof ap_req_start - 1 || memcmp(p, ap_req_start, sizeof ap_req_start - 1) != 0) return;

    krb5_creds want;
    memset(&want, 0, sizeof want);
    if (krb5_cc_get_principal(t->ctx, t->cc, &want.client)) return;
    want.server = t->service;
    if (t->creds) krb5_free_creds(t->ctx, t->creds);
    t->creds = NULL;
    if (krb5_get_credentials(t->ctx, KRB5_GC_CACHED, t->cc, &want, &t->creds)) t->creds = NULL;
    krb5_free_principal(t->ctx, want.client);
    memcpy(t->mechs, mechs, mechs_len);
    t->mechs_len = mechs_len;
}

/* The token that GSSAPI would make next, from the service ticket at hand.
 * gss_init_sec_context sets up the whole library again for each token, which
 * costs more than the token itself. Returns -1 when GSSAPI has to do it. */
static int64_t quick_token(ticket *t, uint8_t *out, size_t out_cap) {
    /* RFC 4121, 4.1.1: 16 bytes for channel bindings, of which there are none,
     * and the flags: confidentiality, integrity and transferable. */
    static char bindings_and_flags[24] = {16, [20] = 0x30, [21] = 0x01};
    krb5_data checksum = {0, sizeof bindings_and_flags, bindings_and_flags};
    krb5_auth_context auth = NULL;
    krb5_data req = {0, 0, NULL};
    krb5_timestamp now;
    int64_t n = -1;
    if (!t->creds || krb5_timeofday(t->ctx, &now)) return -1;
    if ((uint32_t)t->creds->times.endtime <= (uint32_t)now + 60u) return -1;
    if (krb5_auth_con_init(t->ctx, &auth)) return -1;
    if (krb5_auth_con_setflags(t->ctx, auth, KRB5_AUTH_CONTEXT_DO_SEQUENCE) == 0 &&
        krb5_auth_con_set_req_cksumtype(t->ctx, auth, 0x8003) == 0 &&
        krb5_mk_req_extended(t->ctx, &auth, AP_OPTS_USE_SUBKEY, &checksum, t->creds, &req) == 0) {
        size_t len = sizeof ap_req_start - 1 + req.length;
        if (len + t->mechs_len + 64 <= out_cap) {
            uint8_t *end = out + out_cap, *p = end - req.length;
            memcpy(p, req.data, req.length);
            memcpy(p -= sizeof ap_req_start - 1, ap_req_start, sizeof ap_req_start - 1);
            p = der_wrap(p, 0x60, (size_t)(end - p));
            p = der_wrap(p, 0x04, (size_t)(end - p));
            p = der_wrap(p, 0xa2, (size_t)(end - p));
            memcpy(p -= t->mechs_len, t->mechs, t->mechs_len);
            p = der_wrap(p, 0x30, (size_t)(end - p));
            p = der_wrap(p, 0xa0, (size_t)(end - p));
            memcpy(p -= sizeof spnego_oid - 1, spnego_oid, sizeof spnego_oid - 1);
            p = der_wrap(p, 0x60, (size_t)(end - p));
            n = end - p;
            memmove(out, p, (size_t)n);
        }
    }
    krb5_free_data_contents(t->ctx, &req);
    krb5_auth_con_free(t->ctx, auth);
    return n;
}

/* Writes one SPNEGO token and returns its length, or -1 with a message. The
 * first call for a ticket also fetches the service ticket from the KDC. */
int64_t proxy_krb_token(uint64_t handle, uint8_t *out, size_t out_cap, char *err, size_t cap) {
    ticket *t = (ticket *)(uintptr_t)handle;
    gss_ctx_id_t sec = GSS_C_NO_CONTEXT;
    gss_buffer_desc token = GSS_C_EMPTY_BUFFER;
    OM_uint32 min, ignored;
    int64_t n = quick_token(t, out, out_cap);
    if (n > 0) return n;
    OM_uint32 maj = gss_init_sec_context(&min, t->cred, &sec, t->target, (gss_OID)&spnego, 0, 0,
                                         GSS_C_NO_CHANNEL_BINDINGS, GSS_C_NO_BUFFER, NULL, &token, NULL, NULL);
    if (GSS_ERROR(maj) || token.length == 0) {
        gss_buffer_desc text = GSS_C_EMPTY_BUFFER;
        OM_uint32 more = 0;
        gss_display_status(&ignored, min, GSS_C_MECH_CODE, (gss_OID)gss_mech_krb5, &more, &text);
        snprintf(err, cap, "gss_init_sec_context: %.*s", (int)text.length, text.value ? (char *)text.value : "");
        gss_release_buffer(&ignored, &text);
    } else if (token.length > out_cap) {
        snprintf(err, cap, "SPNEGO token of %zu bytes is too large", token.length);
    } else {
        memcpy(out, token.value, token.length);
        n = (int64_t)token.length;
        learn(t, out, token.length);
    }
    gss_release_buffer(&ignored, &token);
    if (sec != GSS_C_NO_CONTEXT) gss_delete_sec_context(&ignored, &sec, GSS_C_NO_BUFFER);
    return n;
}
