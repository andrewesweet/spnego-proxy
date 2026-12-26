/* Thin C shim over MIT libkrb5 and libgssapi_krb5 for the Blood spike.
 * Blood's extern service binds these symbols; everything inside uses the
 * standard MIT APIs with a pthread mutex around shared GSS state.
 */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <krb5.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>

typedef struct {
    krb5_context ctx;
    krb5_ccache cc;
    gss_cred_id_t cred;
    gss_name_t target;
    pthread_mutex_t lock;
    char ccname[256];
} shim_state;

static const gss_OID_desc spnego_oid = {6, (void *)"\x2b\x06\x01\x05\x05\x02"};
static const gss_OID_desc hostbased_oid = {
    10, (void *)"\x2a\x86\x48\x86\xf7\x12\x01\x02\x01\x04"};

static __thread char tl_out[8192];
static __thread char tl_err[512];
static __thread int32_t tl_wrong = 0;

const char *shim_last_error(void) { return tl_err; }
int32_t shim_last_wrong(void) { return tl_wrong; }

static void set_err(const char *msg) {
    snprintf(tl_err, sizeof(tl_err), "%s", msg ? msg : "");
}

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_encode(const unsigned char *in, size_t len, char *out, size_t cap) {
    size_t need = ((len + 2) / 3) * 4 + 1;
    if (need > cap) return -1;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? B64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? B64[v & 63] : '=';
    }
    out[o] = 0;
    return 0;
}

uint64_t shim_login(const char *user, const char *realm, const char *password,
                    const char *host) {
    tl_wrong = 0;
    set_err("");
    krb5_context ctx = NULL;
    krb5_error_code rc = krb5_init_context(&ctx);
    if (rc) {
        snprintf(tl_err, sizeof(tl_err), "krb5_init_context failed (%d)", rc);
        return 0;
    }

    char princ_name[512];
    snprintf(princ_name, sizeof(princ_name), "%s@%s", user, realm);
    krb5_principal princ = NULL;
    rc = krb5_parse_name(ctx, princ_name, &princ);
    if (rc) {
        krb5_get_error_message(ctx, rc);
        set_err("krb5_parse_name failed");
        krb5_free_context(ctx);
        return 0;
    }

    krb5_creds creds;
    memset(&creds, 0, sizeof(creds));
    rc = krb5_get_init_creds_password(ctx, &creds, princ, password, NULL, NULL,
                                      0, NULL, NULL);
    if (rc) {
        const char *msg = krb5_get_error_message(ctx, rc);
        if (msg == NULL) msg = "initial credentials failed";
        int wrong = (rc == KRB5KDC_ERR_PREAUTH_FAILED) ||
                    (strstr(msg, "Preauthentication failed") != NULL);
        tl_wrong = wrong ? 1 : 0;
        set_err(msg);
        krb5_free_error_message(ctx, msg);
        krb5_free_principal(ctx, princ);
        krb5_free_context(ctx);
        return 0;
    }

    krb5_ccache cc = NULL;
    rc = krb5_cc_new_unique(ctx, "FILE", NULL, &cc);
    if (!rc) rc = krb5_cc_initialize(ctx, cc, princ);
    if (!rc) rc = krb5_cc_store_cred(ctx, cc, &creds);
    krb5_free_cred_contents(ctx, &creds);
    krb5_free_principal(ctx, princ);
    if (rc) {
        set_err("could not store TGT in temporary FILE ccache");
        if (cc) krb5_cc_close(ctx, cc);
        krb5_free_context(ctx);
        return 0;
    }

    shim_state *st = calloc(1, sizeof(*st));
    if (!st) {
        set_err("out of memory");
        krb5_cc_close(ctx, cc);
        krb5_free_context(ctx);
        return 0;
    }
    pthread_mutex_init(&st->lock, NULL);
    st->ctx = ctx;
    st->cc = cc;
    snprintf(st->ccname, sizeof(st->ccname), "%s",
             krb5_cc_get_name(ctx, cc));
    char ccenv[300];
    snprintf(ccenv, sizeof(ccenv), "%s%s",
             strncmp(st->ccname, "FILE:", 5) == 0 ? "" : "FILE:",
             st->ccname);
    setenv("KRB5CCNAME", ccenv, 1);

    OM_uint32 min;
    gss_krb5_ccache_name(&min, ccenv, NULL);
    OM_uint32 maj = gss_acquire_cred(&min, GSS_C_NO_NAME, GSS_C_INDEFINITE,
                                     GSS_C_NO_OID_SET, GSS_C_INITIATE,
                                     &st->cred, NULL, NULL);
    if (maj != GSS_S_COMPLETE) {
        snprintf(tl_err, sizeof(tl_err),
                 "gss_acquire_cred failed major=0x%x minor=0x%x", maj, min);
        pthread_mutex_destroy(&st->lock);
        krb5_cc_close(ctx, cc);
        krb5_free_context(ctx);
        free(st);
        return 0;
    }

    char target_str[300];
    snprintf(target_str, sizeof(target_str), "HTTP@%s", host);
    gss_buffer_desc nb = {strlen(target_str), target_str};
    maj = gss_import_name(&min, &nb, (gss_OID)&hostbased_oid, &st->target);
    if (maj != GSS_S_COMPLETE) {
        snprintf(tl_err, sizeof(tl_err),
                 "gss_import_name failed major=0x%x minor=0x%x", maj, min);
        gss_release_cred(&min, &st->cred);
        pthread_mutex_destroy(&st->lock);
        krb5_cc_close(ctx, cc);
        krb5_free_context(ctx);
        free(st);
        return 0;
    }
    return (uint64_t)(uintptr_t)st;
}

const char *shim_token(uint64_t handle) {
    shim_state *st = (shim_state *)(uintptr_t)handle;
    set_err("");
    if (!st) {
        set_err("null handle");
        return "";
    }
    pthread_mutex_lock(&st->lock);
    OM_uint32 min, maj;
    gss_ctx_id_t gctx = GSS_C_NO_CONTEXT;
    gss_buffer_desc out = GSS_C_EMPTY_BUFFER;
    OM_uint32 flags = 0, time_rec = 0;
    gss_OID mech = GSS_C_NO_OID;
    maj = gss_init_sec_context(&min, st->cred, &gctx, st->target,
                               (gss_OID)&spnego_oid, GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG,
                               0, GSS_C_NO_CHANNEL_BINDINGS, GSS_C_NO_BUFFER,
                               &mech, &out, &flags, &time_rec);
    int ok = (maj == GSS_S_COMPLETE || maj == GSS_S_CONTINUE_NEEDED) &&
             out.length > 0;
    if (ok) {
        if (b64_encode(out.value, out.length, tl_out, sizeof(tl_out)) != 0) {
            set_err("token too large for base64 buffer");
            tl_out[0] = 0;
        }
    } else {
        snprintf(tl_err, sizeof(tl_err),
                 "gss_init_sec_context failed major=0x%x minor=0x%x", maj, min);
        tl_out[0] = 0;
    }
    if (out.value) gss_release_buffer(&min, &out);
    if (gctx != GSS_C_NO_CONTEXT)
        gss_delete_sec_context(&min, &gctx, GSS_C_NO_BUFFER);
    pthread_mutex_unlock(&st->lock);
    return tl_out;
}

void shim_close(uint64_t handle) {
    shim_state *st = (shim_state *)(uintptr_t)handle;
    if (!st) return;
    OM_uint32 min;
    pthread_mutex_lock(&st->lock);
    if (st->target) gss_release_name(&min, &st->target);
    if (st->cred) gss_release_cred(&min, &st->cred);
    if (st->cc) krb5_cc_destroy(st->ctx, st->cc);
    if (st->ctx) krb5_free_context(st->ctx);
    pthread_mutex_unlock(&st->lock);
    pthread_mutex_destroy(&st->lock);
    free(st);
}

struct stress_arg {
    uint64_t handle;
    int32_t per;
    int32_t fail;
};

static void *stress_worker(void *p) {
    struct stress_arg *a = (struct stress_arg *)p;
    for (int32_t i = 0; i < a->per; i++) {
        const char *t = shim_token(a->handle);
        if (strlen(t) < 100) a->fail++;
    }
    return NULL;
}

int32_t shim_thread_stress(uint64_t handle, int32_t threads, int32_t per) {
    if (threads < 1) threads = 1;
    if (threads > 32) threads = 32;
    pthread_t tids[32];
    struct stress_arg args[32];
    int32_t failures = 0;
    for (int32_t i = 0; i < threads; i++) {
        args[i].handle = handle;
        args[i].per = per;
        args[i].fail = 0;
        if (pthread_create(&tids[i], NULL, stress_worker, &args[i]) != 0) {
            args[i].fail = per;
        }
    }
    for (int32_t i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
        failures += args[i].fail;
    }
    return failures;
}
