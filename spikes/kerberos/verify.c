/* verify.c — accept a base64 SPNEGO Negotiate token using MIT GSSAPI and a
 * keytab in KRB5_KTNAME, then print the authenticated client principal.
 *
 * Build: gcc -O2 -Wall -o verify verify.c -lgssapi_krb5 -lkrb5
 * Usage: KRB5_CONFIG=... KRB5_KTNAME=... ./verify <base64-token>
 * Exit 0 on GSS_S_COMPLETE, 1 otherwise. Prints one line:
 *   OK client=alice@TEST.LOCAL mech=1.3.6.1.5.5.2 size=<decoded bytes>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>

static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static unsigned char *b64decode(const char *s, size_t n, size_t *outlen) {
    unsigned char *out = malloc(n + 1);
    if (!out) return NULL;
    size_t o = 0;
    int acc = 0, bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b64val((unsigned char)s[i]);
        if (v < 0) continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }
    *outlen = o;
    return out;
}

static void print_status(const char *what, OM_uint32 maj, OM_uint32 min) {
    OM_uint32 smaj, smin;
    gss_buffer_desc buf = GSS_C_EMPTY_BUFFER;
    OM_uint32 ctx = 0;
    fprintf(stderr, "%s: major=0x%x minor=0x%x", what, (unsigned)maj, (unsigned)min);
    do {
        smaj = gss_display_status(&smin, maj, GSS_C_GSS_CODE, GSS_C_NO_OID, &ctx, &buf);
        if (GSS_ERROR(smaj)) break;
        fprintf(stderr, " '%s'", (char *)buf.value);
        gss_release_buffer(&smin, &buf);
    } while (ctx != 0);
    ctx = 0;
    do {
        smaj = gss_display_status(&smin, min, GSS_C_MECH_CODE, GSS_C_NO_OID, &ctx, &buf);
        if (GSS_ERROR(smaj)) break;
        fprintf(stderr, " '%s'", (char *)buf.value);
        gss_release_buffer(&smin, &buf);
    } while (ctx != 0);
    fprintf(stderr, "\n");
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <base64-token>\n", argv[0]);
        return 2;
    }
    const char *tok = argv[1];
    if (strncmp(tok, "Negotiate ", 10) == 0) tok += 10;
    size_t rawlen = 0;
    unsigned char *raw = b64decode(tok, strlen(tok), &rawlen);
    if (!raw || rawlen == 0) {
        fprintf(stderr, "bad base64\n");
        return 2;
    }

    OM_uint32 maj, min;
    gss_cred_id_t cred = GSS_C_NO_CREDENTIAL;
    gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
    gss_name_t src = GSS_C_NO_NAME;
    gss_OID mech = GSS_C_NO_OID;
    gss_buffer_desc in = { .length = rawlen, .value = raw };
    gss_buffer_desc out = GSS_C_EMPTY_BUFFER;
    OM_uint32 flags = 0, time_rec = 0;

    maj = gss_acquire_cred(&min, GSS_C_NO_NAME, GSS_C_INDEFINITE,
                           GSS_C_NO_OID_SET, GSS_C_ACCEPT, &cred, NULL, NULL);
    if (GSS_ERROR(maj)) {
        print_status("gss_acquire_cred", maj, min);
        return 1;
    }

    maj = gss_accept_sec_context(&min, &ctx, cred, &in, GSS_C_NO_CHANNEL_BINDINGS,
                                 &src, &mech, &out, &flags, &time_rec, NULL);
    if (out.length) gss_release_buffer(&min, &out);
    if (GSS_ERROR(maj) || maj != GSS_S_COMPLETE) {
        print_status("gss_accept_sec_context", maj, min);
        return 1;
    }

    gss_buffer_desc name = GSS_C_EMPTY_BUFFER;
    gss_buffer_desc oidstr = GSS_C_EMPTY_BUFFER;
    maj = gss_display_name(&min, src, &name, NULL);
    if (GSS_ERROR(maj)) {
        print_status("gss_display_name", maj, min);
        return 1;
    }
    gss_oid_to_str(&min, mech, &oidstr);
    printf("OK client=%.*s mech=%.*s size=%zu\n",
           (int)name.length, (char *)name.value,
           (int)oidstr.length, (char *)oidstr.value, rawlen);
    gss_release_buffer(&min, &name);
    gss_release_buffer(&min, &oidstr);
    gss_release_name(&min, &src);
    gss_delete_sec_context(&min, &ctx, GSS_C_NO_BUFFER);
    gss_release_cred(&min, &cred);
    free(raw);
    return 0;
}
