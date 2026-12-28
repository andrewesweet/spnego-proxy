/* MIT owns the protocol, credentials and authenticators. Blood owns admission
 * and the password policy. A step stops between challenge and proof so that
 * Blood can re-read the file. Each output packet is sent once, over TCP. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <pthread.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <resolv.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <krb5.h>
#include <profile.h>
#ifdef __linux__
#include <dlfcn.h>
#include <openssl/evp.h>
#endif

typedef struct {
    struct srv_list *discovered;
    krb5_context ctx;
    krb5_ccache cc;
    krb5_principal who;
    krb5_init_creds_context login;
    krb5_get_init_creds_opt *opts;
    int proving;
    krb5_data reply;
    krb5_creds *creds;
    /* How much space a token for this ticket needs at most. */
    size_t room;
    /* What stays the same in every AP-REQ for this ticket, or NULL. */
    struct pattern *pattern;
} ticket;

/* A piece of a message in DER, and room to parse or repeat it. */
typedef struct {
    const uint8_t *at;
    size_t len;
} piece;

/* The first AP-REQ for a ticket comes from the library, and all later ones
 * repeat its bytes. Only the time, the subkey, the sequence number and the
 * encryption change. */
struct pattern {
    krb5_key key;
    /* Up to the ticket, and the encryption type behind it. */
    piece request, etype;
    /* Up to the checksum, and the subkey, whose last bytes are the key. */
    piece who, subkey;
    size_t key_len;
    uint8_t bytes[];
};

#ifdef __linux__
#define AES_ROUNDS 4096

typedef krb5_error_code key_maker(krb5_context, krb5_enctype, const krb5_data *, const krb5_data *,
                                  const krb5_data *, krb5_keyblock *);

/* The string-to-key function of RFC 3962 with OpenSSL, whose SHA-1 uses the
 * instructions that the CPU has for it. Answers whether `key` is complete. */
static int aes_key(const krb5_data *text, const krb5_data *salt, int rounds, uint8_t *key, int len) {
    /* "kerberos", folded to 16 bytes. */
    static const uint8_t name[16] = "\x6b\x65\x72\x62\x65\x72\x6f\x73\x7b\x9b\x5b\x2b\x93\x13\x2b\x93";
    uint8_t base[32];
    int n = 0;
    EVP_CIPHER_CTX *aes = EVP_CIPHER_CTX_new();
    int ok = aes && text->length <= INT32_MAX && salt->length <= INT32_MAX
        && PKCS5_PBKDF2_HMAC(text->data, (int)text->length, (const uint8_t *)salt->data, (int)salt->length,
                             rounds, EVP_sha1(), len, base) == 1
        && EVP_EncryptInit_ex(aes, len == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb(), NULL, base, NULL) == 1
        && EVP_CIPHER_CTX_set_padding(aes, 0) == 1;
    /* Each block of the key is the encryption of the one before it. */
    for (int at = 0; ok && at < len; at += 16)
        ok = EVP_EncryptUpdate(aes, key + at, &n, at ? key + at - 16 : name, 16) == 1 && n == 16;
    EVP_CIPHER_CTX_free(aes);
    explicit_bzero(base, sizeof base);
    return ok;
}

/* This takes the place of the function in libk5crypto when libkrb5 calls it, so
 * type, salt and parameters are what the library made of the KDC's answer. Only
 * the usual case is handled here: AES with SHA-1 and 4096 rounds. Everything
 * else, and every failure, is for the library. */
krb5_error_code krb5_c_string_to_key_with_params(krb5_context ctx, krb5_enctype type, const krb5_data *text,
                                                 const krb5_data *salt, const krb5_data *params, krb5_keyblock *out) {
    int len = type == ENCTYPE_AES128_CTS_HMAC_SHA1_96 ? 16 : type == ENCTYPE_AES256_CTS_HMAC_SHA1_96 ? 32 : 0;
    uint32_t rounds = htonl(AES_ROUNDS);
    int usual = !params || (params->length == sizeof rounds && !memcmp(params->data, &rounds, sizeof rounds));
    if (len && usual && text && text->length && salt && salt->length) {
        uint8_t *key = malloc((size_t)len);
        if (key && aes_key(text, salt, AES_ROUNDS, key, len)) {
            *out = (krb5_keyblock){KV5M_KEYBLOCK, type, (unsigned)len, key};
            return 0;
        }
        if (key) explicit_bzero(key, (size_t)len);
        free(key);
    }
    key_maker *library = (key_maker *)dlsym(RTLD_NEXT, "krb5_c_string_to_key_with_params");
    return library ? library(ctx, type, text, salt, params, out) : KRB5_CRYPTO_INTERNAL;
}

/* OpenSSL finds its algorithms at their first use, which takes a while. The
 * wait for the first answer of the KDC is a good time for it. */
static void warm_up(void) {
    uint8_t key[32];
    krb5_data any = {KV5M_DATA, 1, "x"};
    aes_key(&any, &any, 1, key, sizeof key);
}

/* For the tests: whether both functions agree on a key or on an error. */
int32_t proxy_krb_same_key(int32_t type, const uint8_t *text, size_t text_len, const uint8_t *salt, size_t salt_len,
                           const uint8_t *params, size_t params_len) {
    key_maker *library = (key_maker *)dlsym(RTLD_NEXT, "krb5_c_string_to_key_with_params");
    krb5_context ctx = NULL;
    krb5_keyblock a = {0}, b = {0};
    krb5_data t = {KV5M_DATA, (unsigned)text_len, (char *)text}, s = {KV5M_DATA, (unsigned)salt_len, (char *)salt};
    krb5_data p = {KV5M_DATA, (unsigned)params_len, (char *)params};
    if (!library || library == krb5_c_string_to_key_with_params || krb5_init_context(&ctx)) return -1;
    int ours = krb5_c_string_to_key_with_params(ctx, type, &t, &s, params_len ? &p : NULL, &a);
    int theirs = library(ctx, type, &t, &s, params_len ? &p : NULL, &b);
    int same = ours == theirs && a.enctype == b.enctype && a.length == b.length
        && (!a.length || !memcmp(a.contents, b.contents, a.length));
    krb5_free_keyblock_contents(ctx, &a);
    krb5_free_keyblock_contents(ctx, &b);
    krb5_free_context(ctx);
    return same ? 1 + (ours == 0) : 0;
}
#else
static void warm_up(void) {}
#endif

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

/* Nonblocking throughout. Each poll uses the same absolute deadline. */
static int transfer(int fd, int writing, void *data, size_t n, uint64_t until) {
    struct pollfd p = {fd, writing ? POLLOUT : POLLIN, 0};
    while (n) {
        uint64_t now = now_ns();
        if (now >= until) return -1;
        int ready = poll(&p, 1, (int)((until - now + 999999) / 1000000));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || now_ns() >= until) return -1;
        ssize_t k = writing ? send(fd, data, n, MSG_NOSIGNAL) : recv(fd, data, n, 0);
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (k <= 0) return -1;
        data = (char *)data + k;
        n -= (size_t)k;
    }
    return 0;
}

/* A stalled resolver cannot own the attempt. It holds only a copy of
 * the address, never tickets or passwords. The last party frees it. */
struct lookup {
    char host[1025], port[6];
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int done;
    struct addrinfo *result;
};

static void drop_lookup(struct lookup *q) {
    pthread_mutex_destroy(&q->lock);
    pthread_cond_destroy(&q->changed);
    free(q);
}

static void *resolve_kdc(void *arg) {
    struct lookup *q = arg;
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV};
    struct addrinfo *result = NULL;
    if (getaddrinfo(q->host, q->port, &hints, &result)) result = NULL;
    pthread_mutex_lock(&q->lock);
    if (q->done) {
        pthread_mutex_unlock(&q->lock);
        if (result) freeaddrinfo(result);
        drop_lookup(q);
    } else {
        q->result = result;
        q->done = 1;
        pthread_cond_signal(&q->changed);
        pthread_mutex_unlock(&q->lock);
    }
    return NULL;
}

static struct addrinfo *resolve_until(const char *host, const char *port, uint64_t until) {
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV | AI_NUMERICHOST};
    struct addrinfo *result = NULL;
    if (!getaddrinfo(host, port, &hints, &result)) return result;
    struct lookup *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    strcpy(q->host, host);
    strcpy(q->port, port);
    if (pthread_mutex_init(&q->lock, NULL)) { free(q); return NULL; }
    if (pthread_cond_init(&q->changed, NULL)) {
        pthread_mutex_destroy(&q->lock);
        free(q);
        return NULL;
    }
    pthread_t worker;
    if (pthread_create(&worker, NULL, resolve_kdc, q)) { drop_lookup(q); return NULL; }
    pthread_detach(worker);
    struct timespec limit = {until / 1000000000, until % 1000000000};
    pthread_mutex_lock(&q->lock);
    while (!q->done && !pthread_cond_clockwait(&q->changed, &q->lock, CLOCK_MONOTONIC, &limit)) {}
    int finished = q->done;
    result = q->result;
    q->done = 1;
    pthread_mutex_unlock(&q->lock);
    if (finished) drop_lookup(q);
    return result;
}

static uint64_t share(uint64_t until, size_t remaining) {
    uint64_t now = now_ns();
    return now < until ? now + (until - now) / remaining : until;
}

static int contact(const char *entry, uint64_t until) {
    char host[1025], port[6] = "88";
    if (!strncmp(entry, "tcp/", 4)) entry += 4;
    const char *end = strrchr(entry, ':');
    if (*entry == '[') {
        end = strchr(++entry, ']');
        if (!end) return -1;
    } else if (!end || strchr(entry, ':') != end) end = entry + strlen(entry);
    if (end == entry || end - entry >= (ptrdiff_t)sizeof host) return -1;
    memcpy(host, entry, end - entry);
    host[end - entry] = 0;
    if (*end == ']') end++;
    if (*end) {
        if (*end != ':' || strlen(++end) >= sizeof port) return -1;
        strcpy(port, end);
    }
    struct addrinfo *addrs = resolve_until(host, port, until);
    if (!addrs) return -1;
    size_t left = 0;
    for (struct addrinfo *a = addrs; a; a = a->ai_next) left++;
    int fd = -1;
    for (struct addrinfo *a = addrs; a && now_ns() < until; a = a->ai_next) {
        uint64_t due = share(until, left--);
        fd = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) continue;
        if (!connect(fd, a->ai_addr, a->ai_addrlen)) break;
        if (errno == EINPROGRESS) {
            struct pollfd p = {fd, POLLOUT, 0};
            int err = 0;
            socklen_t len = sizeof err;
            uint64_t now = now_ns();
            if (now < due && poll(&p, 1, (int)((due - now + 999999) / 1000000)) > 0 &&
                !getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) && !err) break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(addrs);
    return fd;
}

static pthread_once_t warm = PTHREAD_ONCE_INIT;

static int exchange(ticket *t, int fd, krb5_data *packet, uint64_t until, int64_t *sent) {
    uint32_t len = htonl(packet->length);
    int rc = KRB5_KDC_UNREACH;
    if (transfer(fd, 1, &len, 4, until) ||
        transfer(fd, 1, packet->data, packet->length, until)) goto done;
    if (sent) *sent = 1;
    if (!t->proving) pthread_once(&warm, warm_up);
    if (transfer(fd, 0, &len, 4, until)) goto done;
    len = ntohl(len);
    if (!len || len > 16 * 1024 * 1024) goto done;
    t->reply.data = malloc(len);
    if (!t->reply.data) goto done;
    t->reply.length = len;
    if (!transfer(fd, 0, t->reply.data, len, until) && now_ns() < until) rc = 0;
done:
    close(fd);
    if (rc) {
        krb5_free_data_contents(t->ctx, &t->reply);
        t->reply = (krb5_data){0};
    }
    return rc;
}

/* One SRV order per realm during an attempt. The proof follows the
 * challenge to the same KDC, even if the first server was unreachable. */
struct srv {
    unsigned priority, weight;
    char entry[NS_MAXCDNAME + 8];
};

struct srv_list {
    char realm[NS_MAXCDNAME];
    size_t count, first;
    struct srv records[];
};

static int compare_srv(const void *a, const void *b) {
    const struct srv *x = a, *y = b;
    if (x->priority != y->priority) return (int)x->priority - (int)y->priority;
    return (x->weight != 0) - (y->weight != 0);
}

/* RFC 2782: zero weights first, inclusive draw, remove the winner.
 * The 16-bit DNS packet length bounds both the count and the weight sum. */
static void order_srv(struct srv_list *list) {
    struct srv *v = list->records;
    qsort(v, list->count, sizeof *v, compare_srv);
    for (size_t i = 0; i < list->count; i++) {
        size_t end = i;
        uint32_t sum = 0;
        while (end < list->count && v[end].priority == v[i].priority)
            sum += v[end++].weight;
        if (end == i + 1) continue;
        size_t k = i;
        uint32_t draw = arc4random_uniform(sum + 1);
        while (draw > v[k].weight) draw -= v[k++].weight;
        struct srv chosen = v[k];
        memmove(v + i + 1, v + i, (k - i) * sizeof *v);
        v[i] = chosen;
    }
}

static struct srv_list *parse_srv(const char *owner, const unsigned char *data, int len) {
    ns_msg msg;
    if (len < NS_HFIXEDSZ || len > NS_MAXMSG || ns_initparse(data, len, &msg) ||
        !ns_msg_getflag(msg, ns_f_qr) || ns_msg_getflag(msg, ns_f_tc) ||
        ns_msg_getflag(msg, ns_f_rcode) != ns_r_noerror) return NULL;
    size_t count = ns_msg_count(msg, ns_s_an);
    if (!count || count > (size_t)len / NS_RRFIXEDSZ) return NULL;
    struct srv_list *list = calloc(1, sizeof *list + count * sizeof(struct srv));
    if (!list) return NULL;
    for (size_t i = 0; i < count; i++) {
        ns_rr rr;
        if (ns_parserr(&msg, ns_s_an, i, &rr)) goto failed;
        if (ns_rr_type(rr) != ns_t_srv || ns_rr_class(rr) != ns_c_in ||
            strcasecmp(ns_rr_name(rr), owner)) continue;
        const unsigned char *p = ns_rr_rdata(rr);
        int n = ns_rr_rdlen(rr);
        char host[NS_MAXCDNAME];
        if (n < 7 || ns_name_uncompress(data, p + n, p + 6, host, sizeof host) != n - 6 ||
            !strcmp(host, ".") || !*host || !res_hnok(host)) goto failed;
        uint16_t port = ns_get16(p + 4);
        if (!port) goto failed;
        struct srv *record = &list->records[list->count++];
        record->priority = ns_get16(p);
        record->weight = ns_get16(p + 2);
        /* An absolute target must not acquire a resolver search suffix. */
        snprintf(record->entry, sizeof record->entry, "%s.:%u", host, port);
    }
    if (list->count) {
        order_srv(list);
        return list;
    }
failed:
    free(list);
    return NULL;
}

struct srv_query {
    char owner[NS_MAXCDNAME];
    uint64_t until;
    int len;
    unsigned char data[NS_MAXMSG];
};

static void close_resolver(void *state) { res_nclose(state); }

static void *query_srv(void *arg) {
    struct srv_query *q = arg;
    struct __res_state state = {0};
    if (res_ninit(&state)) return NULL;
    pthread_cleanup_push(close_resolver, &state);
    if (now_ns() < q->until)
        q->len = res_nquery(&state, q->owner, ns_c_in, ns_t_srv, q->data, sizeof q->data);
    pthread_cleanup_pop(1);
    return NULL;
}

static struct srv_list *discover(const char *realm, uint64_t until) {
    if (now_ns() >= until) return NULL;
    struct srv_query *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    struct srv_list *list = NULL;
    q->until = until;
    int n = snprintf(q->owner, sizeof q->owner, "_kerberos._tcp.%s", realm);
    if (n <= 0 || (size_t)n >= sizeof q->owner) goto done;
    if (q->owner[n-1] == '.') q->owner[n-1] = 0;
    pthread_t resolver;
    if (pthread_create(&resolver, NULL, query_srv, q)) goto done;
    struct timespec limit = {until / 1000000000, until % 1000000000};
    if (pthread_clockjoin_np(resolver, NULL, CLOCK_MONOTONIC, &limit)) {
        pthread_cancel(resolver);
        pthread_join(resolver, NULL);
    } else if (now_ns() < until) {
        list = parse_srv(q->owner, q->data, q->len);
        if (list) strcpy(list->realm, realm);
    }
done:
    free(q);
    return list;
}

static int send_packet(ticket *t, krb5_data *realm, krb5_data *packet,
                       uint64_t until, int64_t *sent, int login_proof) {
    profile_t profile;
    int rc = KRB5_KDC_UNREACH;
    if (krb5_get_profile(t->ctx, &profile)) return KRB5_REALM_UNKNOWN;
    char *name = strndup(realm->data, realm->length);
    const char *path[] = {"realms", name, "kdc", NULL};
    char **values = NULL;
    size_t n = 0, first = 0;
    if (!name || strlen(name) != realm->length) goto done;
    long status = profile_get_values(profile, path, &values);
    if (!status) {
        while (values[n]) n++;
    } else if (status == PROF_NO_RELATION || status == PROF_NO_SECTION) {
        int enabled;
        if (profile_get_boolean(profile, "libdefaults", "dns_lookup_kdc", NULL, 1, &enabled)
            || !enabled) goto done;
        if (!t->discovered || strcmp(name, t->discovered->realm)) {
            free(t->discovered);
            t->discovered = discover(name, until);
        }
        if (!t->discovered) goto done;
        first = t->discovered->first;
        n = t->discovered->count;
    }
    for (size_t i = first; i < n && now_ns() < until; i++) {
        uint64_t due = share(until, n - i);
        int fd = contact(values ? values[i] : t->discovered->records[i].entry, due);
        if (fd < 0) continue;
        rc = exchange(t, fd, packet, login_proof ? until : due, sent);
        if (!rc && !values) t->discovered->first = i;
        /* Never fail over with a password proof already sent. */
        if (!rc || (login_proof && *sent)) break;
    }
done:
    if (values) profile_free_list(values);
    free(name);
    profile_release(profile);
    return rc;
}

static void krb_error(krb5_context ctx, krb5_error_code rc, const char *what, char *err, size_t cap) {
    const char *msg = ctx ? krb5_get_error_message(ctx, rc) : NULL;
    snprintf(err, cap, "%s: %s", what, msg ? msg : "unknown error");
    if (msg) krb5_free_error_message(ctx, msg);
}

/* Points MIT Kerberos at the operator's krb5.conf and checks that it loads.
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
    if (!t) return 0;
    free(t->discovered);
    if (t->login) krb5_init_creds_free(t->ctx, t->login);
    if (t->opts) krb5_get_init_creds_opt_free(t->ctx, t->opts);
    if (t->reply.data) krb5_free_data_contents(t->ctx, &t->reply);
    if (t->pattern) krb5_k_free_key(t->ctx, t->pattern->key);
    free(t->pattern);
    if (t->creds) krb5_free_creds(t->ctx, t->creds);
    if (t->who) krb5_free_principal(t->ctx, t->who);
    int rc = t->cc ? krb5_cc_destroy(t->ctx, t->cc) : 0;
    if (t->ctx) krb5_free_context(t->ctx);
    free(t);
    return rc;
}

/* Keep KDC errors intact even if MIT would otherwise try another mechanism
 * or turn a refused TGT into a generic cache failure. */
static int reply_error(ticket *t) {
    krb5_error *e = NULL;
    if (krb5_rd_error(t->ctx, &t->reply, &e)) return 0;
    int rc = ERROR_TABLE_BASE_krb5 + (int)e->error;
    krb5_free_error(t->ctx, e);
    return rc;
}

static int step(ticket *t, krb5_tkt_creds_context service, uint64_t until, int64_t *proof, int *more) {
    krb5_data out = {0}, realm = {0};
    unsigned int flags = 0;
    int rc;
    if (service) rc = krb5_tkt_creds_step(t->ctx, service, &t->reply, &out, &realm, &flags);
    else rc = krb5_init_creds_step(t->ctx, t->login, &t->reply, &out, &realm, &flags);
    krb5_free_data_contents(t->ctx, &t->reply);
    t->reply = (krb5_data){0};
    *more = flags != 0;
    if (!rc && *more) {
        rc = send_packet(t, &realm, &out, until, proof, proof && t->proving);
    }
    krb5_free_data_contents(t->ctx, &out);
    krb5_free_data_contents(t->ctx, &realm);
    return rc;
}

int32_t proxy_krb_begin(const char *principal, uint64_t budget, uint64_t *out, char *err, size_t cap) {
    uint64_t until = now_ns() + budget;
    ticket *t = calloc(1, sizeof *t);
    int more = 0;
    int rc = t ? krb5_init_context(&t->ctx) : KRB5_CC_NOMEM;
    if (!rc) rc = krb5_parse_name(t->ctx, principal, &t->who);
    if (!rc) rc = krb5_get_init_creds_opt_alloc(t->ctx, &t->opts);
    if (!rc) krb5_get_init_creds_opt_set_renew_life(t->opts, 0);
    if (!rc) rc = krb5_init_creds_init(t->ctx, t->who, NULL, NULL, 0, t->opts, &t->login);
    /* On failure return whether the AS request crossed the wire. A
     * dropped answer after a doubtful TGT still counts as a login. */
    int64_t sent = 0;
    if (!rc) rc = step(t, NULL, until, &sent, &more);
    if (!rc) {
        rc = reply_error(t);
        if (rc == KRB5KDC_ERR_PREAUTH_REQUIRED) rc = 0;
    }
    if (rc) {
        *out = sent;
        krb_error(t ? t->ctx : NULL, rc, "login", err, cap);
        proxy_krb_free((uintptr_t)t);
    } else *out = (uintptr_t)t;
    return rc;
}

/* MIT can synchronise the exchange context to the KDC. Compare each grant
 * with a context that has never spoken to the KDC, before caching it. */
static int check_start(krb5_context local, const krb5_creds *c) {
    return krb5_check_clockskew(local, c->times.starttime ? c->times.starttime : c->times.authtime);
}

int32_t proxy_krb_login(uint64_t handle, const uint8_t *password, size_t length,
                        uint64_t budget, int64_t *times, char *err, size_t cap) {
    uint64_t until = now_ns() + budget;
    ticket *t = (ticket *)(uintptr_t)handle;
    char *secret = strndup((const char *)password, length);
    if (!secret) return KRB5_CC_NOMEM;
    t->proving = 1;
    int rc = krb5_init_creds_set_password(t->ctx, t->login, secret);
    explicit_bzero(secret, length);
    free(secret);
    int more = 1;
    while (!rc && more) {
        rc = step(t, NULL, until, &times[2], &more);
        if (!rc && more) {
            rc = reply_error(t);
            /* A further round of the same pre-authentication method is
             * one proof. Never restart it on rejection or new hints. */
            if (rc == KRB5KDC_ERR_MORE_PREAUTH_DATA_REQUIRED) rc = 0;
        }
    }
    krb5_creds c = {0};
    if (!rc) rc = krb5_init_creds_get_creds(t->ctx, t->login, &c);
    krb5_init_creds_free(t->ctx, t->login);
    t->login = NULL;
    if (!rc) {
        /* A local failure after a verified grant costs no failed proof. */
        if (times[2]) times[2] = 2;
        krb5_context local = NULL;
        rc = krb5_init_context(&local);
        if (!rc) rc = check_start(local, &c);
        if (local) krb5_free_context(local);
    }
    if (!rc) {
        times[0] = (uint32_t)c.times.authtime;
        times[1] = (uint32_t)c.times.endtime;
        rc = krb5_cc_new_unique(t->ctx, "MEMORY", NULL, &t->cc);
        if (!rc) rc = krb5_cc_initialize(t->ctx, t->cc, t->who);
        if (!rc) rc = krb5_cc_store_cred(t->ctx, t->cc, &c);
    }
    krb5_free_cred_contents(t->ctx, &c);
    if (rc) krb_error(t->ctx, rc, "login", err, cap);
    return rc;
}

static int ap_req(ticket *t, krb5_data *req);
static struct pattern *learn(ticket *t, const krb5_data *req);

/* The caller's buffer for a token, and a bound on what goes around the
 * AP-REQ. TOKEN_ROOM is the same in krb5.blood. */
#define TOKEN_ROOM 65536
#define TOKEN_WRAP 96
/* Tokens for one ticket differ by a few bytes: DER shortens the numbers in the
 * authenticator, and a cipher may pad it. */
#define TOKEN_SPREAD 256

/* The cache holds just the TGT. A different context owns the service
 * ticket, so the token task can use it while this task gets another. */
int32_t proxy_krb_service(uint64_t handle, const char *spn, uint64_t budget,
                          uint64_t *out, int64_t *times, char *err, size_t cap) {
    uint64_t until = now_ns() + budget;
    ticket *t = (ticket *)(uintptr_t)handle;
    ticket *s = calloc(1, sizeof *s);
    krb5_tkt_creds_context service = NULL;
    krb5_creds want = {.client = t->who};
    int rc = s ? krb5_init_context(&s->ctx) : KRB5_CC_NOMEM;
    char name[1024], **realms = NULL;
    const char *host = strchr(spn, '/'), *realm = "";
    if (host && !strchr(spn, '@') && !krb5_get_host_realm(t->ctx, host + 1, &realms))
        realm = realms[0] ? realms[0] : "";
    int n = snprintf(name, sizeof name, "%s%s%s", spn, *realm ? "@" : "", realm);
    if (realms) krb5_free_host_realm(t->ctx, realms);
    if (n < 0 || (size_t)n >= sizeof name) rc = KRB5_PARSE_MALFORMED;
    if (!rc) rc = krb5_parse_name(t->ctx, name, &want.server);
    if (!rc) rc = krb5_tkt_creds_init(t->ctx, t->cc, &want, KRB5_GC_NO_STORE, &service);
    int more = 1;
    while (!rc && more) {
        rc = step(t, service, until, NULL, &more);
        if (!rc && more) rc = reply_error(t);
    }
    if (!rc && !(s->creds = calloc(1, sizeof *s->creds))) rc = KRB5_CC_NOMEM;
    if (!rc) rc = krb5_tkt_creds_get_creds(t->ctx, service, s->creds);
    if (!rc) rc = check_start(s->ctx, s->creds);
    /* A grant that makes no token would refuse every request until it
     * ends. The trial stays here and needs no unique time. */
    krb5_data trial = {0};
    if (!rc) rc = ap_req(s, &trial);
    if (!rc && trial.length > TOKEN_ROOM - TOKEN_WRAP) rc = KRB5KRB_ERR_FIELD_TOOLONG;
    if (!rc) {
        s->room = trial.length + TOKEN_WRAP + TOKEN_SPREAD;
        s->pattern = learn(s, &trial);
    }
    if (s) krb5_free_data_contents(s->ctx, &trial);
    free(t->discovered);
    t->discovered = NULL;
    if (service) krb5_tkt_creds_free(t->ctx, service);
    if (want.server) krb5_free_principal(t->ctx, want.server);
    krb5_free_data_contents(t->ctx, &t->reply);
    t->reply = (krb5_data){0};
    if (rc) {
        krb_error(t->ctx, rc, "service ticket", err, cap);
        proxy_krb_free((uintptr_t)s);
    } else {
        times[0] = (uint32_t)s->creds->times.starttime;
        times[1] = (uint32_t)s->creds->times.endtime;
        *out = (uintptr_t)s;
    }
    return rc;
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

/* NegTokenInit offers just the Kerberos mechanism, as in RFC 4178. */
static const uint8_t mechs[] = "\xa0\x0d\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

/* Takes the element with this tag off the front of from. */
static int der_take(piece *from, uint8_t tag, piece *body) {
    const uint8_t *p = from->at;
    size_t left = from->len, len;
    if (left < 2 || p[0] != tag) return -1;
    len = p[1];
    p += 2;
    left -= 2;
    if (len & 0x80) {
        size_t n = len & 0x7f;
        if (!n || n > 3 || n > left) return -1;
        for (len = 0; n; n--, left--) len = len << 8 | *p++;
    }
    if (len > left) return -1;
    *body = (piece){p, len};
    *from = (piece){p + len, left - len};
    return 0;
}

static uint8_t *put(uint8_t *p, piece what) { return memcpy(p - what.len, what.at, what.len); }

/* [tag] INTEGER for a number below 2^31, before p. */
static uint8_t *put_number(uint8_t *p, uint8_t tag, uint32_t value) {
    uint8_t *end = p;
    do *--p = (uint8_t)value; while (value >>= 8);
    if (*p & 0x80) *--p = 0;
    p = der_wrap(p, 0x02, (size_t)(end - p));
    return der_wrap(p, tag, (size_t)(end - p));
}

/* The authenticator, before p. The key fills the end of the subkey. */
static uint8_t *put_authenticator(uint8_t *p, const struct pattern *a, int64_t at,
                                  const uint8_t *key, uint32_t number) {
    uint8_t *end = p;
    time_t sec = (time_t)(at / 1000000);
    struct tm utc;
    char text[32];
    if (!gmtime_r(&sec, &utc) || strftime(text, sizeof text, "%Y%m%d%H%M%SZ", &utc) != 15) return NULL;
    p = put_number(p, 0xa7, number);
    p = put(p, a->subkey);
    memcpy(p + a->subkey.len - a->key_len, key, a->key_len);
    p = put(p, (piece){(const uint8_t *)text, 15});
    p = der_wrap(p, 0x18, 15);
    p = der_wrap(p, 0xa5, 17);
    p = put_number(p, 0xa4, (uint32_t)(at % 1000000));
    p = put(p, a->who);
    p = der_wrap(p, 0x30, (size_t)(end - p));
    return der_wrap(p, 0x62, (size_t)(end - p));
}

/* Puts the rest of the AP-REQ before len bytes of ciphertext at p. */
static uint8_t *put_request(uint8_t *p, const struct pattern *a, size_t len) {
    uint8_t *end = p + len;
    p = der_wrap(p, 0x04, len);
    p = der_wrap(p, 0xa2, (size_t)(end - p));
    p = put(p, a->etype);
    p = der_wrap(p, 0x30, (size_t)(end - p));
    p = der_wrap(p, 0xa4, (size_t)(end - p));
    p = put(p, a->request);
    p = der_wrap(p, 0x30, (size_t)(end - p));
    return der_wrap(p, 0x6e, (size_t)(end - p));
}

/* Finds the parts that stay in an AP-REQ of the library. It then puts the same
 * message together from them. If that is not the same to the last byte, there
 * is no pattern, and the library makes every token for this ticket. */
static struct pattern *learn(ticket *t, const krb5_data *req) {
    piece all = {(const uint8_t *)req->data, req->length}, rest, body, inner, cipher, etype;
    if (der_take(&all, 0x6e, &rest) || all.len || der_take(&rest, 0x30, &body) || rest.len) return NULL;
    piece request = body;
    for (uint8_t tag = 0xa0; tag <= 0xa3; tag++) if (der_take(&body, tag, &inner)) return NULL;
    request.len -= body.len;
    if (der_take(&body, 0xa4, &rest) || body.len || der_take(&rest, 0x30, &inner) || rest.len) return NULL;
    etype = inner;
    if (der_take(&inner, 0xa0, &body)) return NULL;
    etype.len -= inner.len;
    if (der_take(&inner, 0xa2, &rest) || inner.len || der_take(&rest, 0x04, &cipher) || rest.len) return NULL;

    /* The pattern keeps the plain authenticator behind the request. */
    struct pattern *a = calloc(1, sizeof *a + req->length + cipher.len);
    uint8_t *again = malloc(req->length + cipher.len + TOKEN_SPREAD);
    int good = 0;
    if (!a || !again) goto done;
    memcpy(a->bytes, req->data, req->length);
    a->request = (piece){a->bytes + (request.at - (const uint8_t *)req->data), request.len};
    a->etype = (piece){a->bytes + (etype.at - (const uint8_t *)req->data), etype.len};
    krb5_data plain = {.length = (unsigned)cipher.len, .data = (char *)a->bytes + req->length};
    krb5_enc_data sealed = {.enctype = t->creds->keyblock.enctype,
                            .ciphertext = {.length = (unsigned)cipher.len, .data = (char *)cipher.at}};
    if (krb5_k_create_key(t->ctx, &t->creds->keyblock, &a->key) ||
        krb5_k_decrypt(t->ctx, a->key, KRB5_KEYUSAGE_AP_REQ_AUTH, NULL, &sealed, &plain)) goto done;
    piece text = {(const uint8_t *)plain.data, plain.length};
    if (der_take(&text, 0x62, &rest) || der_take(&rest, 0x30, &body) || rest.len) goto done;
    size_t plain_len = (size_t)(text.at - (const uint8_t *)plain.data);
    a->who = body;
    for (uint8_t tag = 0xa0; tag <= 0xa3; tag++) if (der_take(&body, tag, &inner)) goto done;
    a->who.len -= body.len;
    piece usec, sec, number, key;
    if (der_take(&body, 0xa4, &rest) || der_take(&rest, 0x02, &usec) ||
        der_take(&body, 0xa5, &rest) || der_take(&rest, 0x18, &sec) || sec.len != 15) goto done;
    a->subkey = body;
    if (der_take(&body, 0xa6, &rest) || der_take(&rest, 0x30, &inner) || rest.len) goto done;
    a->subkey.len -= body.len;
    piece same = inner;
    if (der_take(&inner, 0xa0, &rest) || der_take(&inner, 0xa1, &rest) || inner.len ||
        der_take(&rest, 0x04, &key) || rest.len) goto done;
    /* A new subkey is made for the encryption type of the ticket's key. */
    if (same.len < etype.len || memcmp(same.at, etype.at, etype.len)) goto done;
    size_t key_bytes, key_len;
    if (krb5_c_keylengths(t->ctx, t->creds->keyblock.enctype, &key_bytes, &key_len) ||
        key.len != key_len) goto done;
    a->key_len = key_len;
    if (der_take(&body, 0xa7, &rest) || body.len || der_take(&rest, 0x02, &number)) goto done;

    struct tm utc = {0};
    char when[16] = {0};
    memcpy(when, sec.at, 15);
    const char *read = strptime(when, "%Y%m%d%H%M%SZ", &utc);
    if (!read || *read || usec.len > 4 || number.len > 5) goto done;
    int64_t at = 0;
    uint64_t value = 0;
    for (size_t i = 0; i < usec.len; i++) at = at << 8 | usec.at[i];
    for (size_t i = 0; i < number.len; i++) value = value << 8 | number.at[i];
    at += (int64_t)timegm(&utc) * 1000000;
    uint8_t *end = again + req->length + cipher.len + TOKEN_SPREAD;
    uint8_t *p = value < 0x80000000 ? put_authenticator(end, a, at, key.at, (uint32_t)value) : NULL;
    if (!p || (size_t)(end - p) != plain_len || memcmp(p, plain.data, plain_len)) goto done;
    explicit_bzero(p, plain_len);
    p = put_request(put(end, cipher), a, cipher.len);
    good = (size_t)(end - p) == req->length && !memcmp(p, req->data, req->length);
done:
    free(again);
    if (!good && a) {
        if (a->key) krb5_k_free_key(t->ctx, a->key);
        free(a);
        a = NULL;
    }
    return a;
}

/* An AP-REQ that ends at end, made from the pattern. The library chooses the
 * random parts and encrypts. NULL if anything fails. */
static uint8_t *repeat(ticket *t, int64_t at, uint8_t *start, uint8_t *end) {
    const struct pattern *a = t->pattern;
    krb5_enctype etype = t->creds->keyblock.enctype;
    /* The key, the number behind it, and the authenticator from the end. */
    uint8_t random[64 + 4], keys[64], plain[2048], *req = NULL;
    size_t key_bytes, key_len, len;
    if (krb5_c_keylengths(t->ctx, etype, &key_bytes, &key_len) || key_bytes > 64 || key_len > 64 ||
        a->who.len + a->subkey.len + TOKEN_SPREAD > sizeof plain) return NULL;
    krb5_data octets = {.length = (unsigned)key_bytes + 4, .data = (char *)random};
    krb5_keyblock sub = {.enctype = etype, .length = (unsigned)key_len, .contents = keys};
    if (krb5_c_random_make_octets(t->ctx, &octets)) return NULL;
    octets.length = (unsigned)key_bytes;
    if (krb5_c_random_to_key(t->ctx, etype, &octets, &sub)) goto done;
    uint32_t number;
    memcpy(&number, random + key_bytes, 4);
    /* As in the library: 30 bits, and never zero. */
    number &= 0x3fffffff;
    uint8_t *text = put_authenticator(plain + sizeof plain, a, at, keys, number ? number : 1);
    if (!text) goto done;
    krb5_data clear = {.length = (unsigned)(plain + sizeof plain - text), .data = (char *)text};
    if (krb5_c_encrypt_length(t->ctx, etype, clear.length, &len) ||
        (size_t)(end - start) < len + a->request.len + TOKEN_WRAP + 32) goto done;
    krb5_enc_data sealed = {.enctype = etype,
                            .ciphertext = {.length = (unsigned)len, .data = (char *)end - len}};
    if (!krb5_k_encrypt(t->ctx, a->key, KRB5_KEYUSAGE_AP_REQ_AUTH, NULL, &clear, &sealed))
        req = put_request(end - sealed.ciphertext.length, a, sealed.ciphertext.length);
done:
    explicit_bzero(random, sizeof random);
    explicit_bzero(keys, sizeof keys);
    explicit_bzero(plain, sizeof plain);
    return req;
}

static int64_t clock_usec(krb5_context ctx) {
    krb5_timestamp sec;
    krb5_int32 usec;
    if (krb5_us_timeofday(ctx, &sec, &usec)) return -1;
    return (int64_t)(uint32_t)sec * 1000000 + usec;
}

/* An AP-REQ for the ticket. The caller owns req, also after an error. */
static int ap_req(ticket *t, krb5_data *req) {
    /* RFC 4121, 4.1.1: 16 bytes for channel bindings, of which there are none,
     * and the flags: confidentiality, integrity and transferable. */
    static char bindings_and_flags[24] = {16, [20] = 0x30, [21] = 0x01};
    krb5_data checksum = {0, sizeof bindings_and_flags, bindings_and_flags};
    krb5_auth_context auth = NULL;
    int rc = krb5_auth_con_init(t->ctx, &auth);
    if (!rc) rc = krb5_auth_con_setflags(t->ctx, auth, KRB5_AUTH_CONTEXT_DO_SEQUENCE);
    if (!rc) rc = krb5_auth_con_set_req_cksumtype(t->ctx, auth, 0x8003);
    if (!rc) rc = krb5_mk_req_extended(t->ctx, &auth, AP_OPTS_USE_SUBKEY, &checksum, t->creds, req);
    if (auth) krb5_auth_con_free(t->ctx, auth);
    return rc;
}

size_t proxy_krb_room(uint64_t handle) { return ((ticket *)(uintptr_t)handle)->room; }

/* Puts the framing of GSS-API and SPNEGO before the AP-REQ from p to end. */
static uint8_t *put_framing(uint8_t *p, const uint8_t *end) {
    memcpy(p -= sizeof ap_req_start - 1, ap_req_start, sizeof ap_req_start - 1);
    p = der_wrap(p, 0x60, (size_t)(end - p));
    p = der_wrap(p, 0x04, (size_t)(end - p));
    p = der_wrap(p, 0xa2, (size_t)(end - p));
    memcpy(p -= (sizeof mechs - 1), mechs, (sizeof mechs - 1));
    p = der_wrap(p, 0x30, (size_t)(end - p));
    p = der_wrap(p, 0xa0, (size_t)(end - p));
    memcpy(p -= sizeof spnego_oid - 1, spnego_oid, sizeof spnego_oid - 1);
    return der_wrap(p, 0x60, (size_t)(end - p));
}

/* Blood chooses the time of the authenticator. It lies between first and
 * last in Unix microseconds. */
int64_t proxy_krb_token(uint64_t handle, int64_t first, int64_t *last,
                        uint8_t *out, size_t out_cap, char *err, size_t cap) {
    ticket *t = (ticket *)(uintptr_t)handle;
    krb5_data req = {0};
    int64_t n = -1;
    if (!t->creds) goto done;
    uint8_t *end = out + out_cap, *p = NULL;
    if (t->pattern && (p = repeat(t, first, out, end))) {
        *last = first;
    } else {
        if (krb5_set_real_time(t->ctx, (krb5_timestamp)(first / 1000000), (krb5_int32)(first % 1000000)) ||
            ap_req(t, &req)) goto done;
        *last = clock_usec(t->ctx);
        if (*last < first || (size_t)req.length + TOKEN_WRAP > out_cap) goto done;
        p = memcpy(end - req.length, req.data, req.length);
    }
    p = put_framing(p, end);
    n = end - p;
    memmove(out, p, (size_t)n);
done:
    krb5_free_data_contents(t->ctx, &req);
    if (n < 0) snprintf(err, cap, "cannot make a Kerberos token");
    return n;
}
