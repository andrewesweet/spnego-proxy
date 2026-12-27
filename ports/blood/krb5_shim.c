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
} ticket;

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

static int exchange(ticket *t, int fd, krb5_data *packet, uint64_t until, int64_t *sent) {
    uint32_t len = htonl(packet->length);
    int rc = KRB5_KDC_UNREACH;
    if (transfer(fd, 1, &len, 4, until) ||
        transfer(fd, 1, packet->data, packet->length, until)) goto done;
    if (sent) *sent = 1;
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

/* Only the token task uses these ranges. Reserve an interval around
 * each authenticator, across ticket changes. Keep gaps after a forward
 * jump so a corrected clock need not follow that jump indefinitely. */
typedef struct { int64_t first, last; } interval;
static interval used[64];
static size_t ranges;

static int64_t clock_usec(krb5_context ctx) {
    krb5_timestamp sec;
    krb5_int32 usec;
    if (krb5_us_timeofday(ctx, &sec, &usec)) return -1;
    return (int64_t)(uint32_t)sec * 1000000 + usec;
}

static int64_t start_window(krb5_context ctx) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts)) return -1;
    int64_t next = (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
    for (size_t i = 0; i < ranges; i++) {
        if (next >= used[i].first && next <= used[i].last) next = used[i].last + 1;
    }
    if (krb5_set_real_time(ctx, (krb5_timestamp)(next / 1000000),
                           (krb5_int32)(next % 1000000))) return -1;
    return clock_usec(ctx);
}

static int reserve_window(int64_t first, int64_t last) {
    if (last < first) return 0;
    size_t pos = 0;
    while (pos < ranges && used[pos].last < first) pos++;
    if (pos < ranges && last >= used[pos].first) return 0;
    if (pos && first - used[pos - 1].last < 1000000) {
        used[pos - 1].last = last;
        return 1;
    }
    /* Keep memory bounded. Merging can skip unused times but never
     * allows reuse. Preserve the largest gap, e.g. a clock correction. */
    if (ranges == sizeof used / sizeof *used) {
        size_t k = 0;
        for (size_t i = 1; i + 1 < ranges; i++) {
            if (used[i+1].first - used[i].last < used[k+1].first - used[k].last) k = i;
        }
        used[k].last = used[k+1].last;
        ranges--;
        memmove(used + k + 1, used + k + 2, (ranges - k - 1) * sizeof *used);
        return reserve_window(first, last);
    }
    memmove(used + pos + 1, used + pos, (ranges - pos) * sizeof *used);
    used[pos] = (interval){first, last};
    ranges++;
    return 1;
}

int64_t proxy_krb_token(uint64_t handle, uint8_t *out, size_t out_cap, char *err, size_t cap) {
    ticket *t = (ticket *)(uintptr_t)handle;
    /* RFC 4121, 4.1.1: 16 bytes for channel bindings, of which there are none,
     * and the flags: confidentiality, integrity and transferable. */
    static char bindings_and_flags[24] = {16, [20] = 0x30, [21] = 0x01};
    krb5_data checksum = {0, sizeof bindings_and_flags, bindings_and_flags};
    krb5_auth_context auth = NULL;
    krb5_data req = {0, 0, NULL};
    int64_t n = -1;
    int64_t first = start_window(t->ctx);
    if (!t->creds || first < 0) return -1;
    if (krb5_auth_con_init(t->ctx, &auth)) return -1;
    if (krb5_auth_con_setflags(t->ctx, auth, KRB5_AUTH_CONTEXT_DO_SEQUENCE) == 0 &&
        krb5_auth_con_set_req_cksumtype(t->ctx, auth, 0x8003) == 0 &&
        krb5_mk_req_extended(t->ctx, &auth, AP_OPTS_USE_SUBKEY, &checksum, t->creds, &req) == 0) {
        size_t len = sizeof ap_req_start - 1 + req.length;
        int64_t end_usec = clock_usec(t->ctx);
        if (reserve_window(first, end_usec) && len + (sizeof mechs - 1) + 64 <= out_cap) {
            uint8_t *end = out + out_cap, *p = end - req.length;
            memcpy(p, req.data, req.length);
            memcpy(p -= sizeof ap_req_start - 1, ap_req_start, sizeof ap_req_start - 1);
            p = der_wrap(p, 0x60, (size_t)(end - p));
            p = der_wrap(p, 0x04, (size_t)(end - p));
            p = der_wrap(p, 0xa2, (size_t)(end - p));
            memcpy(p -= (sizeof mechs - 1), mechs, (sizeof mechs - 1));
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
    if (n < 0) snprintf(err, cap, "cannot make a Kerberos token");
    return n;
}
