#include "../krb5_shim.c"
#include <assert.h>
#include <sanitizer/lsan_interface.h>

static const char owner[] = "_kerberos._tcp.TEST.LOCAL";
static int queries, port, unavailable, dropping;
static enum { GOOD, UNREACHABLE, ROOT, EMPTY, SILENT, LOST, DROPS_FIRST } mode;
static int cancelled;

static void mark_cancelled(void *unused) {
    (void)unused;
    cancelled = 1;
}

static unsigned char *name(unsigned char *p, const char *text) {
    int n = dn_comp(text, p, NS_MAXCDNAME, NULL, NULL);
    assert(n > 0);
    return p + n;
}

static unsigned char *answer(unsigned char *p, int priority, int weight, int service, const char *host) {
    ns_put16(0xc00c, p); /* Owner points to the question. */
    ns_put16(ns_t_srv, p + 2);
    ns_put16(ns_c_in, p + 4);
    ns_put32(30, p + 6);
    ns_put16(priority, p + 12);
    ns_put16(weight, p + 14);
    ns_put16(service, p + 16);
    unsigned char *end = name(p + 18, host);
    ns_put16(end - p - 12, p + 10);
    return end;
}

int __wrap_res_nquery(res_state state, const char *query, int cls, int type,
                      unsigned char *buf, int cap) {
    (void)state;
    assert(!strcmp(query, owner) && cls == ns_c_in && type == ns_t_srv);
    assert(cap >= 1024);
    queries++;
    if (mode == SILENT) {
        pthread_cleanup_push(mark_cancelled, NULL);
        sleep(5);
        pthread_cleanup_pop(0);
    }
    memset(buf, 0, NS_HFIXEDSZ);
    buf[2] = 0x80;
    ns_put16(1, buf + 4);
    unsigned char *p = name(buf + NS_HFIXEDSZ, query);
    ns_put16(type, p);
    ns_put16(cls, p + 2);
    p += 4;
    if (mode == ROOT) {
        ns_put16(1, buf + 6);
        p = answer(p, 0, 0, 0, ".");
    } else if (mode == UNREACHABLE) {
        ns_put16(1, buf + 6);
        p = answer(p, 10, 0, unavailable, "localhost");
    } else if (mode == LOST) {
        ns_put16(1, buf + 6);
        p = answer(p, 10, 0, dropping, "localhost");
    } else if (mode == DROPS_FIRST) {
        ns_put16(2, buf + 6);
        p = answer(p, 10, 0, dropping, "localhost");
        p = answer(p, 20, 0, port, "localhost");
    } else if (mode == GOOD) {
        ns_put16(4, buf + 6);
        p = answer(p, 30, 0, port, "localhost");
        p = answer(p, 20, 1, port, "localhost");
        p = answer(p, 20, 9, port, "other.test");
        p = answer(p, 10, 0, unavailable, "localhost");
    }
    return p - buf;
}

/* Keep the address lookup local: a hosts file may not recognise localhost. */
int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __wrap_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result) {
    if (!strncmp(host, "slow-", 5)) {
        if (hints->ai_flags & AI_NUMERICHOST) return EAI_NONAME;
        usleep(1000 * atoi(host + 5));
        return __real_getaddrinfo("127.0.0.1", service, hints, result);
    }
    assert(!strcmp(host, "localhost.") || !strcmp(host, "other.test.") || !strcmp(host, "127.0.0.1"));
    return __real_getaddrinfo("127.0.0.1", service, hints, result);
}

static int high;
uint32_t __wrap_arc4random_uniform(uint32_t limit) { return high ? limit - 1 : 0; }

static void packets(void) {
    unsigned char buf[1024];
    int n = __wrap_res_nquery(NULL, owner, ns_c_in, ns_t_srv, buf, sizeof buf);
    struct srv_list *list = parse_srv(owner, buf, n);
    assert(list && list->count == 4);
    assert(list->records[0].priority == 10 && list->records[3].priority == 30);
    assert(list->records[1].priority == 20 && list->records[2].priority == 20);
    free(list);
    for (int i = 0; i < n; i++) assert(!parse_srv(owner, buf, i));
    assert(!parse_srv(owner, buf, NS_MAXMSG + 1));
    buf[2] |= 2; /* TC */
    assert(!parse_srv(owner, buf, n));
    buf[2] &= ~2;
    int target = n - 11; /* 9-byte label, its length and root. */
    ns_put16(8, buf + target - 8);
    ns_put16(0xc000 | target, buf + target);
    assert(!parse_srv(owner, buf, target + 2));
    ns_put16(7, buf + target - 8);
    assert(!parse_srv(owner, buf, target + 1));
    n = __wrap_res_nquery(NULL, owner, ns_c_in, ns_t_srv, buf, sizeof buf);
    ns_put16(0xc00c, buf + NS_HFIXEDSZ);
    assert(!parse_srv(owner, buf, n));

    list = calloc(1, sizeof *list + 3 * sizeof(struct srv));
    assert(list);
    list->count = 3;
    list->records[0].weight = 1;
    list->records[1].weight = 9;
    high = 1;
    order_srv(list);
    assert(list->records[0].weight == 9 && list->records[1].weight == 1);
    high = 0;
    order_srv(list);
    assert(list->records[0].weight == 0);
    free(list);
}

static void attempt(const char *config, int expected, int success) {
    char err[512] = {0};
    uint64_t h = 0, s = 0;
    int64_t times[3] = {0};
    int before = queries;
    assert(!proxy_krb_setup(config, err, sizeof err));
    assert(queries == before);
    uint64_t budget = mode == SILENT ? 100000000 : 3000000000;
    uint64_t start = now_ns();
    int rc = proxy_krb_begin("alice@TEST.LOCAL", budget, &h, err, sizeof err);
    uint64_t elapsed = now_ns() - start;
    if (mode == SILENT) assert(cancelled && elapsed >= budget && elapsed < budget + 1000000000);
    if (success) {
        assert(!rc);
        ticket *t = (ticket *)(uintptr_t)h;
        if (expected) assert(t->discovered && t->discovered->first == 1);
        assert(!proxy_krb_login(h, (const uint8_t *)"correct-horse-1", 15, budget, times, err, sizeof err));
        assert(!proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err));
        assert(!t->discovered);
        proxy_krb_free(s);
        proxy_krb_free(h);
    } else assert(rc == KRB5_KDC_UNREACH && !h);
    assert(queries == before + expected);
}

static void lookups(void) {
    struct addrinfo *found = resolve_until("slow-1", "88", now_ns() + 3000000000);
    assert(found);
    freeaddrinfo(found);
    uint64_t start = now_ns();
    assert(!resolve_until("slow-200", "88", start + 50000000));
    assert(now_ns() - start < 150000000);
    usleep(300000);
    puts("PASS KDC lookup: a late answer is freed by its own thread");
}

static void *drop_requests(void *listener) {
    for (;;) {
        int fd = accept(*(int *)listener, NULL, NULL);
        uint32_t len;
        char packet[4096];
        assert(fd >= 0 && recv(fd, &len, 4, MSG_WAITALL) == 4);
        len = ntohl(len);
        assert(len <= sizeof packet && recv(fd, packet, len, MSG_WAITALL) == (ssize_t)len);
        close(fd);
    }
    return NULL;
}

static void lost_answers(void) {
    char err[512] = {0};
    uint64_t h = 0, budget = 3000000000;
    int64_t times[3] = {0};
    const uint8_t *password = (const uint8_t *)"correct-horse-1";
    assert(!proxy_krb_setup("enabled", err, sizeof err));
    mode = LOST;
    assert(proxy_krb_begin("alice@TEST.LOCAL", budget, &h, err, sizeof err) == KRB5_KDC_UNREACH && h == 1);
    enum { DROPPED, REFUSED, WRONG } how;
    mode = DROPS_FIRST;
    for (how = DROPPED; how <= WRONG; how++) {
        assert(!proxy_krb_begin("alice@TEST.LOCAL", budget, &h, err, sizeof err));
        struct srv_list *list = ((ticket *)(uintptr_t)h)->discovered;
        assert(list->first == 1);
        if (how == DROPPED) list->first = 0;
        if (how == REFUSED) sprintf(list->records[1].entry, "localhost.:%d", unavailable);
        times[2] = 0;
        int rc = proxy_krb_login(h, password, how == WRONG ? 5 : 15, budget, times, err, sizeof err);
        assert(rc == (how == WRONG ? KRB5KDC_ERR_PREAUTH_FAILED : KRB5_KDC_UNREACH));
        assert(times[2] == (how != REFUSED));
        proxy_krb_free(h);
    }
    puts("PASS lost answers: a proof goes to one KDC, and each failure says what was sent");
}

static int shift;
krb5_error_code __real_krb5_check_clockskew(krb5_context, krb5_timestamp);
krb5_error_code __wrap_krb5_check_clockskew(krb5_context ctx, krb5_timestamp start) {
    return __real_krb5_check_clockskew(ctx, start + shift);
}

static void skew(int login, int offset) {
    char err[512] = {0};
    uint64_t h = 0, s = 0, budget = 3000000000;
    int64_t times[3] = {0};
    assert(!proxy_krb_setup("short-skew", err, sizeof err));
    assert(!proxy_krb_begin("alice@TEST.LOCAL", budget, &h, err, sizeof err));
    shift = login ? offset : 0;
    int rc = proxy_krb_login(h, (const uint8_t *)"correct-horse-1", 15, budget, times, err, sizeof err);
    assert(times[2] == 2);
    if (login) {
        assert(rc == KRB5KRB_AP_ERR_SKEW && !((ticket *)(uintptr_t)h)->cc);
    } else {
        assert(!rc);
        shift = offset;
        rc = proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err);
        assert(rc == KRB5KRB_AP_ERR_SKEW && !s);
    }
    shift = 0;
    proxy_krb_free(h);
}

static enum { WHOLE, SHORT, UNKNOWN, HUGE_TICKET } key;
krb5_error_code __real_krb5_tkt_creds_get_creds(krb5_context, krb5_tkt_creds_context, krb5_creds *);
krb5_error_code __wrap_krb5_tkt_creds_get_creds(krb5_context ctx, krb5_tkt_creds_context c, krb5_creds *out) {
    krb5_error_code rc = __real_krb5_tkt_creds_get_creds(ctx, c, out);
    if (!rc && key == SHORT) out->keyblock.length = 1;
    if (!rc && key == UNKNOWN) out->keyblock.enctype = ENCTYPE_UNKNOWN;
    return rc;
}

krb5_error_code __real_krb5_mk_req_extended(krb5_context, krb5_auth_context *, krb5_flags,
                                            krb5_data *, krb5_creds *, krb5_data *);
krb5_error_code __wrap_krb5_mk_req_extended(krb5_context ctx, krb5_auth_context *auth, krb5_flags flags,
                                            krb5_data *in, krb5_creds *creds, krb5_data *out) {
    if (key == UNKNOWN) __lsan_disable(); /* The library itself leaks 24 bytes here. */
    krb5_error_code rc = __real_krb5_mk_req_extended(ctx, auth, flags, in, creds, out);
    if (key == UNKNOWN) __lsan_enable();
    if (!rc && key == HUGE_TICKET) out->length = TOKEN_ROOM - 40;
    return rc;
}

static int64_t opened(const uint8_t *token, int64_t n, int64_t wall) {
    const uint8_t *req = memmem(token, n, ap_req_start, sizeof ap_req_start - 1);
    assert(req);
    req += sizeof ap_req_start - 1;
    krb5_data in = {0, (unsigned)(token + n - req), (char *)req};
    krb5_context ctx;
    krb5_auth_context auth = NULL;
    krb5_authenticator *a = NULL;
    assert(!krb5_init_context(&ctx) && !krb5_auth_con_init(ctx, &auth));
    assert(!krb5_auth_con_setflags(ctx, auth, 0));
    assert(!krb5_set_real_time(ctx, wall / 1000000, 0));
    assert(!krb5_rd_req(ctx, &auth, &in, NULL, NULL, NULL, NULL));
    assert(!krb5_auth_con_getauthenticator(ctx, auth, &a));
    int64_t at = (int64_t)(uint32_t)a->ctime * 1000000 + a->cusec;
    uint32_t lead;
    memcpy(&lead, a->subkey->contents, 4);
    assert(a->seq_number && a->seq_number != (krb5_ui_4)(lead & 0x3fffffff));
    krb5_free_authenticator(ctx, a);
    krb5_auth_con_free(ctx, auth);
    krb5_free_context(ctx);
    return at;
}

static int no_clock;
krb5_error_code __real_krb5_us_timeofday(krb5_context, krb5_timestamp *, krb5_int32 *);
krb5_error_code __wrap_krb5_us_timeofday(krb5_context ctx, krb5_timestamp *sec, krb5_int32 *usec) {
    return no_clock ? EFAULT : __real_krb5_us_timeofday(ctx, sec, usec);
}

static struct pattern *form(ticket *t, const uint8_t *token, int64_t n) {
    const uint8_t *req = memmem(token, n, ap_req_start, sizeof ap_req_start - 1);
    assert(req);
    req += sizeof ap_req_start - 1;
    krb5_data in = {0, (unsigned)(token + n - req), (char *)req};
    return learn(t, &in);
}

/* Forms that mean the same to a reader, and that the library never writes. */
static void odd_forms(ticket *t) {
    krb5_data req = {0};
    assert(!ap_req(t, &req));
    const uint8_t *in = (const uint8_t *)req.data;
    assert(in[1] == 0x82);
    uint8_t *odd = malloc(req.length + 1);
    assert(odd);
    memcpy(odd, (uint8_t[]){in[0], 0x83, 0}, 3);
    memcpy(odd + 3, in + 2, req.length - 2);
    krb5_data longer = {0, req.length + 1, (char *)odd};
    assert(!learn(t, &longer));
    free(odd);

    struct pattern *a = learn(t, &req);
    assert(a);
    krb5_free_data_contents(t->ctx, &req);
    for (int leap = 0; leap <= 1; leap++) {
        uint8_t plain[2048], key[64] = {1}, out[4096];
        uint8_t *text = put_authenticator(plain + sizeof plain, a, 1700000000000000, key, 1);
        uint8_t *when = memmem(text, plain + sizeof plain - text, "\x18\x0f", 2);
        assert(text && when);
        if (leap) memcpy(when + 2 + 12, "60", 2);
        krb5_data clear = {0, (unsigned)(plain + sizeof plain - text), (char *)text};
        size_t len;
        assert(!krb5_c_encrypt_length(t->ctx, t->creds->keyblock.enctype, clear.length, &len));
        krb5_enc_data sealed = {.enctype = t->creds->keyblock.enctype,
                                .ciphertext = {0, (unsigned)len, (char *)out + sizeof out - len}};
        assert(!krb5_k_encrypt(t->ctx, a->key, KRB5_KEYUSAGE_AP_REQ_AUTH, NULL, &clear, &sealed));
        uint8_t *start = put_request(out + sizeof out - len, a, len);
        krb5_data whole = {0, (unsigned)(out + sizeof out - start), (char *)start};
        struct pattern *again = learn(t, &whole);
        assert((again == NULL) == leap);
        if (again) krb5_k_free_key(t->ctx, again->key);
        free(again);
    }
    krb5_k_free_key(t->ctx, a->key);
    free(a);
}

static void repeated(ticket *t, int64_t wall) {
    static uint8_t token[65536];
    uint64_t handle = (uintptr_t)t;
    char err[512] = {0};
    int64_t last;
    int64_t usec[] = {0, 1, 127, 128, 255, 256, 32767, 32768, 65535, 65536, 999999};
    assert(t->pattern);
    for (size_t i = 0; i < sizeof usec / sizeof *usec; i++) {
        int64_t n = proxy_krb_token(handle, wall + usec[i], &last, token, proxy_krb_room(handle), err, sizeof err);
        assert(n > 0 && last == wall + usec[i] && opened(token, n, wall) == last);
    }
    krb5_enctype types[] = {ENCTYPE_AES128_CTS_HMAC_SHA1_96, ENCTYPE_AES256_CTS_HMAC_SHA1_96,
                            ENCTYPE_AES128_CTS_HMAC_SHA256_128, ENCTYPE_AES256_CTS_HMAC_SHA384_192,
                            ENCTYPE_DES3_CBC_SHA1, ENCTYPE_ARCFOUR_HMAC, ENCTYPE_CAMELLIA128_CTS_CMAC,
                            ENCTYPE_CAMELLIA256_CTS_CMAC};
    struct pattern *own = t->pattern;
    krb5_keyblock real = t->creds->keyblock;
    for (size_t i = 0; i < sizeof types / sizeof *types; i++) {
        krb5_data trial = {0};
        assert(!krb5_c_make_random_key(t->ctx, types[i], &t->creds->keyblock));
        assert(!ap_req(t, &trial));
        t->pattern = learn(t, &trial);
        assert(t->pattern);
        uint8_t keys[2][64];
        for (int k = 0; k < 200; k++) {
            int64_t n = proxy_krb_token(handle, wall + k * 4999, &last, token, sizeof token, err, sizeof err);
            assert(n > 0 && last == wall + k * 4999);
            struct pattern *seen = form(t, token, n);
            assert(seen && seen->who.len == t->pattern->who.len && !memcmp(seen->who.at, t->pattern->who.at, seen->who.len));
            memcpy(keys[k & 1], seen->subkey.at + seen->subkey.len - seen->key_len, seen->key_len);
            assert(!k || memcmp(keys[0], keys[1], seen->key_len));
            krb5_k_free_key(t->ctx, seen->key);
            free(seen);
        }
        krb5_k_free_key(t->ctx, t->pattern->key);
        free(t->pattern);
        for (unsigned k = 0; k < trial.length; k++) {
            trial.data[k] ^= 1;
            struct pattern *odd = learn(t, &trial);
            if (odd) {
                krb5_k_free_key(t->ctx, odd->key);
                free(odd);
            }
            trial.data[k] ^= 1;
        }
        krb5_free_data_contents(t->ctx, &trial);
        krb5_free_keyblock_contents(t->ctx, &t->creds->keyblock);
    }
    t->creds->keyblock = real;
    t->pattern = NULL;
    int64_t n = proxy_krb_token(handle, wall + 2000000, &last, token, sizeof token, err, sizeof err);
    int64_t at = opened(token, n, wall);
    assert(at >= wall + 2000000 && at <= last);
    no_clock = 1;
    assert(proxy_krb_token(handle, wall, &last, token, sizeof token, err, sizeof err) < 0);
    no_clock = 0;
    odd_forms(t);
    t->pattern = own;
    puts("PASS token pattern: eight encryption types, and the form is that of the library");
}

static void service_keys(void) {
    static uint8_t token[65536];
    char err[512] = {0};
    uint64_t h = 0, s = 0, budget = 3000000000;
    int64_t times[3] = {0}, last = 0;
    assert(!proxy_krb_setup("listed", err, sizeof err));
    assert(!proxy_krb_begin("alice@TEST.LOCAL", budget, &h, err, sizeof err));
    assert(!proxy_krb_login(h, (const uint8_t *)"correct-horse-1", 15, budget, times, err, sizeof err));
    key = SHORT;
    assert(proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err) == KRB5_CRYPTO_INTERNAL && !s);
    key = UNKNOWN;
    assert(proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err) == KRB5_BAD_ENCTYPE && !s);
    key = HUGE_TICKET;
    assert(proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err) == KRB5KRB_ERR_FIELD_TOOLONG && !s);
    key = WHOLE;
    assert(!proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err) && s);
    proxy_krb_free(h);
    puts("PASS service key: unusable grants are refused and the next one works without the TGT");
    int64_t wall = (int64_t)time(NULL) * 1000000;
    int64_t firsts[] = {wall, wall + 1000000000, wall + 500000};
    for (size_t i = 0; i < 3; i++) {
        int64_t n = proxy_krb_token(s, firsts[i], &last, token, sizeof token, err, sizeof err);
        assert(n > 0);
        int64_t at = opened(token, n, firsts[i]);
        assert(at >= firsts[i] && at <= last && last - at < 400000);
    }
    puts("PASS token time: the authenticator follows the requested time both ways");
    repeated((ticket *)(uintptr_t)s, wall);
    proxy_krb_free(s);
}

static void long_name(size_t len, int by_pattern) {
    static uint8_t token[65536];
    char user[2048], err[512] = {0};
    memset(user, 'u', len);
    strcpy(user + len, "@TEST.LOCAL");
    uint64_t h = 0, s = 0, budget = 3000000000;
    int64_t times[3] = {0}, last = 0;
    assert(!proxy_krb_begin(user, budget, &h, err, sizeof err));
    assert(!proxy_krb_login(h, (const uint8_t *)"correct-horse-1", 15, budget, times, err, sizeof err));
    assert(!proxy_krb_service(h, "HTTP/localhost", budget, &s, times, err, sizeof err) && s);
    size_t room = proxy_krb_room(s);
    assert(room <= sizeof token);
    int64_t wall = (int64_t)time(NULL) * 1000000;
    for (int i = 0; i < 100; i++) assert(proxy_krb_token(s, wall + i, &last, token, room, err, sizeof err) > 0);
    ticket *t = (ticket *)(uintptr_t)s;
    assert(t->pattern && (repeat(t, wall, token, token + room) != NULL) == by_pattern);
    uint8_t *end = token + sizeof token, *start = end - (TOKEN_ROOM - TOKEN_WRAP);
    assert(put_framing(start, end) >= token);
    printf("PASS token room: a user name of %zu bytes gets tokens\n", len);
    proxy_krb_free(s);
    proxy_krb_free(h);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    port = atoi(argv[1]);
    assert(port > 0 && port <= 65535);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    assert(fd >= 0 && !bind(fd, (struct sockaddr *)&addr, len));
    assert(!getsockname(fd, (struct sockaddr *)&addr, &len));
    unavailable = ntohs(addr.sin_port);
    packets();
    mode = UNREACHABLE;
    attempt("listed", 0, 1);
    attempt("enabled", 1, 0);
    mode = GOOD;
    attempt("disabled", 0, 0);
    attempt("enabled", 1, 1);
    attempt("default", 1, 1);
    attempt("no-realms", 1, 1);
    mode = ROOT;
    attempt("enabled", 1, 0);
    mode = EMPTY;
    attempt("enabled", 1, 0);
    mode = SILENT;
    attempt("enabled", 1, 0);
    close(fd);
    lookups();
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    addr.sin_port = 0;
    assert(listener >= 0 && !bind(listener, (struct sockaddr *)&addr, len) && !listen(listener, 8));
    assert(!getsockname(listener, (struct sockaddr *)&addr, &len));
    dropping = ntohs(addr.sin_port);
    pthread_t dropper;
    assert(!pthread_create(&dropper, NULL, drop_requests, &listener));
    lost_answers();
    puts("PASS KDC SRV: profile, priorities, weights, target, bounded names and deadline");
    for (int login = 0; login <= 1; login++) {
        skew(login, -90);
        skew(login, 90);
    }
    puts("PASS clock skew: AS and TGS grants in both directions");
    service_keys();
    long_name(1500, 1);
    long_name(1900, 0);
}
