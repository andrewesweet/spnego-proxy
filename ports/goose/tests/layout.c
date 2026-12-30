/* Reads what layout.goose wrote with the types of the C headers. A test, not a part of the program. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <arpa/inet.h>
#include <krb5.h>
#include <netdb.h>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>

#define WANT(x) do { if (!(x)) { printf("layout differs: %s\n", #x); return 1; } } while (0)
#define READ(x) WANT(fread(&x, sizeof x, 1, stdin) == 1)
#define PTR(p) ((unsigned long)(p))

_Static_assert(offsetof(struct stat, st_mode) == 24 && offsetof(struct stat, st_size) == 48, "stat");
_Static_assert(offsetof(struct termios, c_lflag) == 12 && sizeof(struct termios) <= 64, "termios");
_Static_assert(sizeof(struct timespec) == 16 && sizeof(struct stat) <= 256, "timespec");

int main(void) {
    krb5_creds c;
    krb5_principal_data n;
    krb5_enc_data s;
    krb5_keytab_entry k;
    SHA_CTX h;
    AES_KEY x;
    struct epoll_event e;
    struct linger l;
    struct addrinfo i;
    struct pollfd p;
    struct sockaddr_in a;
    struct sockaddr_in6 b;
    READ(c); READ(n); READ(s); READ(k); READ(h); READ(x); READ(e); READ(l); READ(i); READ(p); READ(a); READ(b);
    WANT(getchar() == EOF);
    WANT(c.magic == 1 && PTR(c.client) == 2 && PTR(c.server) == 3);
    WANT(c.keyblock.magic == 4 && c.keyblock.enctype == 5 && c.keyblock.length == 6 && PTR(c.keyblock.contents) == 7);
    WANT(c.times.authtime == 8 && c.times.starttime == 9 && c.times.endtime == 10 && c.times.renew_till == 11);
    WANT(c.is_skey == 12 && c.ticket_flags == 13 && PTR(c.addresses) == 14);
    WANT(c.ticket.magic == 15 && c.ticket.length == 16 && PTR(c.ticket.data) == 17);
    WANT(c.second_ticket.magic == 18 && c.second_ticket.length == 19 && PTR(c.second_ticket.data) == 20);
    WANT(PTR(c.authdata) == 21);
    WANT(n.magic == 1 && n.realm.magic == 2 && n.realm.length == 3 && PTR(n.realm.data) == 4 && PTR(n.data) == 5);
    WANT(n.length == 6 && n.type == 7 && s.magic == 1 && s.enctype == 2 && s.kvno == 3);
    WANT(s.ciphertext.magic == 4 && s.ciphertext.length == 5 && PTR(s.ciphertext.data) == 6);
    WANT(k.magic == 1 && PTR(k.principal) == 2 && k.timestamp == 3 && k.vno == 4 && k.key.enctype == 6);
    WANT(h.h0 == 1 && h.h4 == 5 && h.Nl == 6 && h.data[0] == 8 && h.data[15] == 9 && h.num == 10);
    WANT(x.rd_key[0] == 1 && x.rd_key[59] == 2 && x.rounds == 3);
    WANT(e.events == 1 && e.data.u64 == 2 && l.l_onoff == 1 && l.l_linger == 2);
    WANT(i.ai_flags == 1 && i.ai_family == 2 && i.ai_socktype == 3 && i.ai_protocol == 4 && i.ai_addrlen == 5);
    WANT(PTR(i.ai_addr) == 6 && PTR(i.ai_canonname) == 7 && PTR(i.ai_next) == 8);
    WANT(p.fd == 1 && p.events == 2 && p.revents == 3);
    WANT(a.sin_family == AF_INET && ntohs(a.sin_port) == 8080 && ntohl(a.sin_addr.s_addr) == INADDR_LOOPBACK);
    WANT(b.sin6_family == AF_INET6 && ntohs(b.sin6_port) == 8080 && IN6_IS_ADDR_LOOPBACK(&b.sin6_addr));
    puts("12 structures have the layout of the C headers");
    return 0;
}
