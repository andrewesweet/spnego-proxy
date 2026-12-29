/* Reads what layout.goose wrote with the types of the C headers. A test, not a part of the program. */
#include <arpa/inet.h>
#include <gssapi/gssapi_ext.h>
#include <krb5.h>
#include <stdio.h>
#include <sys/epoll.h>

#define WANT(x) do { if (!(x)) { printf("layout differs: %s\n", #x); return 1; } } while (0)
#define PTR(p) ((unsigned long)(p))

int main(void) {
    krb5_creds c;
    gss_buffer_desc b;
    gss_key_value_set_desc s;
    gss_OID_desc o;
    struct epoll_event e;
    struct sockaddr_in a;
    WANT(fread(&c, sizeof c, 1, stdin) == 1 && fread(&b, sizeof b, 1, stdin) == 1);
    WANT(fread(&s, sizeof s, 1, stdin) == 1 && fread(&o, sizeof o, 1, stdin) == 1);
    WANT(fread(&e, sizeof e, 1, stdin) == 1 && fread(&a, sizeof a, 1, stdin) == 1 && getchar() == EOF);
    WANT(c.magic == 1 && PTR(c.client) == 2 && PTR(c.server) == 3);
    WANT(c.keyblock.magic == 4 && c.keyblock.enctype == 5 && c.keyblock.length == 6 && PTR(c.keyblock.contents) == 7);
    WANT(c.times.authtime == 8 && c.times.starttime == 9 && c.times.endtime == 10 && c.times.renew_till == 11);
    WANT(c.is_skey == 12 && c.ticket_flags == 13 && PTR(c.addresses) == 14);
    WANT(c.ticket.magic == 15 && c.ticket.length == 16 && PTR(c.ticket.data) == 17);
    WANT(c.second_ticket.magic == 18 && c.second_ticket.length == 19 && PTR(c.second_ticket.data) == 20);
    WANT(PTR(c.authdata) == 21 && b.length == 1 && PTR(b.value) == 2 && s.count == 1 && PTR(s.elements) == 2);
    WANT(o.length == 1 && PTR(o.elements) == 2 && e.events == 1 && e.data.u64 == 2);
    WANT(a.sin_family == AF_INET && ntohs(a.sin_port) == 8080 && ntohl(a.sin_addr.s_addr) == INADDR_LOOPBACK);
    puts("6 structures have the layout of the C headers");
    return 0;
}
