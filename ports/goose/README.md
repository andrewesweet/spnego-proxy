# spnego-proxy in Goose

The Goose version of `spnego-proxy`, for the comparison of languages. It takes the flags of the Go
version and keeps the contract in [`lab/contract`](../../lab/contract). It runs on Linux on x86-64
with glibc, MIT Kerberos 1.20 (`libkrb5.so.3`) and OpenSSL 3. It logs in with a password only.

## Build

The compiler is Goose at commit `939062aa`, with clang 20 behind it.

```sh
CCC_OVERRIDE_OPTIONS="# +-fprofile-use=$PWD/goose.profdata +-mllvm +-static-func-full-module-prefix=false" \
	goose build --cc /usr/bin/clang-20 --stack-reserve 16M -o spnego-proxy src/main.goose
./test.sh format && ./test.sh lint && ./test.sh unit
```

The variable gives clang options that `goose build` has no flag for. They name a profile of the lab's published
scenarios, which `./profile.sh` takes. The proxy does the same without it, a little slower.

`./test.sh unit` runs in a network namespace of its own (`unshare`), because the loopback of a host may deliver late.
`./test.sh live CASE...` checks the whole proxy, and `./test.sh faults` checks the checks. Both need a KDC
(`krb5-kdc`, `krb5-admin-server`), `unshare`, `openssl` and `strace`.

`src/version.goose` holds the tag and the commit that `-version` prints. They are empty in a build from
the tree, which then says `(devel)`.

## What the flags do not tell

**Threads.** The proxy runs one event loop for each hardware thread, or as many as the variable
`SPNEGO_PROXY_LOOPS` says. A login has threads of its own, and so has each name lookup.

**Limits.**

| Limit | Value |
| --- | --- |
| `-max-conns` | 512 client connections served at once. 0 or less is no limit. Every client connection counts from its accept to its close, a tunnel with one closed side too |
| Clients above it | A further client gets a place within 3 s, or a 503. Up to 64 clients wait like this and hold a descriptor each. A client may wait longer than 3 s if more than 64 wait at once |
| Bytes held for one direction | 1 MiB, or one message head of at most 1 MiB and 8 KiB. For a client the kernel takes no more while 128 KiB wait there unsent, so one write can go beyond that. This limit ends for a client that sends on while it does not read, and for one that has acknowledged nothing for 6 to 7 s, because each may wait for something else before it reads. A server may also hold back one answer until it is rid of another one. So all limits end while any connection of the proxy has waited for more than half of `-response-timeout`, `-tunnel-setup-timeout`, `-dial-timeout` in a TLS handshake, or `-idle-timeout` after a word of the client. They also end after the stop signal, for the last bytes of a connection, and for a client that would soon be gone when another one has waited 1 s for its place. For a tunnel with much data it holds as much as Linux allows. The buffer for what a server sends stays as Linux made it, 128 KiB by default, until the client has taken 1 MiB of answers within a second, until the server has made the proxy wait twice for 5 ms, or until the limit for the client ends |
| `-dial-timeout` | 30 s for the name lookup, TCP and TLS together |
| `-tunnel-setup-timeout` | 10 minutes from a CONNECT to its answer. With 0 a CONNECT has no such limit |
| `-drain-timeout` | 30 s. **0 ends the process at the signal**, while 0 switches the other limits off |
| Last drain of a connection | 5 s. What a side has not taken or acknowledged by then is lost, at most the bytes above and what TCP held |
| `-keepalive` | 30 s of silence before the first TCP probe, and between two probes, on both connections. With the 9 probes that Linux sends by default, a dead peer is noticed after 5 minutes |
| Password from a pipe | The writer has 500 ms to finish |

**Descriptors.** The proxy raises its soft limit of open files to the hard one. It runs fewer loops if the
limit is below 32 for each. A loop opens up to 32 pipes, when much data comes for a tunnel or for the
content of a message, both without TLS. Without a pipe it copies. Linux gives a user 64 MiB of pipes
(`fs.pipe-user-pages-soft`), and the proxy uses at most half of it. A pipe holds 256 KiB with up to 4 loops,
and 64 KiB with 9 or more. What that leaves over makes the first pipes of each loop larger, 1 MiB: all 32
with one loop, 10 with two and 3 with three. If the user has no more left, a new pipe holds 8 KiB, and needs
many more system calls.

**Kerberos.** The proxy asks the KDCs that `krb5.conf` lists for the realm. If there are none it looks for
them in DNS. `dns_lookup_kdc = false` forbids that, and without the setting it is on. Messages go over TCP
only. `permitted_enctypes` limits the types of the login, of the service ticket and of the token.
`default_tkt_enctypes` and `default_tgs_enctypes` limit the first two. libkrb5 applies all three.

**TLS to the upstream proxy.** TLS 1.2 or later. The certificate must be valid for the host of `-proxy`. The
proxy does not check whether it has been revoked.

- With TLS 1.2 to the upstream proxy, the target does not learn that the client has ended its sending.
- With TLS 1.2 to the upstream proxy, the end of the download also ends the upload: what the target has
  not got by then is lost, and the client sees a normal end.

**HTTP.** The rule for an invalid `Content-Length` does not apply to a 2xx to CONNECT.

**A failed check.** Goose ends a thread that breaks one of its run-time checks. Here that costs the
connection it was working on. Another thread goes on with the others at once, and the log says `event loop
lost and started again`. A login that is lost this way
counts as a failed one, and the log says `Kerberos attempt lost`.

## Failed logons and lockout

- With the defaults one process causes at most four failed logons before each pause of 17 minutes. A
  directory that locks at 10 failures and forgets them after 15 minutes never locks because of this process
  alone. Four conditions apply:
  - The directory counts each sending at most once, and never the accepted one. It counts a failure
    within a minute of the end of the attempt, or never.
  - It forgets after 15 quiet minutes. For a longer time, set `-password-pause` to that time plus 2
    minutes. For a lock at four failures or fewer, set `-password-tries` below that number.
  - The proxy is not restarted, and no second one uses the account. Each restart and each further
    process adds up to `-password-tries` failures.
  - The counter of the directory is clear at the start, and nobody else fails to log in. Failures from
    elsewhere add to the four. One during the pause keeps the directory from forgetting them.
- With `-password-tries 0` no such number exists. If answers of the KDC get lost, a wrong password can cost
  failed logons in each attempt: up to 33 attempts in 15 minutes. Two wrong values that take turns in the
  file can then lock the account.
- Whoever saves four wrong passwords in a row and then the right one has to wait or restart the proxy. The
  same happens after four logins whose answers were lost.
- The proxy logs in again when 5/6 of the lifetime of its TGT have passed, while requests go on. So it can
  report a wrong password while everything still works.
- The proxy holds its tickets in memory until they end. Whoever can read the memory of the process can use
  them. The password is there only during a login, unless it was typed at the start or a KDC has rejected it.
- An upstream proxy that refuses everything causes at most one refresh in each `-cb-timeout`. It comes on top
  of the attempts that get a ticket when none is held.
- A restart forgets which password was rejected and how many tries were made. A supervisor that restarts
  the proxy again and again removes this protection.
- 500 with `proxy_configuration_error` means that somebody has to correct the password, its file, `-user`,
  `-realm` or `-spn`. 503 with `Retry-After` means that the proxy tries again after that time. With a wrong
  `-user` the two take turns, because an open breaker hides the cause for `-cb-timeout`.
- A forged error, or a new password that has not reached every KDC, can stop a good value. A restart
  clears it.
