# Shared ideas from Goose's first round

Goose found these alone. It had not seen the ideas or the code of the other ports. For Go, Rust and Blood this list and that of
[round six](ideas-round-six.md) make up the last exchange. [optimise.md](optimise.md) says how a thread answers an idea: adopted, already had
it, tried without a gain, or not practical in this language.

The ratios are new over old with 95 % intervals, from filter races of 12 blocks on the laptop, on one core. System calls and instructions
were counted on a development machine. Goose started without any tuning, so a large ratio here often means that the others had the idea long ago.

| Technique | Counted | Effect | Kept |
| --- | --- | --- | --- |
| Head and content go out in one call. A receive that comes back short ends the reading, without one more call that finds nothing | S1: 8.90 to 6.05 system calls for a request | S1max 1.281 [1.279, 1.292], S1 CPU with the LAN delay 0.921 [0.919, 0.930] | yes |
| Accepted sockets inherit their options, no call asks for what epoll has told, and the last of the four ends of a tunnel is left to `close` | S2: 46.8 to 33.0 system calls for a tunnel | S2 CPU 0.962 [0.940, 0.972], on two cores 0.950 [0.932, 0.977] | yes |
| `splice` for bodies too, through pipes of up to 256 KiB that are opened on demand. A direction uses it once 16 KiB came at once | S4: 34,000 to 9,300 calls for a GiB | S3 CPU 0.319 [0.315, 0.326], S4 CPU 0.408 [0.405, 0.414] | yes |
| Smaller connection slots, and fewer globals that each thread copies | S5: 10.02 to 8.72 MiB with 1,000 tunnels | S5 0.864 [0.863, 0.866] | yes |
| **The service ticket is prepared once.** The proxy builds the authenticator itself, and the keys that Kerberos derives from the key of the ticket are kept with it | S2: 106,625 to 55,700 instructions for a tunnel | S2 CPU 0.926 [0.917, 0.938], on two cores 0.915 [0.899, 0.937], with the LAN delay 0.884 [0.869, 0.895] | yes |
| The key of the password with single steps of SHA-1 from OpenSSL, in a keytab in memory | S8: 74.4 to 21.7 million instructions | S8 0.860 [0.847, 0.876] | yes |
| One pass over a field line, and field names as numbers. The date is written once a second | S1: 20,088 to 14,649 instructions for a request | S1max 1.035 [1.028, 1.042], with a changing field 1.042 [1.035, 1.051]. In an earlier race, without the first idea, 1.022 and 1.032 | yes |
| `TCP_NOTSENT_LOWAT` of 128 KiB for every client. A tunnel with bulk data ends it | S6: 135 to about 70 MiB | S6 peak 0.596 [0.592, 0.599], S6 p99 1.065 [1.004, 1.187] | yes |
| The same without that end for tunnels | S4: 1.32 times as many refused writes | S6 peak 0.592, but S4 CPU 1.044 [1.028, 1.057] | no |

Given up before a race: `malloc_trim` after a login, `TCP_WINDOW_CLAMP`, and a smaller receive buffer on the side of the server.

## Traps that the review found

- **A receive that is believed to be the last hides the end of the connection.** A server that closed right behind its answer got the next
  request, which ended as a 502. Read once more before a connection is used again, if epoll was not asked since.
- **A refused CONNECT whose body breaks in the same receive as its head** must not go on as a tunnel.
- **A key table holds the name of the user with its realm.** After a KDC has named another realm the password has to go to the library again.
- **A key table changes the order of the encryption types** in the next request of the Kerberos library. Give it a key only for the first type.
- **Who builds the authenticator also checks the end of the ticket.** The library did that before, also for a request that had waited.
