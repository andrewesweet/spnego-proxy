# Goose joins as the fourth language

[Goose](https://github.com/aardappel/goose) is a memory-safe language without a heap, a garbage collector or `unsafe`.
It compiles to C. The project is four months old, and its standard library has no sockets, TLS or HTTP.

## Decided

1. Goose starts when round five is closed. The final race waits until Goose has had two rounds.
2. Its first round is private. The ideas of the other languages are shared with it after that.
3. It takes part in the defect hunt (U7). The limit rises from 94.5 to about 126 agent hours.

It gets the rules of the others: the frozen contract, the keep rule, acceptance on the laptop, one review by Astra per
round, two to six rounds. The final report says how many rounds each language had.

## The compiler on the hosts

[`lab/tools/goose-toolchain.sh`](../../../lab/tools/goose-toolchain.sh) builds the compiler once from a pinned commit,
installs that same file on every host after a checksum, and tests it. The test builds and runs a program with C of its
own and 30 samples of Goose. It needs nothing that the hosts lack: clang 20, cmake and ninja are there for Blood.

| Host | Used for | Goose v2026.7 |
| --- | --- | --- |
| VPS | the language thread, builds and checks | installed, 30 samples pass |
| Bravo | the lab thread, U7 material | installed, 30 samples pass |
| Laptop, WSL | races and the U7 containers | installed, 30 samples pass |

- **Built from source, not downloaded.** The tag v2026.7 has no binaries, because its two macOS builds failed. Its Linux
  build and tests passed. The last release with binaries is v2026.6.
- **One file for all hosts.** All three run Ubuntu 24.04 with glibc 2.39. v2026.7 is commit
  `6a4acbf24437950c4b6351f7839840149f2415c6`, and the file has the SHA-256
  `e306db1c884e84b7f7a5d02810bd6381845648411526835bcdb3578276309eb3`. The tag is not signed, so the commit is the pin.
- **No other place is touched.** Each version has its folder in `~/.local/share/goose-toolchain/`. The lab calls it by
  its full path. So a second version can be installed beside it, and going back is a change of one line.
- **The version is chosen on the day the thread starts**: the newest tag whose Linux checks pass. `abortfree fn`, which has
  the compiler prove that a function cannot stop the process, came a week after v2026.7. If no tag has it by then, the
  thread may ask for a pinned commit instead. After that the version is frozen, like those of the others.
- **C is compiled by clang 20**, as for Blood, with `--cc /usr/bin/clang-20`. The default would be gcc.
- `lab/toolchains.json` and `lab/contestants/goose.json` get their entries with the first commit of the port. Until then
  `lab check` must not ask for Goose.
- The U7 containers have no network. They get the folder mounted read-only, with `GOOSE_HOME` in the container.

## Before the port: can it work at all?

One day of agent time at most, on the VPS, in `spikes/goose`. It is a go only if all of these hold:

1. A coroutine event loop on epoll serves 1,000 tunnels at once through C functions of our own.
2. A Kerberos login and a token from MIT Kerberos work from Goose.
3. A failed run-time check does not take down the other connections. Goose ends the process at such a check. A worker can
   be contained, but its sockets stay open, so the C side must close them.
4. The address space is enough: each data stack reserves 2 GB.
5. Bytes of a tunnel move without a copy into Goose (`splice` from C), or the loss is measured.

If one fails, the thread reports what is missing, and the user decides.

## What will be compared

The rule for all ports holds here too: [own code in the own language](optimise.md#own-code-in-the-own-language). Goose has
no sockets in its standard library, so the go/no-go test lists each C function that the port cannot do without, and the
operator decides on that list. C may wrap a system or library call, and may not hold protocol logic. The report gives its
lines.

## Races with four languages (proposal)

- **Final race:** each language with its baseline and its final version, so 8 programs. 32 blocks in two sessions of 16,
  overnight.
- **Acceptance races:** 16 blocks once four languages race. Until then 12 stays. A filter race within one language does
  not change.

| Programs | Blocks until every order ran on both CPU masks |
| ---: | ---: |
| 4 | 8 |
| 6 | 12 |
| 8 | 16 |

A race that stops in the middle of such a cycle favours a place in the order. The other reason is Holm's correction. The
final race names 10 pairs (each language against its baseline, and the four final versions against each other). With 18
metrics that makes 180 comparisons. If one side wins every block, the corrected p-value of a comparison is 0.088 at best
with 12 blocks, and 0.0055 with 16. So 12 blocks could never show a win.

## Order

1. Round five closes: acceptance race, merge, results.
2. The version is pinned and installed on the three hosts.
3. The test above, then the thread for Goose.
4. Baseline against the contract: all wire demands, native checks and traces.
5. Private round, then the shared ideas, then the second round.
6. Final race with four languages, then U7.
