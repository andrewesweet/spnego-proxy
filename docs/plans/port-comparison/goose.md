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

| Host | Used for | Goose, commit `939062aa` |
| --- | --- | --- |
| VPS | the language thread, builds and checks | installed, 30 samples pass |
| Bravo | the lab thread, U7 material | installed, 30 samples pass |
| Laptop, WSL | races and the U7 containers | installed, 30 samples pass |

- **Pinned to commit `939062aadc8cc6665e9947b2eaf7f3f89cd00f36`** (28 December 2026), 142 commits after the tag v2026.7.
  The project has added 111 test programs since that tag. With the tag, 31 of them print something wrong or crash. With
  the commit, 16 do, and the project marks those as known. One defect of the tag would have hit the port directly: a
  coroutine that keeps a local array over a `yield` read a wrong value.
- **What speaks against the commit:** its checks on Linux, macOS and Windows pass, but the job with the address and
  undefined-behaviour sanitizers fails. The port avoids the
  [patterns that are still wrong](../../../spikes/goose/README.md#compiler).
- **The version is frozen now**, like those of the others.
- **One file for all hosts, built from source.** All three run Ubuntu 24.04 with glibc 2.39. The file has the SHA-256
  `7ab4695e19faf9c9b75950e024b9bbb67823bfc2c67e7bc7f53546d3526d1cf5`.
- **No other place is touched.** Each version has its folder in `~/.local/share/goose-toolchain/`. The lab calls it by
  its full path. v2026.7 stays beside it.
- **C is compiled by clang 20**, as for Blood, with `--cc /usr/bin/clang-20`. The default would be gcc.
- `lab/toolchains.json` and `lab/contestants/goose.json` get their entries with the first commit of the port. Until then
  `lab check` must not ask for Goose.
- The U7 containers have no network. They get the folder mounted read-only, with `GOOSE_HOME` in the container.

## Can it work at all?

Yes. [`spikes/goose`](../../../spikes/goose/README.md) answers it with programs, measured on the VPS:

| Condition | Result |
| --- | --- |
| An event loop on epoll serves 1,000 tunnels | 4,096 tunnels in one thread, 6.8 MB of memory |
| Kerberos login and token | login 7 ms, 26 µs for each token |
| A failed run-time check spares the other connections | a new worker takes over the sockets, 4.8 ms at worst |
| Address space | 4.3 GB for 8 workers with stacks of 16 MB, 381 GB with the usual 2 GB |
| Tunnel bytes stay in the kernel | 0.13 s of CPU for each GiB with `splice`, 0.29 s with a copy |
| TLS to an upstream | 200 sessions that verify the name |

Two things follow for the port:

- It is built with `--stack-reserve 16M`.
- An overflow of a stack, a call of `exit()` or a bad pointer in a library still ends the whole process. The defect hunt
  counts that as what it is, a crash.

## What will be compared

The rule for all ports holds here too: [own code in the own language](optimise.md#own-code-in-the-own-language). The
test found no C function that the port needs, so there is no exception to decide. Goose binds the libraries by name and
checks no header, so a test compares its structures with the C headers.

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
3. The test above.
4. Baseline against the contract: all wire demands, native checks and traces. Steps 1 to 4 are done.
5. Private round, then the shared ideas, then the second round. Finished on 30 December 2026: results of
   [round one](results-goose-round-one.md) and [round two](results-last-exchange.md).
6. Final race with four languages, then U7.
