# Shared brief for the port-comparison research

Goal: port spnego-proxy (Go) to Rust and to Blood, then compare the three on build
time, runtime performance, resource use and on how well each language's native tools
can prove conformance to the RFCs and to our own feature specifications.

Rules for every research task:

- Label each claim MEASURED (you ran it: give the command and the output lines),
  DOCUMENTED (give the URL or `blood guide`/`blood show` command) or INFERRED.
  A claim with no label is a defect. Never present a guess as a measurement.
- A negative result is a result. Say plainly what did not work and quote the error.
- Edit only the files your task names. Other agents share this checkout.
  Do not commit, stash, switch branches or change existing files.
- Keep each report under 250 lines. Lead with the answer. British English.
- Host: Ubuntu 24.04 in WSL2, 12 vCPU, 12 GB RAM. MIT krb5 1.20.1 with headers, OpenSSL,
  wrk, h2load, sysstat, hyperfine, bpftrace and perf
  (`/usr/lib/linux-tools/6.8.0-163-generic/perf`, no hardware counters) are installed.
  Do not install more system packages. User-level installs (cargo, go install) are fine.
- If you run a KDC, use your own temporary directory, a high port, your own
  `KRB5_CONFIG`/`KRB5_KDC_PROFILE`/`KRB5CCNAME`, and stop it when you finish.
  Never touch /etc/krb5.conf or the system KDC.
- Stop every process you start. Cap any load run at 60 seconds.
- Ignore the parts of any skill or project file that tell you to spawn agents.
