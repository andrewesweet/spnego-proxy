#!/usr/bin/env python3
"""Exercise the round-two cases against disposable copies of the Go proxy."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
ROOT = LAB.parent


def build(src, out, *options):
    subprocess.run(["go", "build", *options, "-o", out, "."], cwd=src, check=True)


def check(label, binary, cases, failures=()):
    """Demand a verdict for every case. An expected failure makes the exit status 1."""
    report = tmp / (label + ".json")
    result = subprocess.run(
        [lab, "conform", "-bin", binary, "-jobs", "4", "-id", ",".join(sorted(cases)), "-json", report],
        cwd=LAB, stdout=subprocess.PIPE, text=True,
    )
    if not report.exists():
        raise SystemExit(result.stdout or f"{label} exited {result.returncode}")
    rows = json.loads(report.read_text())["cases"]
    got = {row["id"]: row["verdict"] for row in rows}
    want = {case: "FAIL" if case in failures else "PASS" for case in cases}
    if got != want or set(failures) - set(cases):
        bad = {k for k in got.keys() | want.keys() if got.get(k) != want.get(k)}
        print(result.stdout)
        raise SystemExit(f"{label}: wrong verdicts {sorted(bad)}")
    print(f"{label}: {len(rows)} right, {len(failures)} expected failures", flush=True)


def patched(group, *names):
    src = tmp / group
    if src.exists():
        shutil.rmtree(src)
    src.mkdir()
    for f in [*ROOT.glob("*.go"), ROOT / "go.mod", ROOT / "go.sum"]:
        shutil.copy(f, src)
    shutil.copytree(ROOT / "internal", src / "internal")
    for name in names:
        patch = (HERE if "/" in name else HERE / group) / (name + ".patch")
        subprocess.run(["patch", "-p1", "--quiet", "-i", patch], cwd=src, check=True)
    if group == "cli":
        # Only this copy treats a second loopback address as non-loopback.
        path = src / "main.go"
        marker = "func isLoopbackAddr(addr string) bool {"
        path.write_text(path.read_text().replace(marker, marker +
            '\n if strings.HasPrefix(addr, "127.0.0.2:") { return false }'))
    binary = tmp / "proxy"
    build(src, binary)
    return binary


def head():
    tests = {
        "large": {"limits-2-large-heads"},
        "connect": {"limits-2-later-connect"},
        "contact": {"limits-2-later-connect"},
        "edge": {"limits-2-head-memory", "limits-2-long-target"},
        "target": {"limits-2-long-target"},
        "small": {"limits-2-head-memory"},
        "memory": {"limits-2-head-memory"},
        "partial": {"limits-2-read-timeout-streaming", "keepalive-4-partial-header", "keepalive-4-first-timeout"},
        "head-body": {"e1-te-cl"},
        "early-idle": {"keepalive-3-first-timeout"},
        "late-partial": {"limits-2-read-timeout-streaming"},
        "silent": {"keepalive-3-first-timeout", "keepalive-4-timeout-window"},
        "both": {"e1-te-cl", "rule-tunnel-2-content-declared"},
        "lf": {"request-bare-lf"},
    }
    for fault, cases in tests.items():
        binary = tmp / "head-proxy"
        subprocess.run([HERE / "head/build.sh", binary, fault], check=True)
        check(f"head-{fault}", binary, cases, cases)
    subprocess.run([HERE / "head/build.sh", binary], check=True)
    logs = {"log-4-event-fields"}
    check("head-control", binary, set.union(*tests.values()) | logs)
    check("no-response-log", patched("head", "no-response-log"), logs, logs)


def direct():
    failures = {"errors-direct-terminated", "noproxy-7-refused-connect", "noproxy-7-refused-http",
                "noproxy-6-malformed-direct", "noproxy-7-direct-dial-timeout"}
    cases = failures | {"errors-connection-terminated", "errors-14-unparseable-body",
                        "errors-connection-refused-body", "errors-connection-timeout-body"}
    check("direct-old-text", patched("direct", "reuse/fixed"), cases, failures)
    check("direct-control", patched("direct", "target", "reuse/fixed"), cases)


def reroute():
    faults = {"drop-upstream-connect": "route-switch-upstream",
              "allow-forbidden-port": "forbidden-port", "accept-portless-authority": "bad-authority"}
    same = {"errors-16-connect-after-direct", "k4-direct-pipelined-connect"}
    cases = same | {"errors-16-" + suffix for suffix in faults.values()}
    check("reroute-old", baseline, cases, same)
    check("reroute-control", patched("reroute", "fixed"), cases)
    for fault, suffix in faults.items():
        check(fault, patched("reroute", "fixed", fault), cases, {"errors-16-" + suffix})


def via():
    cases = set("""
        a1-via-request a1-2-via-connect a1-2-via-response a2-loop-other-pseudonym-forwarded
        d1-connect-port-tunnel d7-upstream-connect-rejected
        f2-3-expect-continue-chunked-upstream f2-3-expect-continue
        f2-5-connect-http10-suppress-interim f2-5-connect-interim-reject
        f2-5-connect-interim-success f2-interim-responses-direct f2-interim-responses
        forwarded-1-both forwarded-1-forwarded-only forwarded-1-neither forwarded-1-xff-only
        forwarded-5-duplicate-lines j1-http10-response-direct j1-http10-response-upstream
        keepalive-7-http10-via noproxy-1-cidr-match-and-nonmatch noproxy-3-direct-origin-form
        noproxy-4-direct-connect noproxy-5-forwarding-upstream-only
        tunnel-4-fresh-connect-connection noproxy-4-no-kerberos
    """.split())
    ten_only = {"j1-http10-response-direct", "j1-http10-response-upstream"}
    both = {"keepalive-7-http10-via", "f2-5-connect-http10-suppress-interim"}
    check("via-old", baseline, cases, cases)
    check("via-control", patched("via", "fixed"), cases)
    check("always-1.0", patched("via", "always-1.0"), cases, cases - ten_only)
    check("always-1.1", patched("via", "always-1.1"), cases, ten_only | both)


def cli():
    # No wildcard socket on a shared host. Keep the real startup and wire
    # checks. Only the fixture's choice of address and its classification vary.
    src = LAB / "internal/contract/coded_cli_runtime.go"
    alt = tmp / "runtime.go"
    alt.write_text(src.read_text().replace('cc, "0.0.0.0"', 'cc, "127.0.0.2"'))
    overlay = tmp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(src): str(alt)}}))
    build(LAB / "cmd/lab", lab, f"-overlay={overlay}")
    negative = {"cli-" + flag + "-negative" for flag in
                "dial-timeout read-timeout drain-timeout keepalive idle-timeout response-timeout password-pause tunnel-setup-timeout".split()}
    blanks = {"cli-connect-ports-whitespace"}
    empty = blanks | {"cli-connect-ports-no-port", "d4-2-connect-ports-empty"}
    warn = {"cli-addr-nonloopback-warning"}
    quiet = {"cli-addr-nonloopback-no-warning"}
    cases = negative | empty | warn | quiet | {"cli-cb-timeout-negative", "cli-connect-ports-default",
                                              "d4-2-connect-ports-wildcard"}
    check("cli-old", baseline, cases, empty | negative | warn)
    check("cli-control", patched("cli", "fixed"), cases)
    check("early-warning", patched("cli", "fixed", "early-warning"), warn)
    check("allow-blanks", patched("cli", "fixed", "allow-blanks"), blanks, blanks)
    for fault, failures in {"allow-empty-ports": empty, "allow-negative-duration": negative,
                            "no-warning": warn, "warning-twice": warn, "warning-always": quiet}.items():
        check(fault, patched("cli", "fixed", fault), cases, failures)


def lf():
    cases = {"response-lf-" + route for route in ("direct", "upstream", "connect")}
    check("lf-control", baseline, cases)
    for fault in ("reject", "relay"):
        check("lf-" + fault, patched("lf", fault), cases, cases)


def forwarded():
    off = {"h3-xfp-disabled", "h4-xfh-disabled"}
    combo = {"forwarded-3-xff-combos"}
    host = combo | {"h4-xfh-enabled"}
    on = host | {"h3-xfp-enabled"}
    cases = on | off
    check("forwarded-old", baseline, cases, on)
    check("forwarded-control", patched("forwarded", "fixed"), cases)
    for fault, failures in {"drop-when-off": off, "add-xfp-xfh": on,
                            "nominate-after-replace": on - combo, "strip-host-port": host, "set-xff": combo}.items():
        check(fault, patched("forwarded", "fixed", fault), cases, failures)


def trace():
    screened = {"g1-2-trace-echo-screening"}
    echo = screened | {"g1-2-trace-local"}
    local = echo | {"g1-max-forwards-zero-local"}
    options = {"g1-2-options-local-exact", "g1-max-forwards-options-zero-local"}
    cases = local | options | {"g1-max-forwards-forwarded"}
    check("trace-old", baseline, cases, local)
    check("trace-control", patched("trace", "fixed"), cases)
    for fault, failures in {"case-sensitive-screening": local, "filter-by-value": echo,
                            "omit-nominated": screened, "leak-header": screened, "keep-continuation": screened,
                            "bad-content-length": local, "forwards-trace": local,
                            "echo-options": options}.items():
        check(fault, patched("trace", "fixed", fault), cases, failures)


def reuse():
    # Each selected case actually sends a second request on the socket.
    cases = set("""
        a2-loop-connection-via a2-loop-first-line a2-loop-later-via-line
        a3-proxy-status-error-format b3-2-upstream-407-get
        e2-conflicting-cl-lines-direct e2-conflicting-cl-lines-upstream
        e2-conflicting-cl-list-direct e2-conflicting-cl-list-upstream
        e2-invalid-cl-direct e2-invalid-cl-upstream
        e6-malformed-header-direct e6-malformed-header-upstream
        errors-1-format-loop errors-1-head errors-10-loop-body
        errors-11-invalid-cl-body errors-12-malformed-header-body errors-14-unparseable-body
        f2-unsolicited-101-direct f2-unsolicited-101-upstream j1-http11-status-line
        l1-2-unparseable-upstream limits-4-never-answers-get-direct limits-4-never-answers-get
        noproxy-6-invalid-cl-direct noproxy-6-malformed-direct noproxy-7-refused-http
    """.split())
    boundary = {"errors-1-boundaries"}
    interim = {"errors-1-interim", "errors-1-mid-chunk"}
    place = {"errors-1-place"}
    persistent = cases | place | {"errors-1-pipeline"}
    closing = boundary | interim
    check("reuse-old", patched("reuse", "direct/target"), persistent | closing, persistent)
    unread = {"errors-1-unread-dial", "errors-1-unread-login", "errors-1-partial-chunk"}
    shutdown = {"errors-1-shutdown"}
    check("reuse-control", patched("reuse", "direct/target", "fixed"), persistent | closing | unread | shutdown)
    check("reuse-consumed", patched("reuse", "direct/target", "fixed", "consume"), boundary)
    for fault, failures in {"false-open": persistent, "ignore-close": boundary,
                            "omit-close": closing, "linger": closing,
                            "after-interim": {"errors-1-interim"}, "unread": unread,
                            "shutdown": shutdown, "free-slot": place, "no-deadline": place}.items():
        check(fault, patched("reuse", "direct/target", "fixed", fault), failures, failures)


if __name__ == "__main__":
    os.environ["CGO_ENABLED"] = "0"
    groups = (head, direct, reroute, via, lf, forwarded, trace, reuse, cli)
    unknown = set(sys.argv[1:]) - {group.__name__ for group in groups}
    if unknown:
        raise SystemExit(f"Unknown groups: {sorted(unknown)}")
    with TemporaryDirectory() as work:
        tmp = Path(work)
        lab, baseline = tmp / "lab", tmp / "baseline"
        build(LAB / "cmd/lab", lab)
        build(ROOT, baseline)
        for group in groups:
            if len(sys.argv) == 1 or group.__name__ in sys.argv[1:]:
                group()
