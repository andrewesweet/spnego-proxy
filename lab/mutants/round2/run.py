#!/usr/bin/env python3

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


def proxy(name, *patches):
    src = tmp / name
    shutil.copytree(ROOT / "internal", src / "internal")
    for f in [*ROOT.glob("*.go"), ROOT / "go.mod", ROOT / "go.sum"]:
        shutil.copy(f, src)
    for patch in patches:
        subprocess.run(["patch", "-p1", "--quiet", "--batch", "--forward", "-i", HERE / (patch + ".patch")], cwd=src, check=True)
    build(src, src / "proxy")
    return src / "proxy"


def check(label, binary, cases, failures=()):
    report = binary.parent / "report.json"
    result = subprocess.run(
        [lab, "conform", "-bin", binary, "-jobs", "4", "-id", ",".join(sorted(cases)), "-json", report],
        cwd=LAB, stdout=subprocess.PIPE, text=True,
    )
    if not report.exists():
        raise SystemExit(result.stdout or f"{label} exited {result.returncode}")
    got = {row["id"]: row["verdict"] for row in json.loads(report.read_text())["cases"]}
    want = {case: "FAIL" if case in failures else "PASS" for case in cases}
    bad = {case: got.get(case) for case in got.keys() | want.keys() if got.get(case) != want.get(case)}
    if bad:
        wrong.append(label)
        print(f"{label}: WRONG {dict(sorted(bad.items()))}", flush=True)
    else:
        print(f"{label}: {len(got)} right, {len(failures)} expected failures", flush=True)


def trial(group, cases, faults, always=(), narrow=False):
    """Run the unbroken proxy on all cases and each fault on the same cases, or on those that it fails if narrow."""
    cases = set(cases).union(*faults.values())
    check(f"{group}-control", proxy(f"{group}-control", *always), cases)
    for fault, failures in faults.items():
        name = f"{group}/{fault}"
        check(name, proxy(name.replace("/", "-"), *always, name), failures if narrow else cases, failures)


def head():
    trial("head", (), {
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
        "connect-body": {"rule-tunnel-2-content-declared"},
        "both": {"e1-te-cl"},
        "lf": {"request-bare-lf"},
        "no-response-log": {"log-4-event-fields"},
    }, narrow=True)


def direct():
    trial("direct", {"errors-connection-terminated", "errors-14-unparseable-body",
                     "errors-connection-refused-body", "errors-connection-timeout-body"}, {
        "upstream-text": {"errors-direct-terminated", "noproxy-7-refused-connect", "noproxy-7-refused-http",
                          "noproxy-6-malformed-direct", "noproxy-7-direct-dial-timeout"},
    })


def reroute():
    trial("reroute", (), {
        "refuse-connect": {"errors-16-connect-after-direct", "k4-direct-pipelined-connect",
                           "errors-16-route-switch-upstream", "errors-16-forbidden-port"},
        "drop-upstream-connect": {"errors-16-route-switch-upstream"},
        "allow-forbidden-port": {"errors-16-forbidden-port"},
        "accept-portless-authority": {"errors-16-bad-authority"},
    })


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
    trial("via", cases, {"prefix": cases, "always-1.0": cases - ten_only, "always-1.1": ten_only | both})


def lf():
    cases = {"response-lf-" + route for route in ("direct", "upstream", "connect")}
    trial("lf", cases, {"reject": cases, "relay": cases})


def forwarded():
    combo = {"forwarded-3-xff-combos"}
    host = combo | {"h4-xfh-enabled"}
    on = host | {"h3-xfp-enabled"}
    trial("forwarded", (), {
        "drop-when-off": {"h3-xfp-disabled", "h4-xfh-disabled"}, "add-xfp-xfh": on,
        "nominate-after-replace": on - combo, "strip-host-port": host, "set-xff": combo,
    })


def trace():
    screened = {"g1-2-trace-echo-screening"}
    echo = screened | {"g1-2-trace-local"}
    local = echo | {"g1-max-forwards-zero-local"}
    trial("trace", {"g1-max-forwards-forwarded"}, {
        "case-sensitive-screening": local, "filter-by-value": echo,
        "omit-nominated": screened, "leak-header": screened, "keep-continuation": screened,
        "bad-content-length": local, "forwards-trace": local,
        "echo-options": {"g1-2-options-local-exact", "g1-max-forwards-options-zero-local"},
    })


def reuse():
    persistent = set("""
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
        errors-1-place errors-1-pipeline
    """.split())
    boundary = {"errors-1-boundaries"}
    closing = boundary | {"errors-1-interim", "errors-1-mid-chunk"}
    place = {"errors-1-place"}
    trial("reuse", (), {
        "always-close": persistent, "false-open": persistent, "ignore-close": boundary,
        "omit-close": closing, "linger": closing, "after-interim": {"errors-1-interim"},
        "unread": {"errors-1-unread-dial", "errors-1-unread-login", "errors-1-partial-chunk"},
        "shutdown": {"errors-1-shutdown"}, "free-slot": place, "no-deadline": place,
    }, narrow=True)
    check("reuse/consume", proxy("reuse-consume", "reuse/consume"), boundary)


def cli():
    global lab
    src = LAB / "internal/contract/coded_cli_runtime.go"
    alt, overlay = tmp / "runtime.go", tmp / "overlay.json"
    alt.write_text(src.read_text().replace('cc, "0.0.0.0"', 'cc, "127.0.0.2"'))
    overlay.write_text(json.dumps({"Replace": {str(src): str(alt)}}))
    lab = tmp / "lab-cli"
    build(LAB / "cmd/lab", lab, f"-overlay={overlay}")
    second = ("cli/second-loopback",)
    blanks = {"cli-connect-ports-whitespace"}
    warn = {"cli-addr-nonloopback-warning"}
    trial("cli", {"cli-cb-timeout-negative", "cli-connect-ports-default", "d4-2-connect-ports-wildcard"}, {
        "allow-blanks": blanks,
        "allow-empty-ports": blanks | {"cli-connect-ports-no-port", "d4-2-connect-ports-empty"},
        "allow-negative-duration": {"cli-" + flag + "-negative" for flag in
                                    "dial-timeout read-timeout drain-timeout keepalive idle-timeout response-timeout password-pause tunnel-setup-timeout".split()},
        "no-warning": warn, "warning-twice": warn, "warning-always": {"cli-addr-nonloopback-no-warning"},
    }, always=second)
    check("cli/early-warning", proxy("cli-early-warning", *second, "cli/early-warning"), warn)


if __name__ == "__main__":
    os.environ["CGO_ENABLED"] = "0"
    groups = (head, direct, reroute, via, lf, forwarded, trace, reuse, cli)
    unknown = set(sys.argv[1:]) - {group.__name__ for group in groups}
    if unknown:
        raise SystemExit(f"Unknown groups: {sorted(unknown)}")
    wrong = []
    with TemporaryDirectory() as work:
        tmp = Path(work)
        lab = tmp / "lab"
        build(LAB / "cmd/lab", lab)
        for group in groups:
            if len(sys.argv) == 1 or group.__name__ in sys.argv[1:]:
                group()
    if wrong:
        raise SystemExit(f"wrong verdicts: {', '.join(wrong)}")
