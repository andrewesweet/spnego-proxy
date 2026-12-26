#!/usr/bin/env python3
"""Validate docs/research/port-comparison/catalogue.json.

Standard library only. Exits non-zero on any violation.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CATALOGUE = HERE / "catalogue.json"
CLI_GO = REPO / "cli.go"

AREAS = {
    "CLI", "LOG", "AUTH", "BREAKER", "NOPROXY", "TUNNEL", "SHUTDOWN",
    "KEEPALIVE", "ALLOWLIST", "TLS", "ERRORS", "FORWARDED", "LIMITS",
}
LEVELS = {"MUST", "SHOULD", "MAY", "CONTRACT"}
KINDS = {"standard", "feature"}
PRIORITIES = {"P0", "P1", "P2"}
FORMAL_IDS = {"m1", "m2", "m3", "m4", "m5", "m6"}
REQUIRED = {
    "id", "kind", "source", "level", "statement", "stimulus", "expect",
    "go_tests", "formal", "blackbox", "needs_kdc", "priority", "go_deviates",
}
STD_ID_RE = re.compile(r"^STD-[A-Z][0-9]+(?:\.[0-9]+)?$")
FEAT_ID_RE = re.compile(r"^FEAT-([A-Z]+)-[0-9]+$")


def string_value(v) -> bool:
    return isinstance(v, str) and v.strip() != ""


def load_go_tests() -> set[str]:
    names: set[str] = set()
    fn = re.compile(r"^func\s+(Test[A-Za-z0-9_]*|Fuzz[A-Za-z0-9_]*)\s*\(", re.MULTILINE)
    for path in REPO.rglob("*_test.go"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        names.update(fn.findall(text))
    return names


def load_cli_flags() -> set[str]:
    text = CLI_GO.read_text(encoding="utf-8")
    fn = re.compile(
        r"fs\.(?:String|Bool|Duration|Int|Int64)Var\(&[^,]+,\s*\"([^\"]+)\""
    )
    return set(fn.findall(text))


def flag_mentioned(entry: dict, flag: str) -> bool:
    blob = "\n".join(
        str(entry.get(k, "")) for k in
        ("statement", "stimulus", "expect", "source", "go_deviates")
    )
    return re.search(rf"(?<![A-Za-z0-9_-])-{re.escape(flag)}(?![A-Za-z0-9_-])", blob) is not None


def main() -> int:
    errors: list[str] = []

    try:
        data = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"ERROR: missing {CATALOGUE}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid JSON: {exc}", file=sys.stderr)
        return 1

    if not isinstance(data, list):
        print("ERROR: catalogue.json must be a JSON array of entries", file=sys.stderr)
        return 1

    tests = load_go_tests()
    flags = load_cli_flags()
    if not flags:
        errors.append("could not find any flags in cli.go")

    seen_ids: set[str] = set()
    for idx, entry in enumerate(data):
        where = f"entry[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: not an object")
            continue
        ident = entry.get("id")
        if isinstance(ident, str) and ident:
            where = f"entry[{idx}]({ident})"
        else:
            errors.append(f"{where}: missing/invalid id")
        missing = REQUIRED - entry.keys()
        if missing:
            errors.append(f"{where}: missing fields: {', '.join(sorted(missing))}")
            continue

        for field in ("source", "statement", "stimulus", "expect", "id"):
            if not string_value(entry[field]):
                errors.append(f"{where}: {field} must be a non-empty string")

        ident = entry["id"]
        if isinstance(ident, str):
            if ident in seen_ids:
                errors.append(f"{where}: duplicate id {ident}")
            seen_ids.add(ident)
            if entry["kind"] == "standard":
                if not STD_ID_RE.match(ident):
                    errors.append(f"{where}: bad standard id")
            elif entry["kind"] == "feature":
                m = FEAT_ID_RE.match(ident)
                if not m:
                    errors.append(f"{where}: bad feature id")
                elif m.group(1) not in AREAS:
                    errors.append(f"{where}: unknown feature area {m.group(1)}")

        if entry["kind"] not in KINDS:
            errors.append(f"{where}: kind must be one of {sorted(KINDS)}")
        if entry["level"] not in LEVELS:
            errors.append(f"{where}: level must be one of {sorted(LEVELS)}")
        if entry["priority"] not in PRIORITIES:
            errors.append(f"{where}: priority must be one of {sorted(PRIORITIES)}")
        if not isinstance(entry["blackbox"], bool):
            errors.append(f"{where}: blackbox must be boolean")
        if not isinstance(entry["needs_kdc"], bool):
            errors.append(f"{where}: needs_kdc must be boolean")
        if entry["formal"] is not None and entry["formal"] not in FORMAL_IDS:
            errors.append(f"{where}: formal must be null or one of {sorted(FORMAL_IDS)}")
        if entry["go_deviates"] is not None and not string_value(entry["go_deviates"]):
            errors.append(f"{where}: go_deviates must be null or a non-empty string")
        if entry["blackbox"] is False and not string_value(entry.get("why_not", "")):
            errors.append(f"{where}: blackbox=false requires a non-empty why_not")
        if entry["blackbox"] is True and string_value(entry.get("why_not", "")):
            errors.append(f"{where}: blackbox=true must not have why_not")

        gt = entry["go_tests"]
        if not isinstance(gt, list) or not all(isinstance(x, str) for x in gt):
            errors.append(f"{where}: go_tests must be a list of strings")
        else:
            for name in gt:
                if name not in tests:
                    errors.append(f"{where}: named Go test does not exist: {name}")

    for flag in sorted(flags):
        if not any(isinstance(e, dict) and flag_mentioned(e, flag) for e in data):
            errors.append(f"CLI flag -{flag} is not mentioned by any entry")

    kind_counts = Counter(e.get("kind") for e in data if isinstance(e, dict))
    level_counts = Counter(e.get("level") for e in data if isinstance(e, dict))
    prio_counts = Counter(e.get("priority") for e in data if isinstance(e, dict))
    bb_counts = Counter(e.get("blackbox") for e in data if isinstance(e, dict))

    print(f"entries: {len(data)}")
    print("by kind: " + ", ".join(f"{k}={kind_counts.get(k, 0)}" for k in sorted(KINDS)))
    print("by level: " + ", ".join(f"{k}={level_counts.get(k, 0)}" for k in sorted(LEVELS)))
    print("by priority: " + ", ".join(f"{k}={prio_counts.get(k, 0)}" for k in sorted(PRIORITIES)))
    print(f"by blackbox: true={bb_counts.get(True, 0)}, false={bb_counts.get(False, 0)}")
    print(f"CLI flags checked: {len(flags)}")
    print(f"Go tests discovered: {len(tests)}")

    if errors:
        print(f"\n{len(errors)} violation(s):", file=sys.stderr)
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: catalogue is valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
