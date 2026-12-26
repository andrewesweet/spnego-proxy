#!/usr/bin/env python3
"""Check that every RFC quotation in the rule files is word for word.

A quotation is a Markdown block quote whose first line is `> [RFC 9110 §9.3.6]`.
`[...]` marks words left out. Everything else must appear in the RFC, in order,
inside the section named. Run fetch-rfcs.sh first.
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEAD = re.compile(r"^\[RFC (\d+) §([\d.]+|[A-Z](?:\.\d+)*)\]\s*(.*)$")
RULE = re.compile(r"^### ([A-Z]+-\d+)\b")
# Page breaks of the older RFCs: a footer, a form feed and a running header.
PAGE = re.compile(r"\n+[^\n]*\[Page \d+\]\s*(?:RFC ?\d+[^\n]*\n+)?|\f")
# RFC 1122 indents its deeper headings.
TITLE = re.compile(
    r"^(?:(?:Appendix )?((?:\d+|[A-Z])(?:\.\d+)*)\.?  ?|[ ]+(\d+(?:\.\d+){2,})  )\S.*$",
    re.MULTILINE,
)


def squash(text: str) -> str:
    return " ".join(text.split())


def sections(number: str) -> dict[str, str]:
    text = PAGE.sub("\n\n", (HERE / "rfc" / f"rfc{number}.txt").read_text("utf-8"))
    heads = [h for h in TITLE.finditer(text) if "....." not in h[0]]
    found: dict[str, str] = {}
    for head, after in zip(heads, [*heads[1:], None]):
        body = text[head.start() : after.start() if after else len(text)]
        name = head[1] or head[2]
        found[name] = found.get(name, "") + "\n" + body
    return found


def quotes(path: Path):
    block: list[str] = []
    start = 0
    for number, line in enumerate([*path.read_text("utf-8").splitlines(), ""], 1):
        if line.startswith(">"):
            start = start or number
            block.append(line[1:].strip())
        elif block:
            yield start, " ".join(block)
            block, start = [], 0


def main() -> int:
    paths = [Path(a) for a in sys.argv[1:]] or sorted((HERE / "rules").glob("*.md"))
    cache: dict[str, dict[str, str]] = {}
    bad = count = 0
    seen: dict[str, Path] = {}
    for path in paths:
        for line in path.read_text("utf-8").splitlines():
            if rule := RULE.match(line):
                if rule[1] in seen:
                    bad += 1
                    print(f"{path}: rule {rule[1]} is defined twice")
                seen[rule[1]] = path
        for line, block in quotes(path):
            count += 1
            head = HEAD.match(block)
            if not head:
                bad += 1
                print(f"{path}:{line}: a quotation needs `[RFC n §x]` first")
                continue
            number, section, words = head.groups()
            try:
                body = squash(cache.setdefault(number, sections(number))[section])
            except (KeyError, FileNotFoundError):
                bad += 1
                print(f"{path}:{line}: RFC {number} has no section {section}")
                continue
            at = 0
            for part in filter(None, map(squash, words.split("[...]"))):
                at = body.find(part, at)
                if at < 0:
                    bad += 1
                    print(f"{path}:{line}: not in RFC {number} §{section}: {part!r}")
                    break
                at += len(part)
            if not squash(words.replace("[...]", "")):
                bad += 1
                print(f"{path}:{line}: empty quotation")
    print(f"{count} quotations, {len(seen)} rules, {bad} problems")
    return bool(bad or not count)


if __name__ == "__main__":
    sys.exit(main())
