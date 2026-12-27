#!/usr/bin/env python3
"""Check the form of the rule files and that every RFC quotation is word for word.

A quotation is a Markdown block quote whose first line is `> [RFC 9110 §9.3.6]`.
`[...]` marks words left out. The words left out of a sentence may not hold a
negation, an exception or a requirement keyword, because then the quotation could
say what the RFC does not. Run fetch-rfcs.sh first.
"""

import functools
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEAD = re.compile(r"^\[RFC (\d+) §([\d.]+|[A-Z](?:\.\d+)*|Priority)\]\s*(.*)$")
RULE = re.compile(r"^### ([A-Z][A-Z-]*-\d+)\b")
FIELDS = ("Source", "Level", "Reading", "Rule", "Freedom", "Broken by", "Undecided")
# Page breaks of the older RFCs: a footer, a form feed and a running header.
PAGE = re.compile(r"\n+[^\n]*\[Page \d+\]\s*(?:RFC ?\d+[^\n]*\n+)?|\f")
# RFC 1122 indents its deeper headings. Elsewhere only headings start at the margin.
TITLE = re.compile(
    r"^(?:(?:Appendix )?((?:\d+|[A-Z])(?:\.\d+)*)\.?  ?\S.*"
    r"|(?<=\n\n)[ ]+(\d+(?:\.\d+)+)\.?  ?[A-Z].*"
    r"|(?=\S)(?!\d+\.).+)$",
    re.MULTILINE,
)
END = re.compile(r"[.!?:][\")]*\s")
WEIGHTY = re.compile(
    r"\b(?:not|no|never|cannot|neither|nor|none|without|except|unless|only|if"
    r"|must|should|shall|may|required|recommended|optional)\b",
    re.IGNORECASE,
)


def squash(text: str) -> str:
    return re.sub(r"(?<=\w)- (?=\w)", "-", " ".join(text.split()))


def manifest() -> dict[str, str]:
    lines = (HERE / "rfc.sha256").read_text("utf-8").split("\n")
    return {name: digest for digest, name in (x.split() for x in lines if x)}


@functools.cache
def sections(number: str) -> dict[str, str]:
    name = f"rfc{number}.txt"
    raw = (HERE / "rfc" / name).read_bytes()
    if manifest().get(name) != hashlib.sha256(raw).hexdigest():
        raise ValueError(f"{name} is not the file that rfc.sha256 names")
    text = PAGE.sub("\n\n", raw.decode("utf-8-sig"))
    # RFC 2782 has named fields instead of numbered sections.
    if number == "2782":
        priority = text.split("\n   Priority\n", 1)[1].split("\n   Weight\n", 1)[0]
        return {"Priority": squash(priority)}
    heads = [h for h in TITLE.finditer(text) if "....." not in h[0]]
    found: dict[str, str] = {}
    for head, after in zip(heads, [*heads[1:], None]):
        if section := head[1] or head[2]:
            body = text[head.start() : after.start() if after else len(text)]
            found[section] = found.get(section, "") + "\n" + body
    return {section: squash(body) for section, body in found.items()}


def compare(words: str, body: str) -> str | None:
    """Say what is wrong with the quotation, or nothing."""
    parts = [p for p in map(squash, words.split("[...]")) if p]
    if not parts:
        return "empty quotation"
    at = body.find(parts[0])
    if at < 0:
        return f"not in the section: {parts[0]!r}"
    at += len(parts[0])
    for part in parts[1:]:
        start = body.find(part, at)
        if start < 0:
            return f"not in the section, or not in this order: {part!r}"
        left_out = body[at:start]
        ends = list(END.finditer(body[at - 2 : start]))
        # Whole sentences may go. What is left of a sentence must be harmless.
        if ends:
            first, last = ends[0].start() + at - 1, ends[-1].end() + at - 2
            left_out = body[at : max(at, first)] + " | " + body[last:start]
        if heavy := WEIGHTY.search(left_out):
            return f"[...] hides {heavy[0]!r} before {part[:40]!r}"
        at = start + len(part)
    return None


def problems(path: Path, seen: set[str], counts: list[int]):
    lines = [*path.read_text("utf-8").split("\n"), "", "### "]
    block: list[str] = []
    start = 0
    rule, rule_line, body, quoted = "", 0, "", False
    for number, line in enumerate(lines, 1):
        if line.startswith(">"):
            start = start or number
            block.append(line[1:].strip())
            continue
        if block:
            if line.strip():
                yield number, "a quotation needs an empty line after it"
            counts[0] += 1
            quoted = True
            if head := HEAD.match(" ".join(block)):
                rfc, section, words = head.groups()
                try:
                    if fault := compare(words, sections(rfc)[section]):
                        yield start, f"RFC {rfc} §{section}: {fault}"
                except KeyError:
                    yield start, f"RFC {rfc} has no section {section}"
                except (OSError, ValueError) as error:
                    yield start, str(error)
            else:
                yield start, "a quotation needs `[RFC n §x]` first"
            block, start = [], 0
        if re.match(r"\s*(?:```|~~~)|\s+>|\s*(?:[-*+]|\d+\.)\s+>", line):
            yield number, "code fences and indented quotations are not checked"
        if line.startswith("#"):
            if rule:
                for field in FIELDS:
                    if f"\n**{field}:**" not in body:
                        yield rule_line, f"{rule} has no {field}"
                if "\n**Source:** RFC" in body and not quoted:
                    yield rule_line, f"{rule} names an RFC and quotes none"
            found = RULE.match(line)
            rule, rule_line = (found[1] if found else ""), number
            body, quoted = "", False
            if line.startswith("### ") and line != "### " and not found:
                yield number, "not the heading of a rule"
            if rule:
                if rule in seen:
                    yield number, f"{rule} is defined twice"
                seen.add(rule)
        body += "\n" + line


def main() -> int:
    paths = [Path(a) for a in sys.argv[1:]] or sorted((HERE / "rules").glob("*.md"))
    seen: set[str] = set()
    counts = [0]
    bad = 0
    for path in paths:
        for line, fault in problems(path, seen, counts):
            bad += 1
            print(f"{path}:{line}: {fault}")
    print(f"{counts[0]} quotations, {len(seen)} rules, {bad} problems")
    return bool(bad or not counts[0])


if __name__ == "__main__":
    sys.exit(main())
