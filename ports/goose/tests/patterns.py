#!/usr/bin/env python3
"""Finds the source patterns that Goose 939062aa compiles wrongly.

    patterns.py FILE...     exit 1 if a file has one
    patterns.py --self      proves that each pattern is found

The names are those of the expected failures in the compiler's own tests at that
commit. Each rule here is stricter than the fault: it forbids a form that the
faulty programs share, and that the proxy does without.

Not looked for, because the compiler or the C compiler refuses them by itself:
never_returns_logical_operand, never_returns_slice_element. Not looked for,
because only the order of two failed checks is wrong: index_assignment_order,
scaled_array_operand_order.
"""
import re
import sys

TOKEN = re.compile(r"""
    (?P<comment>//[^\n]*) | (?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<word>[A-Za-z_]\w*|\d[\w]*) | (?P<op>\.=|=>|->|==|!=|<=|>=|\.\.|::|&&|\|\||[^\s\w])
""", re.X)
EXITS = {"return", "break", "continue"}


def tokens(text):
    out = []
    for m in TOKEN.finditer(text):
        if m.lastgroup == "comment":
            continue
        word = '""' if m.lastgroup == "string" else m.group()
        out.append((word, text.count("\n", 0, m.start()) + 1))
    return out


def statement_end(toks, i):
    """The index of the ; that ends the statement at i."""
    depth = 0
    for k in range(i, len(toks)):
        t = toks[k][0]
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
            if depth < 0:
                return k
        elif t == ";" and depth == 0:
            return k
    return len(toks)


def exits(toks):
    """An exit inside an expression that builds an array or a later result."""
    open_brackets = []
    for i, (t, line) in enumerate(toks):
        if t in ("(", "[", "{"):
            open_brackets.append(t)
        elif t in (")", "]", "}"):
            open_brackets.pop()
        if t in EXITS or t == "defer":
            if "(" in open_brackets or "[" in open_brackets:
                yield line, f"{t} inside brackets"
        if t == "break" and toks[i + 1][0] != ";":
            yield line, "break with a value"
        if t == "return":
            inner = [x[0] for x in toks[i + 1:statement_end(toks, i)]]
            if EXITS & set(inner):
                yield line, "exit inside a return"
            if inner[-2:-1] == ["from"] and inner[-1].isidentifier():
                yield line, "return from another function"


def rebinding(toks):
    """A reference or a slice that gets a new target."""
    for i, (t, line) in enumerate(toks):
        if t == ".=" and toks[i - 2][0] not in ("let", "var"):
            yield line, "reference bound anew"
        if t == "var":
            decl = [x[0] for x in toks[i:statement_end(toks, i)]]
            if decl[2:3] == [":"]:
                kind = decl[3:decl.index("=")] if "=" in decl else decl[3:]
                if "".join(kind).endswith("[:]"):
                    yield line, "slice in a variable"
            elif decl[-1] == "]" and ".." in decl and re.search(r"[\w\])]\[[^\[\]]*\.\.[^\[\]]*\]$", "".join(decl)):
                yield line, "slice in a variable"
        if t == "for":
            k = i
            while toks[k][0] not in ("in", "{"):
                k += 1
            if toks[k + 1][0] == "if" or [x[0] for x in toks[k + 1:k + 3]] == ["(", "if"]:
                yield line, "for over a branch value"


def rows(toks):
    """An array that grows and has rows of a constant length."""
    flat = " ".join(t for t, _ in toks)
    for m in re.finditer(r"\w \[ \w+ \] \[ (>|:|\.\.)", flat):
        yield toks[flat.count(" ", 0, m.start())][1], "rows of constant length in a slice or an array that grows"


def never_returns(toks):
    """A function with results that ends in exit or abort instead of a return."""
    for i, (t, line) in enumerate(toks):
        if t != "fn":
            continue
        k = i
        while k < len(toks) and toks[k][0] not in ("{", ";", "="):
            k += 1
        if k == len(toks) or toks[k][0] != "{" or "->" not in [x[0] for x in toks[i:k]]:
            continue
        depth, last = 0, k + 1
        for e in range(k, len(toks)):
            x = toks[e][0]
            depth += (x in "{([") - (x in "})]")
            if depth == 0:
                break
            if depth == 1 and x == ";" and toks[e + 1][0] != "}":
                last = e + 1
        if toks[last][0] in ("abort", "exit"):
            yield line, "function with a result that never returns"


def check(text):
    toks = tokens(text)
    for rule in (exits, rebinding, rows, never_returns):
        yield from rule(toks)


WRONG = {
    "exit_bare_break_past_return": "fn f(c: bool) -> i64[>..] { block { return [2, if c { break; } else { 3 }]; } return [9]; }",
    "exit_break_from_second_result": "fn f() -> i64[>..], i64 { loop { return [1, 2], if true { break; } else { 3 }; } return [5], 6; }",
    "exit_break_past_return": "fn f(c: bool) -> i64[>..] { return [1, block { return [7, if c { break 5; } else { 8 }]; }, 6]; }",
    "exit_break_replaces_result": "fn f() -> i64[>..], i64 { return block { return [1], if true { break [9]; } else { 2 }; }, 7; }",
    "exit_continue_past_break_value": "fn f() { let v: i64[>..] = loop { k += 1; break [k, if k < 3 { continue; } else { 99 }]; }; }",
    "exit_return_from_in_second_result": "fn fail() -> i64 { return [40], 41 from g; }",
    "exit_return_from_second_result": "fn two(c: bool) -> i64[>..], i64 { return [1], if c { return [7, 8], 9; } else { 2 }; }",
    "exit_return_past_return_from": "fn g(c: bool) -> i64 { return [7, 8, if c { return 5; } else { 2 }] from w; }",
    "for_repointed_branch_value": "fn f() { for x in (if c { s } else { t }) { g(x); } }",
    "for_repointed_slice_element": "fn f() { var t = c[..]; for x in t[0] { t = d[..]; } }",
    "for_repointed_call_index": "fn f() { var r .= a; for x in r[one()] { r .= b; } }",
    "for_repointed_call_result": "fn f() { for x in pick() { r .= b; } }",
    "bce_for_rebound_row": "fn f() { var s: i64[:] = a; for x in s { s = b; } }",
    "bce_defer_rebound": "fn f() { var r .= a; defer print(r[0]); r .= b; }",
    "bce_fixed_row_length": "fn f(rows: u8[4][>..]&) -> i64 { rows[0].len }",
    "compare_reference_before_defer": "fn f() { print(get() == ({ defer a[0] = 9; copy(a) })); }",
    "never_returns_forwarded_results": 'fn stop() -> bool[2], i64 { say(1); abort("stopped"); }',
}
RIGHT = """
fn f(a: const u8[:], n: i64) -> i64, bool {
    let part = a[1..n];
    let r .= table[0];
    var b: u8[..4] = [];
    for x in a[..n] { if x == 1 { continue; } if x == 2 { break; } g(x, a[..2]); }
    guard n > 0 else { return 0, false; }
    let kind = match n { 1 => A, _ => { return 1, true; }, };
    if n < 0 { abort("negative"); }
    return if n == 1 { 2 } else { 3 }, true;
}
"""


def prove():
    missed = [name for name, text in WRONG.items() if not list(check(text))]
    noise = list(check(RIGHT))
    for name in missed:
        print("not found:", name)
    for line, why in noise:
        print(f"found in right code, line {line}: {why}")
    return not missed and not noise


def main():
    if sys.argv[1:] == ["--self"]:
        return 0 if prove() else 1
    found = 0
    for name in sys.argv[1:]:
        with open(name, encoding="utf-8") as f:
            for line, why in check(f.read()):
                print(f"{name}:{line}: {why}")
                found += 1
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
