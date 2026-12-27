#!/usr/bin/env python3
"""Run all bounded checks. Set TLA2TOOLS to the jar and put java on PATH."""
import csv
import json
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAFE = "Streams Admission Success Barrier Retry Refusal Buffer Ends Pool Process Full Deadline Logged"


def inputs(c):
    replay = c.name.startswith("trace-")
    base = "Sockets" if replay else "Tunnel"
    spec = "Replay" if replay else ("Spec" if c.properties == "Order Clocks" else "FairSpec")
    script = ", ".join(map(json.dumps, c.path.split()))
    module = f"---- MODULE Run ----\nEXTENDS {base}\nScript == <<{script}>>\n"
    module += c.definitions.replace(r"\n", "\n") + "\n"
    inv = SAFE
    if c.goal:
        module += f"Miss == ~(pc=Len(Path) /\\ ({c.goal}))\n"
        inv += " Miss"
    if replay:
        inv += " NoMatch"
    settings = dict(N=int(c.N), B=int(c.B), M=int(c.M), Mode=c.mode, Link=c.link,
                    R="R" in c.clocks, S="S" in c.clocks, Steps=sum(map(int, re.findall(r"\d", c.clocks))), T="T" in c.clocks, K=int("K" in c.clocks), Fault=c.fault, Trace=c.trace=="1")
    if replay:
        settings["Recording"] = c.name
    cfg = f"SPECIFICATION {spec}\nCONSTANTS\n"
    for key, value in settings.items():
        val = str(value).upper() if isinstance(value, bool) else json.dumps(value)
        cfg += f"  {key} = {val}\n"
    cfg += "  Features = {" + ", ".join(map(json.dumps, c.features.split())) + "}\n"
    cfg += f"  Path <- Script\nINVARIANT {inv}\nPROPERTY {c.properties}\n"
    return module + "====\n", cfg


def verdict(result, prefix):
    log = result.stdout
    if result.returncode == 0 and "No error has been found" in log:
        depth = re.search(r"depth of the complete state graph search is (\d+)", log)
        return "pass" if depth and int(depth[1]) > prefix else "unreached"
    if re.search(r"Error: Assumption .* of module Tunnel is false", log):
        return "bound"
    if "Temporal properties were violated" in log or re.search(r"Temporal property \w+ was violated", log):
        return "temporal"
    match = re.search(r"Error: (?:Invariant|Action property|Property) (\w+) is violated", log)
    if match:
        return "witness" if match[1] == "Miss" else match[1]
    return "error"


def check(c):
    with tempfile.TemporaryDirectory() as tmp:
        wd = Path(tmp)
        for src in ("Tunnel.tla", "Sockets.tla"):
            shutil.copyfile(ROOT / src, wd / src)
        module, cfg = inputs(c)
        (wd / "Run.tla").write_text(module)
        (wd / "Run.cfg").write_text(cfg)
        cmd = ["nice", "-n", "10", os.environ.get('JAVA','java'), "-Xmx3g", "-XX:ActiveProcessorCount=1",
               "-XX:TieredStopAtLevel=1", "-XX:+UseParallelGC", f"-Djava.io.tmpdir={wd}",
               "-cp", str(jar), "tlc2.TLC", "-lncheck", "final", "-workers", "1",
               "-deadlock", "-fp", "0", "-seed", "17", "-config", "Run.cfg", "Run"]
        result = subprocess.run(cmd, cwd=wd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        got = verdict(result, len(c.path.split()))
        ok = got == c.want
        print(c.name, got, "" if ok else f"wanted {c.want}\n{result.stdout[-1200:]}", flush=True)
        return ok


if __name__ == "__main__":
    from collections import namedtuple
    jar = Path(os.environ.get("TLA2TOOLS", "")).resolve()
    if not jar.is_file():
        raise SystemExit("Set TLA2TOOLS to the tla2tools.jar file")
    with (ROOT / "cases.tsv").open() as source:
        rows = csv.reader(source, delimiter="\t", quoting=csv.QUOTE_NONE)
        Case = namedtuple("Case", next(rows))
        cases = [Case(*row) for row in rows]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(check, cases))
    print(f"{sum(results)}/{len(results)} matched")
    raise SystemExit(0 if results and all(results) else 1)
