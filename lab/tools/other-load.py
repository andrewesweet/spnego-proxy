#!/usr/bin/env python3
"""other-load.py [SECONDS]: names the processes whose bursts would hit a race, and how often they come back

Run it before an acceptance race, with no race and no build in progress. Exit 1 if a run would be hit."""
import glob
import itertools
import sys
import time

HIT = 0.5  # CPU seconds in one burst, as maxGuestSeconds in internal/bench/repeat.go
STEADY = 0.08  # cores; a run of S2 takes 6 s, so this much gives a hit in each run
STEP = 1.0
TICKS = 100


def processes():
    found = {}
    for path in glob.glob("/proc/[0-9]*/stat"):
        try:
            with open(path, errors="replace") as stat:
                line = stat.read()
        except OSError:
            continue
        name, rest = line[line.index("(") + 1:line.rindex(")")], line[line.rindex(")") + 2:].split()
        # Time of ended children counts too, or a short process that comes and goes would not show.
        found[int(line.split()[0])] = (name, int(rest[1]), sum(map(int, rest[11:15])) / TICKS)
    return found


def kernel(found, pid):
    while pid in found and pid != 2:
        pid = found[pid][1]
    return pid == 2


def used(before, after):
    counted = {}
    for pid, (_, parent, seconds) in before.items():
        if pid not in after:  # the nearest ancestor that lives now has the time of the ended child
            while parent in before and parent not in after:
                parent = before[parent][1]
            counted[parent] = counted.get(parent, 0) + seconds
    shares = {}
    for pid, (name, parent, seconds) in after.items():
        spent = seconds - counted.get(pid, 0) - (before[pid][2] if pid in before else 0)
        if spent > 0 and not kernel(after, pid):
            label = f"{name} (parent {after.get(parent, ('?',))[0]})"
            shares[label] = shares.get(label, 0) + spent
    return shares


def split(samples):
    """What each label always uses, in CPU seconds a sample, and the samples without it."""
    labels = {label for _, shares in samples for label in shares}
    steady = {label: sorted(shares.get(label, 0) for _, shares in samples)[len(samples) // 2] for label in labels}
    rest = [(at, {label: spent - steady[label] for label, spent in shares.items() if spent > steady[label]})
            for at, shares in samples]
    return {label: spent for label, spent in steady.items() if spent > 0}, rest


def bursts(samples):
    """Joins neighbouring busy samples, each (time, {label: seconds}), and keeps those of HIT seconds or more."""
    found, open_burst = [], None
    for at, shares in samples:
        if sum(shares.values()) < 0.1:
            open_burst = None
            continue
        if open_burst is None:
            open_burst = (at, {})
            found.append(open_burst)
        for label, seconds in shares.items():
            open_burst[1][label] = open_burst[1].get(label, 0) + seconds
    return [(at, shares) for at, shares in found if sum(shares.values()) >= HIT]


def period(times):
    gaps = sorted(b - a for a, b in itertools.pairwise(times))
    if len(gaps) < 2:
        return None
    middle = gaps[len(gaps) // 2]
    return middle if all(abs(gap - middle) <= 0.2 * middle for gap in gaps) else None


def most(shares):
    return ", ".join(f"{label} {spent:.2f}" for label, spent in sorted(shares.items(), key=lambda item: -item[1])[:3])


def report(found, seconds):
    if not found:
        return f"no burst of {HIT} CPU seconds in {seconds:.0f} s"
    lines = []
    for at, shares in found:
        lines.append(f"{time.strftime('%H:%M:%S', time.localtime(at))}  {sum(shares.values()):5.2f} CPU s  " + most(shares))
    blame = {}
    for _, shares in found:
        for label, spent in shares.items():
            blame[label] = blame.get(label, 0) + spent / sum(shares.values())
    label = max(blame, key=blame.get)
    its = [(at, shares[label]) for at, shares in found if shares.get(label, 0) >= 0.1 * sum(shares.values())]
    every = period([at for at, _ in its])
    lines.append(f"to blame: {label}, {sum(spent for _, spent in its):.2f} CPU s in {len(its)} of {len(found)} bursts, "
                 + (f"one every {every:.0f} s" if every else "no fixed period"))
    return "\n".join(lines)


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 120
    samples, before, end = [], processes(), time.time() + seconds
    while time.time() < end:
        time.sleep(STEP)
        after = processes()
        samples.append((time.time(), used(before, after)))
        before = after
    steady, rest = split(samples)
    found = bursts(rest)
    print(f"steady: {sum(steady.values()) / STEP:.2f} cores " + most(steady))
    print(report(found, seconds))
    sys.exit(1 if found or sum(steady.values()) >= STEADY * STEP else 0)


if __name__ == "__main__":
    main()
