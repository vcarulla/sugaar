#!/usr/bin/env python3
"""Tables of the report (docs/paper): puts together the cases saved by measure-priorities.py.

Usage: evaluate.py [FIGURE.svg] CASES.json...     (the two held-out periods first; then the design ones)
"""
import json, math, random, sys
from collections import defaultdict

figure = sys.argv.pop(1) if sys.argv[1].endswith(".svg") else None
periods = [json.load(open(f)) for f in sys.argv[1:]]
random.seed(1)


def level(a, c, e, high=.1, medium=.01):
    if a and c and e >= high: return 1
    if a and c or e >= high: return 2
    if (a or c) and e >= medium: return 3
    return 4 if a or c else 5


def wilson(k, n, z=1.96):
    p, d = k / n, 1 + z * z / n
    m, r = p + z * z / 2 / n, z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n)
    return f"{(m - r) / d:4.0%}-{(m + r) / d:4.0%}"


def interval(xs):
    ms = sorted(sum(random.choices(xs, k=len(xs))) / len(xs) for _ in range(5000))
    return f"{ms[125]:+5.0%}..{ms[4874]:+5.0%}"


def compare(title, ps):
    exploited = sum(x[0] for p in ps for x in p)
    total = sum(map(len, ps))
    print(f"\n== {title}: {exploited} exploited")
    for up_to in (1, 2, 3):
        ours, diff = 0, defaultdict(list)
        selected = 0
        for p in ps:
            marked = [x for x in p if level(*x[1:4]) <= up_to]
            selected += len(marked)
            ours += sum(x[0] for x in marked)
            for name, score in (("EPSS", lambda x: x[3]), ("CVSS", lambda x: x[4])):
                rank = chance_at_top(p, score, len(marked))
                diff[name] += [(level(*x[1:4]) <= up_to, rank[i]) for i, x in enumerate(p) if x[0]]
        print(f"P1-P{up_to}: selects {selected / total:5.1%}  covers {ours / exploited:4.0%} [{wilson(ours, exploited)}]", end="")
        for k, v in diff.items():
            print(f"  | {k} at equal effort {sum(b for _, b in v) / exploited:4.0%}, difference {interval([a - b for a, b in v])}", end="")
        print()


def chance_at_top(cases, score, count):
    """Probability that each vulnerability is among the `count` with the highest score; ties are broken at random."""
    groups = defaultdict(list)
    for i, x in enumerate(cases):
        groups[score(x)].append(i)
    p, left = {}, count
    for n in sorted(groups, reverse=True):
        for i in groups[n]:
            p[i] = max(0, min(1, left / len(groups[n])))
        left -= len(groups[n])
    return p


def row(name, rule):
    everything = [x for p in periods for x in p]
    m = [x for x in everything if rule(x)]
    k, n = sum(x[0] for x in m), sum(x[0] for x in everything)
    print(f"{name:44} selects {len(m) / len(everything):6.2%}  covers {k / n:4.0%} ({k}) [{wilson(k, n)}]  yield {k / max(1, len(m)):.3%}  lift {k / n / (len(m) / len(everything)):5.1f}")


compare("held out", periods[:2])
compare("design", periods[2:])
compare("all", periods)
print("\n== by level, all periods")
for i in range(1, 6):
    row(f"P{i}", lambda x: level(*x[1:4]) == i)
print("\n== single signals")
row("automatable", lambda x: x[1])
row("total control", lambda x: x[2])
row("both", lambda x: x[1] and x[2])
row("neither", lambda x: not x[1] and not x[2])
row("public proof of concept (with CISA analysis)", lambda x: x[5] == "poc")
row("EPSS >= 10%", lambda x: x[3] >= .1)
row("EPSS >= 1%", lambda x: x[3] >= .01)
row("CVSS >= 9", lambda x: x[4] >= 9)
print("\n== removing one part (P1-P3)")
row("complete", lambda x: level(*x[1:4]) <= 3)
row("without EPSS", lambda x: x[1] and x[2])
row("without automatable or control", lambda x: x[3] >= .1)
print("\n== moving the thresholds (P1-P3)")
for high in (.05, .1, .2):
    for medium in (.005, .01, .02):
        row(f"EPSS high {high:.0%}, medium {medium:.1%}", lambda x: level(*x[1:4], high, medium) <= 3)
analysed = [x for p in periods for x in p if x[5] is not None]
print("\nwith CISA analysis at that date:", f"{len(analysed) / sum(map(len, periods)):.0%}, and {sum(x[0] for x in analysed)} of {sum(x[0] for p in periods for x in p)} exploited")


def draw(path):
    """Coverage against effort: the EPSS and CVSS curves, and the points of each rule."""
    W, H, left, bottom, top, right, mx, my = 640, 340, 52, 44, 14, 16, .55, 1
    X, Y = lambda e: left + e / mx * (W - left - right), lambda c: H - bottom - c / my * (H - bottom - top)
    exploited, total = sum(x[0] for p in periods for x in p), sum(map(len, periods))
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif" font-size="11" fill="#191919" role="img" aria-label="Coverage against effort">']
    for c in (0, .2, .4, .6, .8, 1):
        s.append(f'<line x1="{left}" x2="{W - right}" y1="{Y(c):.1f}" y2="{Y(c):.1f}" stroke="#e4e4e4"/><text x="{left - 7}" y="{Y(c) + 4:.1f}" text-anchor="end" fill="#666">{c:.0%}</text>')
    for e in (0, .1, .2, .3, .4, .5):
        s.append(f'<text x="{X(e):.1f}" y="{H - bottom + 16}" text-anchor="middle" fill="#666">{e:.0%}</text>')
    s.append(f'<text x="{(left + W - right) / 2}" y="{H - 6}" text-anchor="middle">Effort: share of vulnerabilities selected</text><text transform="translate(12 {(H - bottom + top) / 2}) rotate(-90)" text-anchor="middle">Coverage of later-exploited</text>')
    steps = [i / 400 for i in range(0, 12)] + [i / 100 for i in range(3, 56)]
    for name, score, color in (("EPSS ranking", lambda x: x[3], "#257de0"), ("CVSS ranking", lambda x: x[4], "#f47230")):
        ys = []
        for e in steps:
            ys.append(sum(q[i] for p in periods for q in [chance_at_top(p, score, e * len(p))] for i, x in enumerate(p) if x[0]) / exploited)
        s.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" points="' + " ".join(f"{X(e):.1f},{Y(c):.1f}" for e, c in zip(steps, ys)) + '"/>')
        k = steps.index(.35)
        s.append(f'<text x="{X(.35):.1f}" y="{Y(ys[k]) + (20 if name[0] == "C" else -9):.1f}" text-anchor="middle">{name}</text>')
    everything = [x for p in periods for x in p]
    point = lambda f: ((lambda m: (len(m) / total, sum(x[0] for x in m) / exploited))([x for x in everything if f(x)]))
    for i in range(1, 5):
        e, c = point(lambda x: level(*x[1:4]) <= i)
        a, b = X(e), Y(c)
        s.append(f'<path d="M{a:.1f} {b - 7:.1f}l7 7-7 7-7-7z" fill="#00b894" stroke="#fff" stroke-width="2"/>')
        s.append(f'<text x="{a + (11 if i == 1 else 0):.1f}" y="{b + (4 if i == 1 else -12):.1f}" text-anchor="{"start" if i == 1 else "end" if i == 4 else "middle"}" font-weight="bold">{"P1" if i == 1 else f"P1–P{i}"}</text>')
    for text, f, anchor, dx, dy in (("BOD 26-04, 3 days", lambda x: x[1] and x[2], "start", 10, 16), ("BOD 26-04, ≤14 days", lambda x: x[1] or x[2], "end", 10, 70)):
        e, c = point(f)
        s.append(f'<rect x="{X(e) - 4.5:.1f}" y="{Y(c) - 4.5:.1f}" width="9" height="9" fill="#191919" stroke="#fff" stroke-width="1.5"/><text x="{X(e) + dx:.1f}" y="{Y(c) + dy:.1f}" text-anchor="{anchor}">{text}</text>')
    open(path, "w").write("\n".join(s) + "\n</svg>\n")


if figure:
    draw(figure)
