#!/usr/bin/env python3
"""Compares priority rules with what happened later. See docs/PRIORITIES.md.

Usage: measure-priorities.py FOLDER FROM TO [CASES]     (dates as YYYY-MM-DD, with EPSS published on FROM)
With CASES, it also saves each vulnerability with its data to that file, for other analyses.

It stands on FROM with the vulnerabilities from 2020 onwards that were not in KEV, and looks at which ones
were added up to TO. EPSS is the one of that day. The CISA analysis of those that were added is read as it
was that day; for the rest, the current one is used if it is not later. CVSS is the current one.
"""
import csv, gzip, json, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

folder, start, end = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
folder.mkdir(parents=True, exist_ok=True)


def download(url, name):
    f = folder / name
    if not f.exists():
        r = subprocess.run(["curl", "-sSfL", "-m", "120", "-A", "security-feed-client/1.0", "-o", f"{f}.part", url], capture_output=True, text=True)
        if "404" in r.stderr:
            return None
        if r.returncode:
            sys.exit(f"{url}: {r.stderr.strip()}")
        Path(f"{f}.part").rename(f)
    return f


def options(ssvc):
    return {k.lower().replace(" ", ""): v for o in ssvc["options"] for k, v in o.items()}


def parse_year(year):
    f = download(f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz", f"nvd-{year}.json.gz")
    out = []
    for x in json.load(gzip.open(f))["vulnerabilities"] if f else []:
        c = x["cve"]
        m = c.get("metrics", {})
        if c.get("vulnStatus") == "Rejected" or c["published"][:10] > start:
            continue
        score, vector = 0, ""
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            if m.get(k):
                d = next((y for y in m[k] if y["type"] == "Primary"), m[k][0])["cvssData"]
                score, vector = d["baseScore"], d["vectorString"]
                break
        s = m.get("ssvcV203", [{}])[0].get("ssvcData")
        out.append((c["id"], score, vector, s and (s.get("timestamp", "9")[:10], options(s))))
    return out


def as_it_was(cve):
    _, year, n = cve.split("-")
    f = download(f"https://raw.githubusercontent.com/cisagov/vulnrichment/{version}/{year}/{n[:-3]}xxx/{cve}.json", f"{start}_{cve}.json")
    for adp in json.load(open(f))["containers"].get("adp", []) if f else []:
        for m in adp.get("metrics", []):
            if m.get("other", {}).get("type") == "ssvc":
                return m["other"]["content"]["timestamp"][:10], options(m["other"]["content"])


def attack(s, vector):  # same as in internal/match/priority.go
    if s and s[0] <= start:
        return s[1].get("automatable") == "yes", s[1].get("technicalimpact") == "total"
    v = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    if "AV" not in v:
        return False, True
    high = lambda *ks: any(v.get(k) in ("H", "C") for k in ks)
    open_to_all = v.get("PR") == "N" and v.get("UI") == "N" or v.get("Au") == "N"
    return v["AV"] == "N" and v["AC"] == "L" and open_to_all and v.get("AT") != "P", high("C", "VC") and high("I", "VI")


def sugaar(auto, control, epss, _, exposed=True):
    if exposed:
        if auto and control and epss >= .1: return 1
        if auto and control or epss >= .1: return 2
        if (auto or control) and epss >= .01: return 3
        return 4 if auto or control else 5
    return 3 if epss >= .1 else 4 if auto or control and epss >= .01 else 5


RULES = {
    "Sugaar, on the internet": sugaar,
    "Sugaar, internal": lambda *x: sugaar(*x, exposed=False),
    "CISA table, on the internet": lambda a, c, e, n: 1 if a and c else 2 if a or c else 4,
    "CISA table, internal": lambda a, c, e, n: 4 if a else 5,
    "Previous Sugaar, on the internet": lambda a, c, e, n: 3 if e >= .1 else 4 if n >= 9 else 5,
    "CVSS only (9, 7, 4)": lambda a, c, e, n: 1 if n >= 9 else 2 if n >= 7 else 3 if n >= 4 else 5,
    "EPSS only (10%, 5%, 2%, 1%)": lambda a, c, e, n: next((i + 1 for i, t in enumerate((.1, .05, .02, .01)) if e >= t), 5),
}

commits = download(f"https://api.github.com/repos/cisagov/vulnrichment/commits?until={start}T00:00:00Z&per_page=1", f"{start}.commit")
version = json.load(open(commits))[0]["sha"]
kev = {x["cveID"]: x["dateAdded"] for x in json.load(open(download("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev.json")))["vulnerabilities"]}
with gzip.open(download(f"https://epss.empiricalsecurity.com/epss_scores-{start}.csv.gz", f"epss-{start}.csv.gz"), "rt") as f:
    epss = {x[0]: float(x[1]) for x in csv.reader(f) if x[0].startswith("CVE-")}

vulns = [x for a in range(2020, int(start[:4]) + 1) for x in parse_year(a) if x[0] in epss and kev.get(x[0], "9") > start]
later = {x[0] for x in vulns if kev.get(x[0], "9") <= end}
with ThreadPoolExecutor(8) as p:
    before = dict(zip(later, p.map(as_it_was, later)))
cases = [(cve in later, *attack(before[cve] if cve in later else s, v), epss[cve], n) for cve, n, v, s in vulns]
if len(sys.argv) > 4:
    analyses = {cve: before[cve] if cve in later else s for cve, _, _, s in vulns}
    valid = {cve: s[1].get("exploitation", "") if s and s[0] <= start else None for cve, s in analyses.items()}
    Path(sys.argv[4]).write_text(json.dumps([(*c, valid[x[0]]) for c, x in zip(cases, vulns)]))
print(f"{start} to {end}: {len(cases)} vulnerabilities, {len(later)} began to be exploited.")
print("Cumulative at each level: how much must be handled / how many of the exploited ones it covers.")
for name, rule in RULES.items():
    every, hits = [0] * 6, [0] * 6
    for exploited, *x in cases:
        p = rule(*x)
        every[p] += 1
        hits[p] += exploited
    print(f"{name:34}" + "".join(f"  P{p} {sum(every[:p + 1]) / len(cases):5.1%} /{sum(hits[:p + 1]) / max(1, len(later)):4.0%}" for p in range(1, 5)))
