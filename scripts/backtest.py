"""Does the likelihood input predict real exploitation? Score every CVE as of a past date, then see which of them
CISA added to its Known Exploited Vulnerabilities list afterwards. Nothing here is fitted to the outcome.

  python scripts/backtest.py 2025-12-26

This tests the exploit likelihood only, not whether the attack paths are right.
"""
import csv
import gzip
import io
import json
import sys
import urllib.request

EPSS = "https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def auc(pos: list[float], neg: list[float]) -> float:
    """Chance a random positive scores above a random negative (ties count half). 0.5 is guessing."""
    ranked = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    total, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        total += (i + j + 1) / 2 * sum(label for _, label in ranked[i:j])
        i = j
    return (total - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def evaluate(scores: dict, added: dict, cutoff: str) -> dict:
    """scores: cve -> score at the cutoff; added: cve -> date it entered KEV. CVEs already listed are left out."""
    universe = {c: s for c, s in scores.items() if added.get(c, "9999") > cutoff}
    pos = [s for c, s in universe.items() if c in added]
    neg = [s for c, s in universe.items() if c not in added]
    order = sorted(universe, key=universe.get, reverse=True)
    top = {f"top {share:.0%}": sum(c in added for c in order[: int(len(order) * share)]) / len(pos)
           for share in (0.01, 0.05, 0.10)}
    return {"cves": len(universe), "later_exploited": len(pos), "auc": auc(pos, neg), **top}


def main(cutoff: str) -> None:
    get = lambda url: urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "backtest"}), timeout=120).read()
    text = gzip.decompress(get(EPSS.format(cutoff))).decode()
    rows = csv.DictReader(io.StringIO(text[text.index("cve,"):]))
    scores = {r["cve"]: float(r["epss"]) for r in rows}
    added = {v["cveID"]: v["dateAdded"] for v in json.loads(get(KEV))["vulnerabilities"]}
    res = evaluate(scores, added, cutoff)
    print(f"EPSS on {cutoff}: {res['cves']:,} CVEs not yet in KEV, {res['later_exploited']} added to KEV since.")
    print(f"AUC {res['auc']:.3f} (guessing = 0.5)")
    for share in (1, 5, 10):
        print(f"  highest-scored {share}% of CVEs held {res[f'top {share}%']:.0%} of them")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "2025-12-26")
