"""Detection coverage: on each hop of the attack routes, would a public Sigma rule fire on logs you collect?

Grades, strongest first:
  cve        a rule written for the exact CVE the attacker would use, on a log source you collect
  technique  only generic rules for the hop's ATT&CK techniques, on a log source you collect
  logs       rules exist, but none on a log source you collect
  blind      no public rule at all

Only the techniques of the move itself count (getting in, running code, stealing credentials, moving on);
a rule for ransomware or DoS on the same host would fire after the hop, not on it. Rules for a host log
(windows/..., linux/...) only count when the target runs that OS (unknown OS: they count), and cloud audit
logs (aws/..., azure/..., gcp/...) only when the target is in that cloud. Honeypot rules never count.
"""
from .. import db
from .actors import hop_techniques
from .controls import TOP_CVES

GRADES = ["cve", "technique", "logs", "blind"]
LEVEL = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
SEEN = {"cve", "technique"}
MOVE_TACTICS = {"initial-access", "execution", "persistence", "privilege-escalation", "credential-access",
                "lateral-movement", "collection"}
HOST_OS = {"windows", "linux", "macos"}
CLOUDS = {"aws", "azure", "gcp"}
DECOYS = {"opencanary"}  # fire on decoy hosts, not on the asset under attack


def rules() -> list[dict]:
    return [r["r"] for r in db.run("MATCH (r:DetectionRule) RETURN r {.*} AS r")]


def collected() -> set[str]:
    r = db.run("MATCH (m:Meta {id: 'logsources'}) RETURN m.keys AS keys")
    return set(r[0]["keys"] or []) if r else set()


def technique_tactics() -> dict:
    return {r["id"]: r["t"] for r in db.run("MATCH (t:Technique)-[:IN_TACTIC]->(ta:Tactic) RETURN t.id AS id, collect(ta.short) AS t")}


def asset_env() -> dict:
    """asset id -> {os, cloud}: which host and cloud log sources can exist for it."""
    return {r["id"]: r for r in db.run("MATCH (a:Asset) RETURN a.id AS id, a.os AS os, a.cloud AS cloud")}


def save_collected(keys: list[str]) -> None:
    db.run("MERGE (m:Meta {id: 'logsources'}) SET m.keys = $k", k=sorted(set(keys)))


def _covers(rule_tech: str, hop_tech: str) -> bool:
    # A rule for a parent technique (T1552) also watches its sub-techniques (T1552.005).
    return rule_tech == hop_tech or hop_tech.startswith(rule_tech + ".")


def applies(logsource: str, env: dict) -> bool:
    product = logsource.split("/")[0]
    if product in DECOYS:
        return False
    if product in HOST_OS:  # a cloud resource with no OS (an S3 bucket) has no host logs
        return product == env["os"] if env.get("os") else not env.get("cloud")
    return product not in CLOUDS or product == env.get("cloud")


def hop_rules(cves: set, techs: set, all_rules: list[dict], env: dict | None = None) -> list[tuple[dict, str]]:
    out = []
    for r in all_rules:
        if not applies(r["logsource"], env or {}):
            continue
        if set(r["cves"]) & cves:
            out.append((r, "cve"))
        # A rule tagged for some other CVE detects that exploit, not this one: it doesn't count here.
        elif not r["cves"] and any(_covers(rt, ht) for rt in r["techniques"] for ht in techs):
            out.append((r, "technique"))
    return out


def grade(matches: list[tuple[dict, str]], logs: set) -> str:
    on = {kind for r, kind in matches if r["logsource"] in logs}
    return "cve" if "cve" in on else "technique" if on else "logs" if matches else "blind"


def coverage(m, exp: dict, all_rules: list[dict], logs: set, tactics: dict | None = None, env: dict | None = None) -> dict:
    moves = lambda ts: {t for t in ts if tactics is None or MOVE_TACTICS & set(tactics.get(t, ()))}
    hops, routes = {}, []
    for target, v in exp["targets"].items():
        for path in v["paths"]:
            keys = []
            for h, techs in zip(path["hops"], hop_techniques(m, path)):
                k = (h["from"], h["to"])
                if k not in hops:
                    techs = moves(techs)
                    hops[k] = {"from": h["from"], "to": h["to"], "p": h["p"], "cves": h["cves"][:3], "techniques": sorted(techs),
                               "matches": hop_rules(set(h["cves"][:TOP_CVES]), techs, all_rules, (env or {}).get(h["to"]))}
                keys.append(k)
            routes.append({"target": target, "nodes": path["nodes"], "likelihood": path["likelihood"], "keys": keys})

    for h in hops.values():
        h["grade"] = grade(h["matches"], logs)
    for r in routes:
        r["grades"] = [hops[k]["grade"] for k in r["keys"]]
        r["unseen"] = not SEEN & set(r["grades"])

    # Which log source to turn on next: the one that makes the most unseen routes visible.
    suggestions = []
    for src in sorted({r["logsource"] for h in hops.values() for r, _ in h["matches"]} - logs):
        lifted = {k for k, h in hops.items() if h["grade"] not in SEEN and grade(h["matches"], logs | {src}) in SEEN}
        if lifted:
            seen_now = sum(r["unseen"] and bool(lifted & set(r["keys"])) for r in routes)
            mine = [kind for k in lifted for r, kind in hops[k]["matches"] if r["logsource"] == src]
            suggestions.append({"logsource": src, "hops": len(lifted), "routes": seen_now,
                                "rules": len(mine), "cve_rules": mine.count("cve")})
    suggestions.sort(key=lambda s: (-s["routes"], -s["hops"], -s["cve_rules"], -s["rules"], s["logsource"]))

    sources = {}
    for h in hops.values():
        for r, _ in h["matches"]:
            sources[r["logsource"]] = sources.get(r["logsource"], 0) + 1

    def show(h):
        ranked = sorted(h["matches"], key=lambda x: (x[1] != "cve", x[0]["logsource"] not in logs, LEVEL.get(x[0]["level"], 5), x[0]["title"]))
        return {**{k: h[k] for k in ("from", "to", "p", "cves", "techniques", "grade")},
                "rule_count": len(h["matches"]), "cve_rule_count": sum(kind == "cve" for _, kind in h["matches"]),
                "rules": [{**{f: r[f] for f in ("id", "title", "level", "logsource", "url")}, "kind": kind, "collected": r["logsource"] in logs}
                          for r, kind in ranked[:8]]}

    return {
        "rules_loaded": len(all_rules), "collected": sorted(logs),
        "sources": sorted(({"logsource": s, "matches": n} for s, n in sources.items()), key=lambda s: (-s["matches"], s["logsource"])),
        "hops": [show(h) for h in hops.values()],
        "routes": [{k: r[k] for k in ("target", "nodes", "likelihood", "grades", "unseen")} for r in routes],
        "suggestions": suggestions[:8],
        "summary": {"routes": len(routes), "unseen": sum(r["unseen"] for r in routes), "hops": len(hops),
                    **{g: sum(h["grade"] == g for h in hops.values()) for g in GRADES}},
    }
