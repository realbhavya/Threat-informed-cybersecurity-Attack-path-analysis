"""Deploy gate: score a candidate image's scan against today's graph, in memory. Nothing is saved.

Fails when org exposure rises by more than GATE_MAX_INCREASE, or when the image adds a CVE that CISA
lists as exploited in the wild (federal BOD 22-01 says those get patched, so they shouldn't ship).
"""
import copy

from .. import config, db
from . import edges, paths

# CVSS stand-in for CVEs the threat data hasn't seen yet (NVD not synced since the scanner found them).
SEVERITY_CVSS = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}


def with_scan(m: edges.Model, assets: list[str], vulns: list[dict]) -> tuple[edges.Model, dict, list[str]]:
    """Copy of the model with these assets' Trivy findings replaced by the candidate scan.
    Returns (model, {asset: CVEs it had from Trivy before}, CVEs scored from Trivy severity only)."""
    old = {r["a"]: set(r["c"]) for r in db.run("""
        MATCH (a:Asset)-[:EXPOSES]->()-[:HAS_VULN {source: 'trivy'}]->(c:CVE) WHERE a.id IN $ids
          AND NOT EXISTS { MATCH (a)-[:EXPOSES]->()-[v:HAS_VULN]->(c) WHERE v.source <> 'trivy' }
        RETURN a.id AS a, collect(DISTINCT c.id) AS c""", ids=assets)}
    fp = {r["id"] for r in db.run("MATCH (x:Suppression {status: 'false_positive'}) WHERE x.asset IN $ids RETURN x.id AS id", ids=assets)}
    new = sorted({v["cve"] for v in vulns})
    sev = {v["cve"]: v.get("severity") for v in vulns}

    m2 = copy.copy(m)
    m2.services, m2.cves = dict(m.services), dict(m.cves)
    for a in assets:
        kept = [(port, [c for c in cs if c not in old.get(a, ())]) for port, cs in m.services.get(a, [])]
        m2.services[a] = kept + [(None, [c for c in new if f"{a}|{c}" not in fp])]
    missing = [c for c in new if c not in m2.cves]
    m2.cves.update(edges.cve_facts("UNWIND $ids AS id MATCH (c:CVE {id: id}) WITH c", ids=missing))
    unscored = [c for c in missing if c not in m2.cves]
    for c in unscored:
        m2.cves[c] = {"id": c, "epss": None, "kev": False, "cvss": SEVERITY_CVSS.get((sev[c] or "").upper()), "av": None,
                      "ac": None, "pr": None, "ui": None, "description": "", "techniques": set(edges.NETWORK_EXPLOIT_TECHNIQUES)}
    tc, kind = edges.controls_for({t for c in missing for t in m2.cves[c]["techniques"]} - set(m.tech_controls))
    m2.tech_controls, m2.control_kind = {**m.tech_controls, **tc}, {**m.control_kind, **kind}
    return m2, old, unscored


def _routes(exp: dict) -> dict:
    return {" > ".join(p["nodes"]): p["likelihood"] for v in exp["targets"].values() for p in v["paths"]}


def check(m: edges.Model, m2: edges.Model, assets: list[str], old: dict, new: list[str], k: int = config.PATHS_K) -> dict:
    e0, e1 = paths.exposure(edges.build_graph(m), m, k), paths.exposure(edges.build_graph(m2), m2, k)
    r0, r1 = _routes(e0), _routes(e1)
    before = set().union(*old.values()) if old else set()
    added, removed = sorted(set(new) - before), sorted(before - set(new))
    new_kev = [c for c in added if m2.cves[c]["kev"]]
    delta = e1["org_exposure"] - e0["org_exposure"]
    reasons = []
    if delta > config.GATE_MAX_INCREASE:
        reasons.append(f"Exposure rises from {e0['org_exposure']:.2%} to {e1['org_exposure']:.2%} "
                       f"(limit +{config.GATE_MAX_INCREASE:.2%}).")
    likely = [c for c in added if c not in new_kev and edges.cve_likelihood(m2.cves[c]) >= config.GATE_MAX_LIKELIHOOD]
    if likely:  # the graph only counts the best exploit per hop, so a worse image can leave exposure unchanged
        reasons.append(f"Adds {len(likely)} CVE{'s' if len(likely) > 1 else ''} very likely to be exploited: "
                       + ", ".join(likely[:5]) + ("…" if len(likely) > 5 else "") + ".")
    if new_kev:
        reasons.append(f"Adds {len(new_kev)} CVE{'s' if len(new_kev) > 1 else ''} exploited in the wild (CISA KEV): "
                       + ", ".join(new_kev[:5]) + ("…" if len(new_kev) > 5 else "") + ".")
    return {
        "verdict": "fail" if reasons else "pass", "reasons": reasons, "assets": assets,
        "before": e0["org_exposure"], "after": e1["org_exposure"],
        "targets": [{"id": t, "before": v["exposure"], "after": e1["targets"][t]["exposure"]} for t, v in e0["targets"].items()
                    if abs(v["exposure"] - e1["targets"][t]["exposure"]) > 1e-9],
        "new_routes": sorted(({"route": r, "likelihood": p} for r, p in r1.items() if r not in r0), key=lambda x: -x["likelihood"]),
        "closed_routes": sorted(r for r in r0 if r not in r1),
        "added": len(added), "removed": len(removed), "new_kev": new_kev,
    }


def markdown(res: dict, artifact: str | None) -> str:
    """The pull-request comment."""
    ok = res["verdict"] == "pass"
    lines = [f"### Attack-path gate: {'passed' if ok else 'failed'}", "",
             f"Scanned `{artifact or 'image'}` for {', '.join(f'`{a}`' for a in res['assets'])}. "
             f"Organisation exposure {res['before']:.2%} → {res['after']:.2%}."]
    if res["reasons"]:
        lines += [""] + [f"- {r}" for r in res["reasons"]]
    if res["new_routes"]:
        lines += ["", "New attack routes to crown jewels:"] + [f"- {r['route']} ({r['likelihood']:.1%})" for r in res["new_routes"][:5]]
    if res["closed_routes"]:
        lines += ["", "Routes this change closes:"] + [f"- {r}" for r in res["closed_routes"][:5]]
    plural = lambda n: f"{n} CVE{'' if n == 1 else 's'}"
    lines += ["", f"{plural(res['added'])} added, {res['removed']} fixed compared with the image running now."]
    if res.get("unscored"):
        lines.append(f"{res['unscored']} of the added CVEs aren't in the threat data yet and were scored from scanner severity.")
    return "\n".join(lines) + "\n"
