"""Threat-actor overlay: which real ATT&CK groups use the techniques each hop of an attack path needs."""
from .. import db
from .controls import TOP_CVES


def groups() -> list[dict]:
    return db.run("""MATCH (g:Group)-[:USES]->(t:Technique)
                     RETURN g.id AS id, g.name AS name, g.url AS url, g.aliases AS aliases, collect(t.id) AS techs""")


def hop_techniques(m, path: dict) -> list[set]:
    """Techniques per hop, from the strongest CVEs on it (the ones an attacker would actually use)."""
    return [set().union(*(m.cves[c]["techniques"] for c in h["cves"][:TOP_CVES])) for h in path["hops"]]


def rank(hop_techs: list[set], groups: list[dict], limit: int = 5) -> list[dict]:
    """Groups ordered by hops they can execute, then by how many of the path's techniques they use.
    Compared at parent-technique level: a group using T1059.001 counts for a hop needing T1059."""
    base = lambda ts: {t.split(".")[0] for t in ts}
    hops = [base(h) for h in hop_techs]
    needed = set().union(*hops) if hops else set()
    out = []
    for g in groups:
        used = base(g["techs"])
        covered = sum(bool(h & used) for h in hops)
        if covered:
            out.append({"id": g["id"], "name": g["name"], "url": g["url"], "aliases": (g["aliases"] or [])[:4],
                        "hops_covered": covered, "hops_total": len(hops), "techniques": sorted(needed & used)})
    out.sort(key=lambda r: (-r["hops_covered"], -len(r["techniques"]), r["name"]))
    return out[:limit]
