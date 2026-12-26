"""Attack replay: one route, hop by hop, with the exploit, technique, odds, detection and fix for each step.

Every fact comes from a record (NVD, CISA KEV, ATT&CK, SigmaHQ, the scans); nothing is generated.
"""
from .. import db
from . import detection
from .actors import hop_techniques
from .edges import PSEUDO, build_graph

FW_ORDER = {"attack": 0, "d3fend": 1, "aws": 2, "nist_800_53": 3}


def techniques(ids: set) -> dict:
    """technique id -> {name, tactics}"""
    return {r["id"]: r for r in db.run("""
        UNWIND $ids AS id MATCH (t:Technique {id: id}) OPTIONAL MATCH (t)-[:IN_TACTIC]->(ta:Tactic)
        RETURN t.id AS id, t.name AS name, collect(ta.short) AS tactics""", ids=sorted(ids))}


def kev_facts(ids: list[str]) -> dict:
    return {r["id"]: r for r in db.run("""
        UNWIND $ids AS id MATCH (c:CVE {id: id})
        RETURN c.id AS id, c.kev_name AS kev_name, c.kev_added AS kev_added,
               coalesce(c.kev_ransomware, false) AS kev_ransomware""", ids=ids)}


def port_of(m, asset: str, cve: str):
    """The port the target exposes this CVE on (None: a package with no known listening port)."""
    return next((p for p, cves in m.services.get(asset, []) if cve in cves), None)


def steps(m, target: str, path: dict) -> list[dict]:
    hop_techs = hop_techniques(m, path)
    tech = techniques(set().union(*hop_techs) if hop_techs else set())
    # Of equally likely exploits, show the one known to be exploited in the wild.
    used = [max(h["top"], key=lambda c: (bool(m.cves[c]["kev"]), m.cves[c]["epss"] or 0, c)) for h in path["hops"]]
    kev = kev_facts([c for c in used if not c.startswith(PSEUDO)])
    tactics = detection.technique_tactics()
    seen = detection.coverage(m, {"targets": {target: {"paths": [path]}}}, detection.rules(), detection.collected(),
                              tactics, detection.asset_env())
    graded = {(h["from"], h["to"]): h for h in seen["hops"]}
    out, so_far = [], 1.0
    for h, techs, cid in zip(path["hops"], hop_techs, used):
        c = m.cves[cid]
        so_far *= h["p"]
        # Controls weaken the hop's techniques across its strongest exploits, as on the Attack paths page.
        hits = {}
        for t in techs:
            for ctl in m.tech_controls.get(t, ()):
                if ctl not in m.implemented | m.asset_controls.get(h["to"], set()):
                    hits[ctl] = hits.get(ctl, 0) + 1
        breakers = sorted(hits, key=lambda c: (-hits[c], FW_ORDER.get(m.control_kind.get(c), 9), c))
        d = graded[(h["from"], h["to"])]
        # The attacker falls back to the next best exploit, so show what patching the best ones leaves.
        G2 = build_graph(m, patched=set(h["top"]))
        p_patched = G2[h["from"]][h["to"]]["p"] if G2.has_edge(h["from"], h["to"]) else 0.0
        # Only the move itself (as on the Detection page); the network-exploit technique that fits the hop.
        moves = [t for t in sorted(c["techniques"]) if t in tech and detection.MOVE_TACTICS & set(tactics.get(t, ()))
                 and t != ("T1210" if h["from"] == "INTERNET" else "T1190")]
        out.append({
            "from": h["from"], "to": h["to"], "p": h["p"], "reached": so_far,
            "exploit": {"id": cid, "iam": cid.startswith(PSEUDO),
                        "move": c["description"] if cid.startswith("MOVE:") else None, "description": (c.get("description") or "")[:400],
                        "epss": c.get("epss"), "kev": c.get("kev"), "cvss": c.get("cvss"), **kev.get(cid, {}),
                        "port": port_of(m, h["to"], cid)},
            "alternatives": len(h["cves"]) - 1, "tied": sorted(set(h["top"]) - {cid}), "p_if_patched": p_patched,
            "techniques": [tech[t] for t in moves],
            "detection": {"grade": d["grade"], "rules": [r for r in d["rules"] if r["collected"]][:3] or d["rules"][:3]},
            "stops": [{"id": ctl, "framework": m.control_kind.get(ctl)} for ctl in breakers[:5]],
            "controls_total": len(breakers),
        })
    return out
