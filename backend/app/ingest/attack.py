"""MITRE ATT&CK Enterprise (STIX 2.1): tactics, techniques, mitigations, groups."""
from .. import db
from .fetch import download_json

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def _ext(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def parse(bundle: dict) -> dict:
    out = {"tactics": [], "techniques": [], "mitigations": [], "groups": [], "rels": []}
    by_stix = {}
    for o in bundle["objects"]:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext_id, url = _ext(o)
        t = o["type"]
        if t == "x-mitre-tactic":
            out["tactics"].append({"id": ext_id, "name": o["name"], "short": o["x_mitre_shortname"], "url": url})
        elif t == "attack-pattern" and ext_id:
            out["techniques"].append({
                "id": ext_id, "name": o["name"], "description": o.get("description", ""), "url": url,
                "platforms": o.get("x_mitre_platforms", []),
                "tactics": [k["phase_name"] for k in o.get("kill_chain_phases", []) if k["kill_chain_name"] == "mitre-attack"],
            })
        elif t == "course-of-action" and ext_id:
            out["mitigations"].append({"id": ext_id, "name": o["name"], "description": o.get("description", ""), "url": url})
        elif t == "intrusion-set" and ext_id:
            out["groups"].append({"id": ext_id, "name": o["name"], "aliases": o.get("aliases", []),
                                  "description": o.get("description", ""), "url": url})
        else:
            if t == "relationship":
                out["rels"].append(o)
            continue
        by_stix[o["id"]] = ext_id
    out["rels"] = [
        {"type": r["relationship_type"], "src": by_stix[r["source_ref"]], "dst": by_stix[r["target_ref"]]}
        for r in out["rels"]
        if r["source_ref"] in by_stix and r["target_ref"] in by_stix and not r.get("revoked") and not r.get("x_mitre_deprecated")
    ]
    return out


def load() -> dict:
    d = parse(download_json(URL, "enterprise-attack.json", max_age_h=24 * 7))
    db.batched("UNWIND $rows AS r MERGE (t:Tactic {id: r.id}) SET t.name = r.name, t.short = r.short, t.url = r.url", d["tactics"])
    db.batched("""
        UNWIND $rows AS r MERGE (t:Technique {id: r.id})
        SET t.name = r.name, t.description = r.description, t.url = r.url, t.platforms = r.platforms,
            t.is_sub = r.id CONTAINS '.'
        WITH t, r UNWIND r.tactics AS short
        MATCH (ta:Tactic {short: short}) MERGE (t)-[:IN_TACTIC]->(ta)""", d["techniques"])
    db.batched("UNWIND $rows AS r MERGE (m:Mitigation {id: r.id}) SET m.name = r.name, m.description = r.description, m.url = r.url", d["mitigations"])
    db.batched("UNWIND $rows AS r MERGE (g:Group {id: r.id}) SET g.name = r.name, g.aliases = r.aliases, g.description = r.description, g.url = r.url", d["groups"])
    rels = {
        "mitigates": "MATCH (m:Mitigation {id: r.src}), (t:Technique {id: r.dst}) MERGE (t)-[:MITIGATED_BY]->(m)",
        "uses": "MATCH (g:Group {id: r.src}), (t:Technique {id: r.dst}) MERGE (g)-[:USES]->(t)",
        "subtechnique-of": "MATCH (s:Technique {id: r.src}), (p:Technique {id: r.dst}) MERGE (s)-[:SUBTECHNIQUE_OF]->(p)",
    }
    for typ, q in rels.items():
        db.batched("UNWIND $rows AS r " + q, [r for r in d["rels"] if r["type"] == typ])
    return {k: len(v) for k, v in d.items()}
