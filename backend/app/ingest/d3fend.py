"""MITRE D3FEND: countermeasure definitions + ATT&CK technique -> countermeasure mappings."""
from concurrent.futures import ThreadPoolExecutor

from .. import db
from .fetch import download_json

ONTOLOGY = "https://d3fend.mitre.org/ontologies/d3fend.json"
MAPPING = "https://d3fend.mitre.org/api/offensive-technique/attack/{}.json"


def _val(v):
    if isinstance(v, list):
        v = v[0] if v else None
    return v.get("@value") if isinstance(v, dict) else v


def parse_ontology(onto: dict) -> list[dict]:
    rows = []
    for n in onto.get("@graph", []):
        did = _val(n.get("d3f:d3fend-id"))
        if did and did.startswith("D3-"):
            rows.append({"id": did, "name": _val(n.get("rdfs:label")) or did,
                         "definition": _val(n.get("d3f:definition")) or "",
                         "url": f"https://d3fend.mitre.org/technique/{n['@id']}/"})
    return rows


def parse_mapping(tech_id: str, data: dict) -> list[dict]:
    seen, rows = set(), []
    for b in data.get("off_to_def", {}).get("results", {}).get("bindings", []):
        did = b.get("def_tech_id", {}).get("value")
        if did and did not in seen:
            seen.add(did)
            rows.append({"tech": tech_id, "d3": did, "tactic": b.get("def_tactic_label", {}).get("value")})
    return rows


def _fetch(tech_id: str) -> list[dict]:
    try:
        return parse_mapping(tech_id, download_json(MAPPING.format(tech_id), f"d3fend/{tech_id}.json", max_age_h=24 * 30))
    except Exception:
        return []  # techniques with no D3FEND page are normal


def load() -> dict:
    defs = parse_ontology(download_json(ONTOLOGY, "d3fend.json", max_age_h=24 * 7))
    db.batched("UNWIND $rows AS r MERGE (d:D3fend {id: r.id}) SET d.name = r.name, d.definition = r.definition, d.url = r.url", defs)
    # Only parent techniques: sub-techniques inherit through SUBTECHNIQUE_OF at analysis time.
    techs = [r["id"] for r in db.run("MATCH (t:Technique) WHERE NOT t.is_sub RETURN t.id AS id")]
    with ThreadPoolExecutor(8) as pool:
        maps = [m for rows in pool.map(_fetch, techs) for m in rows]
    db.batched("""UNWIND $rows AS r MATCH (t:Technique {id: r.tech}), (d:D3fend {id: r.d3})
                  MERGE (t)-[c:COUNTERED_BY]->(d) SET c.tactic = r.tactic""", maps)
    return {"countermeasures": len(defs), "mappings": len(maps)}
