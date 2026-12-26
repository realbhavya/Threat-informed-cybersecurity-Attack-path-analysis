"""Center for Threat-Informed Defense Mappings Explorer: KEV -> ATT&CK, NIST 800-53 / AWS -> ATT&CK."""
import re

from .. import db
from .fetch import download_json

BASE = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings"
KEV = f"{BASE}/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json"
CONTROLS = {
    "nist_800_53": f"{BASE}/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json",
    "aws": f"{BASE}/aws/attack-19.1/aws-11.06.2026/enterprise/aws-11.06.2026_attack-19.1-enterprise.json",
}


def norm_nist(cid: str) -> str:
    """CTID writes 'AC-02' / 'AC-02(01)'; NIST writes 'AC-2' / 'AC-2(1)'."""
    return re.sub(r"(?<=[-(])0+(?=\d)", "", cid)


def _complete(objs):
    return [m for m in objs if m.get("capability_id") and m.get("attack_object_id") and m.get("status") == "complete"]


def load() -> dict:
    kev = _complete(download_json(KEV, "ctid-kev.json", max_age_h=24 * 7)["mapping_objects"])
    db.batched("""
        UNWIND $rows AS r MATCH (t:Technique {id: r.attack_object_id})
        MERGE (c:CVE {id: r.capability_id})
        MERGE (c)-[e:ENABLES]->(t) SET e.source = 'ctid', e.mapping_type = r.mapping_type""", kev)
    stats = {"kev_mappings": len(kev)}
    for fw, url in CONTROLS.items():
        rows = _complete(download_json(url, f"ctid-{fw}.json", max_age_h=24 * 7)["mapping_objects"])
        for r in rows:
            r["id"] = norm_nist(r["capability_id"]) if fw == "nist_800_53" else r["capability_id"]
            r["fw"] = fw
        db.batched("""
            UNWIND $rows AS r MATCH (t:Technique {id: r.attack_object_id})
            MERGE (c:Control {id: r.id})
            SET c.name = r.capability_description, c.family = r.capability_group, c.framework = r.fw
            MERGE (c)-[:MITIGATES]->(t)""", rows)
        stats[f"{fw}_mappings"] = len(rows)
    return stats
