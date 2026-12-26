"""CISA Known Exploited Vulnerabilities catalog."""
from .. import db
from .fetch import download_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load() -> dict:
    vulns = download_json(URL, "kev.json", max_age_h=12)["vulnerabilities"]
    rows = [{
        "id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
        "name": v.get("vulnerabilityName"), "added": v.get("dateAdded"), "desc": v.get("shortDescription"),
        "action": v.get("requiredAction"), "due": v.get("dueDate"),
        "ransomware": v.get("knownRansomwareCampaignUse") == "Known", "cwes": v.get("cwes", []),
    } for v in vulns]
    db.batched("""
        UNWIND $rows AS r MERGE (c:CVE {id: r.id})
        SET c.kev = true, c.kev_vendor = r.vendor, c.kev_product = r.product, c.kev_name = r.name,
            c.kev_added = r.added, c.kev_description = r.desc, c.kev_action = r.action,
            c.kev_due = r.due, c.kev_ransomware = r.ransomware
        WITH c, r UNWIND r.cwes AS cwe
        MERGE (w:CWE {id: cwe}) MERGE (c)-[:HAS_CWE]->(w)""", rows)
    # Entries CISA removed from the catalog stop counting as KEV.
    db.run("MATCH (c:CVE {kev: true}) WHERE NOT c.id IN $ids SET c.kev = false", ids=[r["id"] for r in rows])
    return {"kev": len(rows)}
