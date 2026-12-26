"""SigmaHQ detection rules: which ATT&CK techniques (and which exact CVEs) public detections exist for."""
import io
import zipfile

import yaml

from .. import db
from .fetch import download

URL = "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip"
REPO = "https://github.com/SigmaHQ/sigma/blob/master/"
SKIP_STATUS = {"deprecated", "unsupported"}


def logsource_key(ls: dict) -> str:
    """'aws/cloudtrail', 'webserver', 'linux/process_creation': the log feed a SIEM must ingest for the rule."""
    return "/".join(v for v in (ls.get("product"), ls.get("service"), ls.get("category")) if v) or "unknown"


def parse_rule(doc: dict, path: str) -> dict | None:
    if not isinstance(doc, dict) or not doc.get("id") or doc.get("status") in SKIP_STATUS:
        return None
    tags = [str(t).lower() for t in doc.get("tags") or []]
    techs = sorted({t[7:].upper() for t in tags if t.startswith("attack.t") and t[8:9].isdigit()})
    cves = sorted({"CVE-" + t[4:].upper() for t in tags if t.startswith("cve.")})
    if not techs and not cves:
        return None
    return {"id": str(doc["id"]), "title": doc.get("title", ""), "level": doc.get("level") or "medium",
            "status": doc.get("status") or "experimental", "logsource": logsource_key(doc.get("logsource") or {}),
            "techniques": techs, "cves": cves, "url": REPO + path}


def parse(data: bytes) -> list[dict]:
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if name.endswith((".yml", ".yaml")):
                try:
                    r = parse_rule(yaml.safe_load(z.read(name)), name)
                except yaml.YAMLError:
                    continue  # one malformed rule shouldn't stop the feed
                if r:
                    out[r["id"]] = r
    return list(out.values())


def load() -> dict:
    rules = parse(download(URL, "sigma_all_rules.zip", max_age_h=24 * 7).read_bytes())
    db.run("MATCH (r:DetectionRule) DETACH DELETE r")  # rules retired upstream must disappear
    db.batched("""UNWIND $rows AS r CREATE (d:DetectionRule) SET d = r
                  WITH d, r UNWIND r.techniques AS tid MATCH (t:Technique {id: tid}) MERGE (d)-[:DETECTS]->(t)""", rules)
    return {"rules": len(rules), "cve_rules": sum(bool(r["cves"]) for r in rules)}
