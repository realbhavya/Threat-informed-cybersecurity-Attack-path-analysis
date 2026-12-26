"""Aqua Trivy JSON import (image / filesystem scans: `trivy image --format json ...`)."""
import json

from .. import db
from . import findings
from .findings import WILDCARD


def parse(data: bytes) -> dict:
    doc = json.loads(data)
    vulns = {}
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            if vid.startswith("CVE-"):
                vulns[(vid, v.get("PkgName"))] = {
                    "cve": vid, "package": v.get("PkgName"), "installed": v.get("InstalledVersion"),
                    "fixed": v.get("FixedVersion"), "severity": v.get("Severity"), "os": res.get("Class") == "os-pkgs",
                }
    return {"artifact": doc.get("ArtifactName"), "vulns": list(vulns.values())}


def match_assets(d: dict, asset: str | None) -> list[str]:
    if asset:
        targets = [r["id"] for r in db.run("MATCH (a:Asset {id: $id}) RETURN a.id AS id", id=asset)]
    else:
        targets = [r["id"] for r in db.run("MATCH (a:Asset {image: $img}) RETURN a.id AS id", img=d["artifact"])]
    if not targets:
        raise ValueError(f"no asset matches {asset or d['artifact']!r}; pass ?asset= or set `image:` in assets.yaml")
    return targets


def load(data: bytes, asset: str | None = None) -> dict:
    d = parse(data)
    targets = match_assets(d, asset)
    # shortcut: package vulns are treated as reachable through any exposed port of the asset;
    # upgrade by joining Trivy's package paths to the listening process when runtime data is available.
    rows = [{**v, "asset": a, "port": WILDCARD, "protocol": "tcp", "service": None} for a in targets for v in d["vulns"]]
    return {"artifact": d["artifact"], **findings.save(rows, "trivy", scanned=targets)}
