"""CWE -> CAPEC -> ATT&CK: fallback technique mapping for CVEs CTID does not cover."""
import csv
import io
import re
import zipfile

from .. import db
from .fetch import download

CAPEC_URL = "https://capec.mitre.org/data/csv/1000.csv.zip"
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"


def _rows(path) -> list[dict]:
    zf = zipfile.ZipFile(path)
    return list(csv.DictReader(io.TextIOWrapper(zf.open(zf.namelist()[0]), encoding="utf-8")))


def parse_capec(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        cid = next(iter(r.values()))  # first column header is the quirky "'ID"
        techs = re.findall(r"TAXONOMY NAME:ATTACK:ENTRY ID:([\d.]+)", r.get("Taxonomy Mappings") or "")
        cwes = re.findall(r"\d+", r.get("Related Weaknesses") or "")
        out.append({"id": f"CAPEC-{cid}", "name": r["Name"], "techs": [f"T{t}" for t in techs],
                    "cwes": [f"CWE-{c}" for c in cwes]})
    return out


def load() -> dict:
    cwes = [{"id": f"CWE-{r['CWE-ID']}", "name": r["Name"]} for r in _rows(download(CWE_URL, "cwe.zip", 24 * 30))]
    db.batched("UNWIND $rows AS r MERGE (w:CWE {id: r.id}) SET w.name = r.name", cwes)
    capec = parse_capec(_rows(download(CAPEC_URL, "capec.zip", 24 * 30)))
    db.batched("""
        UNWIND $rows AS r MERGE (a:CAPEC {id: r.id}) SET a.name = r.name
        FOREACH (w IN r.cwes | MERGE (x:CWE {id: w}) MERGE (x)-[:EXPLOITED_BY]->(a))
        WITH a, r UNWIND r.techs AS tid MATCH (t:Technique {id: tid}) MERGE (a)-[:MAPS_TO]->(t)""", capec)
    return {"cwe": len(cwes), "capec": len(capec)}


def link_fallback() -> dict:
    """CVEs with no CTID mapping get ENABLES {source:'capec'} through their CWEs. Run after NVD."""
    db.run("MATCH (:CVE)-[e:ENABLES {source: 'capec'}]->() DELETE e")
    res = db.run("""
        MATCH (c:CVE) WHERE NOT (c)-[:ENABLES {source: 'ctid'}]->()
        MATCH (c)-[:HAS_CWE]->(:CWE)-[:EXPLOITED_BY]->(:CAPEC)-[:MAPS_TO]->(t:Technique)
        MERGE (c)-[e:ENABLES]->(t) ON CREATE SET e.source = 'capec'
        RETURN count(e) AS n""")
    return {"fallback_links": res[0]["n"]}
