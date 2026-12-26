"""NIST NVD CVE API 2.0, scoped to CVEs the platform cares about (all KEV + those found in scans)."""
import gzip
import time
from collections import defaultdict

import httpx
import ijson

from .. import config, db
from .fetch import download

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
FEED_MIN = 20  # from this many CVEs in one year, a streamed yearly feed beats rate-limited per-CVE calls


def parse(item: dict) -> dict:
    c = item["cve"]
    m = c.get("metrics", {})
    cvss = {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        if m.get(key):
            primary = next((x for x in m[key] if x.get("type") == "Primary"), m[key][0])
            cvss = primary["cvssData"]
            break
    if not cvss and m.get("cvssMetricV2"):
        d = m["cvssMetricV2"][0]["cvssData"]
        cvss = {"baseScore": d.get("baseScore"), "attackVector": d.get("accessVector"),
                "attackComplexity": d.get("accessComplexity"),
                "privilegesRequired": {"NONE": "NONE", "SINGLE": "LOW"}.get(d.get("authentication"), "HIGH"),
                "confidentialityImpact": d.get("confidentialityImpact"), "integrityImpact": d.get("integrityImpact")}
    # v4 names them vulnConfidentialityImpact / vulnIntegrityImpact.
    conf = cvss.get("confidentialityImpact") or cvss.get("vulnConfidentialityImpact")
    integ = cvss.get("integrityImpact") or cvss.get("vulnIntegrityImpact")
    cwes = {d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE-")}
    return {
        "id": c["id"],
        "description": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""),
        "published": c.get("published"), "modified": c.get("lastModified"),
        "cvss": cvss.get("baseScore"), "av": cvss.get("attackVector"), "ac": cvss.get("attackComplexity"),
        "pr": cvss.get("privilegesRequired"), "ui": cvss.get("userInteraction"),
        "dos_only": conf == "NONE" and integ == "NONE",  # crashes the service, can't take it over
        "info_only": integ == "NONE" and conf not in (None, "NONE"),  # reads data, changes nothing: no foothold
        "cwes": sorted(cwes),
    }


def _get(params: dict) -> dict:
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    for attempt in range(6):
        try:
            r = httpx.get(API, params=params, headers=headers, timeout=60)
        except httpx.TransportError:  # NVD often stalls under load: wait and retry like a rate limit
            if attempt == 5:
                raise
            time.sleep(6 * (attempt + 1))
            continue
        if r.status_code in (403, 429, 503):  # NVD rate limit / overload
            time.sleep(6 * (attempt + 1))
            continue
        r.raise_for_status()
        return r.json()
    r.raise_for_status()


def _save(rows: list[dict]) -> None:
    db.batched("""
        UNWIND $rows AS r MERGE (c:CVE {id: r.id})
        SET c.description = r.description, c.published = r.published, c.modified = r.modified,
            c.cvss = r.cvss, c.av = r.av, c.ac = r.ac, c.pr = r.pr, c.ui = r.ui, c.dos_only = r.dos_only, c.info_only = r.info_only,
            c.nvd_fetched = datetime()
        WITH c, r UNWIND r.cwes AS cwe MERGE (w:CWE {id: cwe}) MERGE (c)-[:HAS_CWE]->(w)""", rows)


def load() -> dict:
    # 1) Every KEV CVE in a few paged calls (hasKev filter).
    start, total = 0, 1
    while start < total:
        page = _get({"hasKev": "", "startIndex": start, "resultsPerPage": 2000})
        total = page["totalResults"]
        _save([parse(v) for v in page["vulnerabilities"]])
        start += page["resultsPerPage"] or 2000
        time.sleep(1 if config.NVD_API_KEY else 6)
    # 2) Scan-found CVEs not yet enriched (stale > 7 days, or fetched before info_only existed): yearly feed or per-CVE API call.
    todo = [r["id"] for r in db.run("""
        MATCH (:Service)-[:HAS_VULN]->(c:CVE)
        WHERE c.nvd_fetched IS NULL OR c.nvd_fetched < datetime() - duration('P7D') OR c.info_only IS NULL
        RETURN DISTINCT c.id AS id""")]
    by_year = defaultdict(set)
    for cid in todo:
        by_year[cid.split("-")[1]].add(cid)
    for year, wanted in by_year.items():
        if len(wanted) >= FEED_MIN:
            path = download(FEED.format(year), f"nvd/nvdcve-2.0-{year}.json.gz", max_age_h=24)
            with gzip.open(path, "rb") as f:  # streamed: yearly feeds are hundreds of MB unpacked
                _save([parse(v) for v in ijson.items(f, "vulnerabilities.item", use_float=True) if v["cve"]["id"] in wanted])
            continue
        for cid in wanted:
            page = _get({"cveId": cid})
            _save([parse(v) for v in page["vulnerabilities"]])
            time.sleep(0.7 if config.NVD_API_KEY else 6.5)
    return {"kev_cves": total, "scan_cves": len(todo), "feed_years": sorted(y for y, w in by_year.items() if len(w) >= FEED_MIN)}
