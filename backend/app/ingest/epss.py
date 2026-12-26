"""FIRST EPSS exploit-probability scores for every CVE in the graph."""
import time

import httpx

from .. import db

API = "https://api.first.org/data/v1/epss"


def _get(cves: list[str]) -> dict:
    """FIRST's API returns the odd 502/503 under load; retry so an unattended daily sync survives it."""
    for attempt in range(4):
        try:
            r = httpx.get(API, params={"cve": ",".join(cves)}, timeout=60)
            if r.status_code < 500:
                r.raise_for_status()
                return r.json()
        except httpx.TransportError:
            if attempt == 3:
                raise
        time.sleep(5 * (attempt + 1))
    r.raise_for_status()


def load() -> dict:
    ids = [r["id"] for r in db.run("MATCH (c:CVE) RETURN c.id AS id")]
    rows = []
    for i in range(0, len(ids), 100):
        rows += [{"id": d["cve"], "epss": float(d["epss"]), "pct": float(d["percentile"]), "date": d["date"]}
                 for d in _get(ids[i : i + 100])["data"]]
    db.batched("UNWIND $rows AS r MATCH (c:CVE {id: r.id}) SET c.epss = r.epss, c.epss_percentile = r.pct, c.epss_date = r.date", rows)
    return {"scored": len(rows)}
