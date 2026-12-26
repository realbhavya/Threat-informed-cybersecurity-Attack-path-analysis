"""Snapshots of the environment's risk, so changes can be reported: what got worse, what got fixed.

A snapshot is taken automatically before every threat-data sync and every import, so comparing today
with the latest snapshot shows exactly what that sync or import changed.
"""
import json
import logging
from datetime import datetime, timezone

from .. import db
from . import edges, paths

EPSS_JUMP = 0.1  # report an EPSS rise of at least 10 points


def state() -> dict:
    m = edges.load_model()
    exp = paths.exposure(edges.build_graph(m), m)
    rows = db.run("""MATCH (a:Asset)-[:EXPOSES]->(:Service)-[:HAS_VULN]->(c:CVE)
                     RETURN DISTINCT a.id AS a, c.id AS c, coalesce(c.kev, false) AS kev, c.epss AS epss""")
    return {
        "org_exposure": exp["org_exposure"],
        "targets": {t: v["exposure"] for t, v in exp["targets"].items()},
        "routes": sorted({" > ".join(p["nodes"]) for v in exp["targets"].values() for p in v["paths"]}),
        "findings": sorted({f"{r['a']}|{r['c']}" for r in rows}),
        "kev": sorted({r["c"] for r in rows if r["kev"]}),
        "epss": {r["c"]: r["epss"] for r in rows if r["epss"] is not None},
    }


def capture(reason: str) -> dict | None:
    """Store the current state; skipped when nothing changed since the latest snapshot."""
    s = state()
    if not s["findings"] and not s["targets"]:
        return None  # nothing imported yet
    data = json.dumps(s, sort_keys=True)
    last = db.run("MATCH (n:Snapshot) RETURN n.data AS data ORDER BY n.at DESC LIMIT 1")
    if last and last[0]["data"] == data:
        return None
    now = datetime.now(timezone.utc)
    at, sid = now.isoformat(timespec="seconds"), now.isoformat(timespec="milliseconds")
    db.run("""CREATE (:Snapshot {id: $id, at: $at, reason: $reason, org_exposure: $exp,
                                 findings: $f, kev: $k, data: $data})""",
           id=sid, at=at, reason=reason, exp=s["org_exposure"], f=len(s["findings"]), k=len(s["kev"]), data=data)
    return {"id": sid, "at": at, "reason": reason}


def capture_quietly(reason: str):
    """For hooks before syncs and imports: a failed snapshot must never block the real work."""
    try:
        capture(reason)
    except Exception:
        logging.exception("snapshot failed")


def timeline() -> list[dict]:
    return db.run("""MATCH (n:Snapshot) RETURN n.id AS id, n.at AS at, n.reason AS reason,
                     n.org_exposure AS org_exposure, n.findings AS findings, n.kev AS kev ORDER BY n.at""")


def load(snapshot_id: str | None) -> dict | None:
    q = ("MATCH (n:Snapshot {id: $id}) RETURN n.id AS id, n.at AS at, n.reason AS reason, n.data AS data" if snapshot_id
         else "MATCH (n:Snapshot) RETURN n.id AS id, n.at AS at, n.reason AS reason, n.data AS data ORDER BY n.at DESC LIMIT 1")
    r = db.run(q, id=snapshot_id)
    return {**r[0], "data": json.loads(r[0]["data"])} if r else None


def diff(old: dict, new: dict) -> dict:
    """What changed between two states, in the terms a security team acts on."""
    of, nf = set(old["findings"]), set(new["findings"])
    orr, nr = set(old["routes"]), set(new["routes"])
    assets_by_cve = {}
    for f in nf:
        a, c = f.split("|", 1)
        assets_by_cve.setdefault(c, set()).add(a)
    return {
        "exposure": {"before": old["org_exposure"], "after": new["org_exposure"]},
        "targets": [{"id": t, "before": old["targets"].get(t, 0.0), "after": new["targets"].get(t, 0.0)}
                    for t in sorted(set(old["targets"]) | set(new["targets"]))],
        "new_kev": sorted(set(new["kev"]) - set(old["kev"])),  # newly listed by CISA, or newly found on an asset
        "new_findings": sorted(nf - of),
        "fixed_findings": sorted(of - nf),
        "new_routes": [r.split(" > ") for r in sorted(nr - orr)],
        "closed_routes": [r.split(" > ") for r in sorted(orr - nr)],
        "epss_jumps": sorted(({"cve": c, "before": old["epss"][c], "after": p, "assets": sorted(assets_by_cve.get(c, ()))}
                              for c, p in new["epss"].items()
                              if c in old["epss"] and p - old["epss"][c] >= EPSS_JUMP), key=lambda j: j["before"] - j["after"]),
    }
