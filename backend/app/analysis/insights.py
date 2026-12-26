"""How far to trust the numbers: what the data is missing, and whether the advice survives other assumptions."""
from dataclasses import replace
from datetime import date, datetime, timezone

from .. import config, db
from ..ingest.ctid import KEV as KEV_MAPPING
from .controls import prioritize
from .edges import fetch_branch_mismatches

STALE_SCAN_DAYS = 30
STALE_SYNC_HOURS = 48


def facts() -> dict:
    ids = lambda q: [r["id"] for r in db.run(q + " RETURN DISTINCT x.id AS id ORDER BY id")]
    on_assets = "MATCH (:Asset)-[:EXPOSES]->(:Service)-[:HAS_VULN]->(x:CVE) "
    sync = db.run("MATCH (m:Meta {id: 'sync'}) RETURN m.at AS at")
    return {
        "unmatched": ids("MATCH (x:Asset)-[:IN_ZONE]->(:Zone {id: 'unassigned'})"),
        "unscanned": ids("""MATCH (x:Asset) WHERE x.id <> 'INTERNET' AND NOT x.id STARTS WITH 's3:' AND x.scanned IS NULL
                            AND NOT EXISTS { MATCH (x)-[:EXPOSES]->()-[:HAS_VULN]->() }"""),
        "scans": {r["id"]: r["at"] for r in db.run("MATCH (a:Asset) WHERE a.scanned IS NOT NULL RETURN a.id AS id, a.scanned AS at")},
        "unmapped": ids(on_assets + "WHERE NOT (x)-[:ENABLES]->()"),
        "rough": ids(on_assets + "WHERE (x)-[:ENABLES {source: 'capec'}]->()"),
        "no_epss": ids(on_assets + "WHERE x.epss IS NULL"),
        "no_impact": ids(on_assets + "WHERE x.info_only IS NULL"),
        "no_runtime": ids("MATCH (x:Asset)-[:EXPOSES]->()-[:HAS_VULN {source: 'trivy'}]->() WHERE x.running IS NULL"),
        "branch_mismatch": sorted(f"{a}|{c}" for a, c in fetch_branch_mismatches()),
        "synced": sync[0]["at"] if sync else None,
    }


def health(f: dict, now: datetime | None = None) -> list[dict]:
    """Gaps that can make the platform say "safe" when it doesn't know, worst first."""
    now = now or datetime.now(timezone.utc)
    out = []

    def gap(level, title, detail, items=()):
        out.append({"level": level, "title": title, "detail": detail, "count": len(items), "items": list(items)[:20]})

    if f["unmatched"]:
        gap("high", "Scanned hosts missing from the inventory", "Their network exposure is unknown. Add them to assets.yaml.", f["unmatched"])
    if f["unscanned"]:
        gap("high", "Assets with no scan", "No findings here means not looked at, not clean.", f["unscanned"])
    if f.get("no_runtime"):
        gap("medium", "Installed packages assumed to be running",
            "Routes may use software nothing runs. Upload each asset's list from scripts/running-packages.sh.", f["no_runtime"])
    if f.get("branch_mismatch"):
        gap("low", "CVEs whose fixed versions don't include the installed branch",
            "The scan's fix-version list names other branches, not this one. It still counts, at a third weight, "
            "until you confirm it (mark it confirmed in assets.yaml) or rule it out (mark it a false positive in the Worklist).",
            f["branch_mismatch"])
    stale = sorted(a for a, at in f["scans"].items() if (now.date() - date.fromisoformat(at)).days > STALE_SCAN_DAYS)
    if stale:
        gap("medium", f"Scans older than {STALE_SCAN_DAYS} days", "Rescan these assets.", stale)
    if not f["synced"]:
        gap("high", "Threat data has never been synced here", "Run a threat-data sync from the Import page.")
    elif (now - datetime.fromisoformat(f["synced"])).total_seconds() > STALE_SYNC_HOURS * 3600:
        gap("medium", "Threat data is out of date", f"Last synced {f['synced'][:10]}.")
    if f["no_impact"]:
        gap("medium", "CVEs with unknown impact", "They count as full takeover until the next NVD sync.", f["no_impact"])
    if f["no_epss"]:
        gap("medium", "CVEs without an EPSS score", "Scored from CVSS severity, which is a weak stand-in.", f["no_epss"])
    if f["unmapped"]:
        gap("low", "CVEs with no technique mapping", "Only generic network-exploit controls apply to them.", f["unmapped"])
    if f["rough"]:
        released = KEV_MAPPING.rsplit("/", 1)[-1].split("_")[0].removeprefix("kev-")
        gap("low", "CVEs mapped only through their weakness class",
            f"The curated CVE-to-ATT&CK mapping was released {released} and doesn't cover them.", f["rough"])
    return out


def sensitivity(m, k: int = config.PATHS_K) -> dict:
    """Change one assumption at a time and see whether the first three fixes stay the same."""
    def run(label, model, k):
        res = prioritize(model, steps=3, k=k)
        return {"assumption": label, "exposure": res["exposure_before"], "fixes": [s["id"] for s in res["plan"]]}

    base = run("Current settings", m, k)
    variants = [
        (f"Each control cuts {m.control_effect / 2:.0%}", replace(m, control_effect=m.control_effect / 2), k),
        (f"Each control cuts {min(m.control_effect * 2, 0.9):.0%}", replace(m, control_effect=min(m.control_effect * 2, 0.9)), k),
        (f"Package CVEs at {m.wildcard / 2:.0%} strength", replace(m, wildcard=m.wildcard / 2), k),
        (f"Package CVEs at {min(m.wildcard * 2, 1):.0%} strength", replace(m, wildcard=min(m.wildcard * 2, 1)), k),
        ("Only the best exploit per hop counts", replace(m, extra_exploits=0), k),
        ("Further exploits weigh twice as much", replace(m, extra_exploits=min(m.extra_exploits * 2, 1)), k),
        (f"{max(1, k // 2)} routes per crown jewel", m, max(1, k // 2)),
        (f"{k * 2} routes per crown jewel", m, k * 2),
    ]
    rows = [run(*v) for v in variants]
    for r in rows:
        r["same_first_fix"] = r["fixes"][:1] == base["fixes"][:1]
        r["shared"] = len(set(r["fixes"]) & set(base["fixes"]))
    return {"base": base, "variants": rows, "stable": sum(r["same_first_fix"] for r in rows), "total": len(rows)}
