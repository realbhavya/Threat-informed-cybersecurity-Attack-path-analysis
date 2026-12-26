"""Shared writer for scanner findings: Asset -[:EXPOSES]-> Service -[:HAS_VULN]-> CVE."""
from .. import db

WILDCARD = "*"  # vuln on a host/package with no known port: reachable through any port of the asset


def resolve_asset(host: str | None, hostname: str | None = None) -> str:
    """Match a scanned host to an inventory asset by id, ip or hostname; unknown hosts go to zone 'unassigned'."""
    keys = [k for k in (host, hostname) if k]
    hit = db.run("""MATCH (a:Asset) WHERE a.id IN $k OR a.ip IN $k OR a.hostname IN $k
                    RETURN a.id AS id LIMIT 1""", k=keys)
    if hit:
        return hit[0]["id"]
    aid = keys[0]
    db.run("""MERGE (z:Zone {id: 'unassigned'}) MERGE (a:Asset {id: $id})
              ON CREATE SET a.ip = $ip, a.hostname = $hn, a.criticality = 3, a.crown_jewel = false
              MERGE (a)-[:IN_ZONE]->(z)""", id=aid, ip=host, hn=hostname)
    return aid


def save(findings: list[dict], source: str, scanned: list[str] = ()) -> dict:
    """findings: {asset, port (int|'*'), protocol, service, cve|None, package, installed, fixed, severity}.
    Replaces this scanner's earlier vulns on the same assets, so fixed CVEs drop out on rescan.
    `scanned` names assets the scan covered, so a clean result clears them too."""
    assets = sorted({f["asset"] for f in findings} | set(scanned))
    # Keep each finding's first-seen date across rescans: remediation deadlines count from it.
    seen = {r["k"]: r["d"] for r in db.run("""
        MATCH (a:Asset)-[:EXPOSES]->(:Service)-[v:HAS_VULN]->(c:CVE) WHERE a.id IN $assets AND v.first_seen IS NOT NULL
        RETURN a.id + '|' + c.id AS k, min(v.first_seen) AS d""", assets=assets)}
    db.run("""MATCH (a:Asset)-[:EXPOSES]->(:Service)-[v:HAS_VULN {source: $src}]->()
              WHERE a.id IN $assets DELETE v""", src=source, assets=assets)
    # One relationship per CVE and service, so it must remember every OS package carrying it (null: not only OS ones).
    packages = {}
    for f in findings:
        packages.setdefault((f["asset"], f["port"], f.get("cve")), set()).add(f["package"] if f.get("os") else None)
    for f in findings:
        names = packages[(f["asset"], f["port"], f.get("cve"))]
        f["os_packages"] = None if None in names else sorted(names)
        f["sid"] = f"{f['asset']}:{f['port']}/{f.get('protocol') or 'tcp'}"
        f["source"] = source
        f["first_seen"] = seen.get(f"{f['asset']}|{f.get('cve')}")
    db.run("MATCH (a:Asset) WHERE a.id IN $ids SET a.scanned = toString(date())", ids=assets)
    db.batched("""
        UNWIND $rows AS f MATCH (a:Asset {id: f.asset})
        MERGE (s:Service {id: f.sid})
        SET s.port = CASE WHEN f.port = '*' THEN null ELSE f.port END, s.protocol = f.protocol,
            s.name = coalesce(f.service, s.name)
        MERGE (a)-[:EXPOSES]->(s)
        WITH s, f WHERE f.cve IS NOT NULL
        MERGE (c:CVE {id: f.cve})
        MERGE (s)-[v:HAS_VULN {source: f.source}]->(c)
        SET v.package = f.package, v.installed = f.installed, v.fixed = f.fixed, v.severity = f.severity,
            v.os_packages = f.os_packages,
            v.first_seen = coalesce(f.first_seen, toString(date()))""",
               findings)
    return {"assets": len(assets), "findings": len(findings),
            "cves": len({f["cve"] for f in findings if f.get("cve")})}
