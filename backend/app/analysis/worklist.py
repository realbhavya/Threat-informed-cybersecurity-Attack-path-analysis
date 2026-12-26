"""Vulnerability worklist: every finding, ranked by what it does for an attacker's routes to the crown jewels.

A scanner reports every CVE alike. Here a finding is ranked by its role in the attack graph:
  P1 fix now      the best exploit on a route to a crown jewel, or exploited in the wild and reachable
  P2 this month   usable on a route, exploited in the wild, or likely to be exploited (EPSS) and reachable
  P3 this quarter reachable from the internet through some route
  P4 backlog      no known route reaches it (or it needs local access)
"""
from datetime import date, timedelta

import networkx as nx

from .. import db
from ..importers.inventory import INTERNET
from .controls import TOP_CVES
from .edges import IDLE, branch_ok

SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}  # remediation window per tier, counted from first seen
EPSS_LIKELY = 0.1  # top ~5% of CVEs by EPSS


def fetch() -> list[dict]:
    """One row per (asset, CVE), with scanner detail, threat intel and any suppression."""
    return db.run("""
        MATCH (a:Asset)-[:EXPOSES]->(s:Service)-[v:HAS_VULN]->(c:CVE)
        OPTIONAL MATCH (a)-[:IN_ZONE]->(z:Zone)
        WITH a, z, c, collect(DISTINCT s.port) AS ports, collect(DISTINCT v.source) AS sources,
             collect(DISTINCT CASE WHEN v.package IS NULL THEN null
                     ELSE {package: v.package, installed: v.installed, fixed: v.fixed} END) AS packages,
             min(v.first_seen) AS first_seen, collect(v) AS vs
        OPTIONAL MATCH (x:Suppression {id: a.id + '|' + c.id})
        RETURN a.id AS asset, a.owner AS owner, z.id AS zone, a.criticality AS criticality,
               coalesce(a.crown_jewel, false) AS crown_jewel, c.id AS cve, coalesce(c.kev, false) AS kev,
               c.kev_due AS kev_due, coalesce(c.kev_ransomware, false) AS ransomware, c.kev_name AS kev_name,
               c.epss AS epss, c.cvss AS cvss, c.av AS av, left(coalesce(c.kev_description, c.description, ''), 240) AS summary,
               ports, sources, packages[..5] AS packages, coalesce(first_seen, toString(date())) AS first_seen,
               x.status AS status, x.note AS note, x.until AS until, x.at AS status_at, """ + IDLE + """ AS idle,
               head([y IN vs WHERE y.llm_at IS NOT NULL | y.llm_exploitable]) AS llm_exploitable,
               head([y IN vs WHERE y.llm_at IS NOT NULL | y.llm_reason]) AS llm_reason""")


def route_roles(exp: dict) -> dict:
    """(asset, cve) -> {'top': bool, 'targets': set}: one of a hop's best exploits on a top route into that asset.
    Only the leading few count; the long tail of package CVEs on a hop adds nothing while the best one works."""
    roles = {}
    for target, t in exp["targets"].items():
        for p in t["paths"]:
            for h in p["hops"]:
                for c in h["cves"][:max(TOP_CVES, len(h["top"]))]:  # every tied best exploit, however many
                    r = roles.setdefault((h["to"], c), {"top": False, "targets": set()})
                    r["top"] |= c in h["top"]
                    r["targets"].add(target)
    return roles


def reachable_findings(G: nx.DiGraph) -> set:
    """(asset, cve) pairs an attacker coming from the internet can hit: on an edge out of a reachable node."""
    if INTERNET not in G:
        return set()
    src = {INTERNET} | nx.descendants(G, INTERNET)
    return {(b, c) for a, b, e in G.edges(data=True) if a in src for c in e["cves"]}


def tier(f: dict, role: dict | None, reachable: bool) -> tuple[int, str]:
    jewels = ", ".join(sorted(role["targets"])) if role else ""
    if role and role["top"]:
        return 1, f"Best exploit on a route to {jewels}"
    if f["kev"] and reachable:
        return 1, "Exploited in the wild and reachable from the internet"
    if role:
        return 2, f"Usable on a route to {jewels}"
    if f.get("zone") == "unassigned" and f["av"] not in ("LOCAL", "PHYSICAL"):
        t = 1 if f["kev"] else 2 if (f["epss"] or 0) >= EPSS_LIKELY else 3
        return t, "Host isn't in the inventory, so its exposure is unknown"
    if f.get("idle"):  # still needs patching, but no route can use it today
        return (3 if f["kev"] else 4), "Installed, but no running process was seen using it"
    pkgs = [p for p in (f.get("packages") or []) if p]  # shortcut: only the first 5 packages are checked (see fetch())
    if pkgs and all(not branch_ok(p["installed"], p["fixed"]) for p in pkgs):
        return (3 if f["kev"] else 4), "Installed version isn't in the CVE's list of fixed branches — may not apply"
    if f["kev"]:
        return 2, "Exploited in the wild"
    if reachable and (f["epss"] or 0) >= EPSS_LIKELY:
        e = "over 99%" if f["epss"] > 0.99 else f"{f['epss']:.0%}"
        return 2, f"Likely to be exploited (EPSS {e}) and reachable"
    if reachable:
        return 3, "Reachable from the internet"
    if f["av"] in ("LOCAL", "PHYSICAL"):
        return 4, "Needs local access to the host"
    return 4, "No known route reaches it"


def rank(rows: list[dict], G: nx.DiGraph, exp: dict, today: date | None = None) -> list[dict]:
    today = today or date.today()
    roles, reach = route_roles(exp), reachable_findings(G)
    out = []
    for f in rows:
        key = (f["asset"], f["cve"])
        t, why = tier(f, roles.get(key), key in reach)
        due = date.fromisoformat(f["first_seen"]) + timedelta(days=SLA_DAYS[t])
        status = f.get("status")
        if status == "accepted" and f.get("until") and date.fromisoformat(f["until"]) < today:
            status = None  # risk acceptance expired: the finding is open again
        out.append({**f, "tier": t, "reason": why, "due": due.isoformat(), "days_left": (due - today).days,
                    "past_kev_due": bool(f["kev"] and f["kev_due"] and date.fromisoformat(f["kev_due"]) < today),
                    "on_route": key in roles, "status": status or "open"})
    out.sort(key=lambda r: (r["status"] != "open", r["tier"], not r["kev"], -(r["epss"] or 0), -(r["criticality"] or 0)))
    return out
