import logging
import secrets
import threading
import time
from xml.etree.ElementTree import ParseError

import yaml
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

import math
from urllib.parse import urlsplit
from datetime import date, datetime, timedelta, timezone
from typing import Literal

import networkx as nx

from . import alerts, config, db, ingest
from .analysis import actors, advisory, chokepoints, component_check, controls, detection, edges, effort, gate, history, insights, paths, replay, simulate, worklist
from .importers import aws, inventory, nessus, runtime, trivy

logging.basicConfig(level=logging.INFO)


def require_key(x_api_key: str | None = Header(default=None)):
    if config.API_KEY and not secrets.compare_digest(x_api_key or "", config.API_KEY):
        raise HTTPException(401, "invalid or missing X-API-Key")


app = FastAPI(title="Threat-Informed Attack-Path Platform", version="1.0", dependencies=[Depends(require_key)])


@app.middleware("http")
async def refuse_cross_site_writes(request: Request, call_next):
    """A web page open in the user's browser must not be able to change data, with or without an API key."""
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("sec-fetch-site") in ("cross-site", "same-site"):
        return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
    return await call_next(request)


if not config.API_KEY:  # keyless is for local use: refuse other host names, which blocks DNS rebinding
    logging.warning("API_KEY is not set: the API is unauthenticated and answers only to %s", config.ALLOWED_HOSTS)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)
_jobs: dict[str, dict] = {}
_ingest_lock = threading.Lock()


@app.on_event("startup")
def _startup():
    db.init_schema()
    # Findings imported before first-seen tracking existed start their clock today.
    db.run("MATCH ()-[v:HAS_VULN]->() WHERE v.first_seen IS NULL SET v.first_seen = toString(date())")
    if config.AUTO_SYNC_HOURS > 0:
        threading.Thread(target=_scheduler, daemon=True, name="auto-sync").start()


def _last_sync() -> datetime | None:
    r = db.run("MATCH (m:Meta {id: 'sync'}) RETURN m.at AS at")
    if r and r[0]["at"]:
        return datetime.fromisoformat(r[0]["at"])
    kev_cache = config.CACHE_DIR / "kev.json"  # data loaded before sync tracking: the KEV download time
    return datetime.fromtimestamp(kev_cache.stat().st_mtime, timezone.utc) if kev_cache.exists() else None


def _scheduler():
    time.sleep(60)  # let the API come up first
    while True:
        try:
            last = _last_sync()
            if last and datetime.now(timezone.utc) - last >= timedelta(hours=config.AUTO_SYNC_HOURS):
                job = f"auto-{int(time.time() * 1000)}"
                _jobs[job] = {"status": "running", "steps": config.AUTO_SYNC_STEPS, "auto": True}
                _run_ingest(job, config.AUTO_SYNC_STEPS)
        except Exception:
            logging.exception("auto-sync failed")
        time.sleep(600)


async def _read(file: UploadFile) -> bytes:
    data = await file.read(config.MAX_UPLOAD_BYTES + 1)
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"file larger than {config.MAX_UPLOAD_BYTES} bytes")
    return data


def _bad_input(fn, *args):
    # ValueError covers JSONDecodeError, UnicodeDecodeError and defusedxml's forbidden-entity errors.
    try:
        return fn(*args)
    except (ValueError, KeyError, TypeError, yaml.YAMLError, ParseError) as e:
        raise HTTPException(400, f"invalid file: {e}")


@app.get("/health")
def health():
    db.run("RETURN 1")
    return {"ok": True}


@app.get("/data-health")
def data_health():
    return insights.health(insights.facts())


@app.get("/sensitivity")
def get_sensitivity():
    return insights.sensitivity(edges.load_model())


@app.get("/stats")
def stats():
    rows = db.run("""
        CALL () { MATCH (n:Technique) RETURN 'techniques' AS k, count(n) AS v
          UNION MATCH (n:CVE {kev: true}) RETURN 'kev' AS k, count(n) AS v
          UNION MATCH (n:CVE) RETURN 'cves' AS k, count(n) AS v
          UNION MATCH (n:D3fend) RETURN 'd3fend' AS k, count(n) AS v
          UNION MATCH (n:Control) RETURN 'controls' AS k, count(n) AS v
          UNION MATCH (n:Asset) WHERE n.id <> 'INTERNET' RETURN 'assets' AS k, count(n) AS v
          UNION MATCH (:Service)-[v:HAS_VULN]->() RETURN 'findings' AS k, count(v) AS v
          UNION MATCH (n:Chunk) RETURN 'chunks' AS k, count(n) AS v }
        RETURN k, v""")
    return {r["k"]: r["v"] for r in rows}


# ---------- ingestion ----------
class IngestReq(BaseModel):
    steps: list[str] = ["all"]


def _run_ingest(job: str, steps: list[str]):
    if not _ingest_lock.acquire(blocking=False):
        _jobs[job] = {"status": "rejected", "error": "another ingest is running"}
        return
    try:
        history.capture_quietly("Before threat-data sync")
        _jobs[job]["result"] = ingest.run(steps)
        _jobs[job]["status"] = "done"
        db.run("MERGE (m:Meta {id: 'sync'}) SET m.at = $at, m.steps = $steps",
               at=datetime.now(timezone.utc).isoformat(timespec="seconds"), steps=steps)
        _alert_after_sync()
    except Exception as e:
        logging.exception("ingest failed")
        _jobs[job].update(status="failed", error=str(e))
    finally:
        _ingest_lock.release()


@app.post("/ingest", status_code=202)
def start_ingest(req: IngestReq, bg: BackgroundTasks):
    bad = set(req.steps) - set(ingest.STEPS) - {"all"}
    if bad:
        raise HTTPException(400, f"unknown steps {sorted(bad)}")
    job = f"ingest-{int(time.time() * 1000)}"
    _jobs[job] = {"status": "running", "steps": req.steps}
    bg.add_task(_run_ingest, job, req.steps)
    return {"job": job}


@app.get("/sync")
def sync_status():
    last = _last_sync()
    running = [{"job": j, **v} for j, v in _jobs.items() if v.get("status") == "running"]
    return {"last": last and last.isoformat(timespec="seconds"), "running": running,
            "auto_hours": config.AUTO_SYNC_HOURS, "auto_steps": config.AUTO_SYNC_STEPS,
            "next": last and config.AUTO_SYNC_HOURS > 0
                    and (last + timedelta(hours=config.AUTO_SYNC_HOURS)).isoformat(timespec="seconds")}


@app.get("/jobs/{job}")
def job_status(job: str):
    if job not in _jobs:
        raise HTTPException(404)
    return _jobs[job]


# ---------- environment import ----------
@app.post("/import/inventory")
async def import_inventory(file: UploadFile):
    data = await _read(file)
    history.capture_quietly("Before inventory import")
    return _bad_input(inventory.load, data.decode("utf-8"))


@app.post("/import/nessus")
async def import_nessus(file: UploadFile):
    data = await _read(file)
    history.capture_quietly("Before Nessus import")
    return _bad_input(nessus.load, data)


@app.post("/import/trivy")
async def import_trivy(file: UploadFile, asset: str | None = None):
    data = await _read(file)
    history.capture_quietly("Before Trivy import")
    return _bad_input(trivy.load, data, asset)


@app.post("/import/runtime")
async def import_runtime(file: UploadFile, asset: str):
    """The OS packages running processes use (scripts/running-packages.sh). Findings in other OS packages stop
    forming attack routes on this asset; they stay in the worklist."""
    data = await _read(file)
    history.capture_quietly("Before running-software import")
    return _bad_input(lambda: runtime.load(data.decode("utf-8"), asset))


@app.post("/import/aws")
def import_aws(region: str | None = None):
    """Read-only pull of EC2 / security groups / IAM roles / S3 (real AWS or Moto via AWS_ENDPOINT_URL)."""
    try:
        history.capture_quietly("Before AWS import")
        return aws.load(region)
    except Exception as e:  # botocore credential / endpoint errors
        if type(e).__module__.startswith("botocore"):
            raise HTTPException(502, f"AWS: {e}")
        raise


@app.get("/assets")
def assets():
    return db.run("""
        MATCH (a:Asset) WHERE a.id <> 'INTERNET' OPTIONAL MATCH (a)-[:IN_ZONE]->(z)
        OPTIONAL MATCH (a)-[:EXPOSES]->(:Service)-[:HAS_VULN]->(c:CVE)
        RETURN a.id AS id, z.id AS zone, a.ip AS ip, a.owner AS owner, a.criticality AS criticality, a.crown_jewel AS crown_jewel,
               count(DISTINCT c) AS cves, count(DISTINCT CASE WHEN c.kev THEN c END) AS kev_cves,
               max(c.epss) AS max_epss
        ORDER BY crown_jewel DESC, kev_cves DESC, cves DESC""")


def _analysis(k: int = config.PATHS_K):
    m = edges.load_model()
    G = edges.build_graph(m)
    return m, G, paths.exposure(G, m, k)


def _worklist(G=None, exp=None) -> list[dict]:
    if G is None:
        _, G, exp = _analysis()
    return worklist.rank(worklist.fetch(), G, exp)


@app.get("/assets/{asset_id}")
def asset_detail(asset_id: str):
    """One asset: how attackers reach it, what they reach from it (blast radius), and its findings."""
    info = db.run("""MATCH (a:Asset {id: $id}) OPTIONAL MATCH (a)-[:IN_ZONE]->(z)
                     OPTIONAL MATCH (a)-[:HAS_ROLE]->(r:IAMRole)
                     RETURN a {.*} AS a, z.id AS zone, collect(DISTINCT r.id) AS roles""", id=asset_id)
    if not info or asset_id == inventory.INTERNET:
        raise HTTPException(404, f"unknown asset {asset_id}")
    m, G, exp = _analysis()
    inbound = paths.top_paths(G, asset_id, 3)
    reach = []
    if asset_id in G:
        dist, route = nx.single_source_dijkstra(G, asset_id, weight="cost")
        reach = sorted(({"id": n, "p": math.exp(-d), "path": route[n], "crown_jewel": m.assets[n]["crown_jewel"],
                         "criticality": m.assets[n]["criticality"]}
                        for n, d in dist.items() if n not in (asset_id, inventory.INTERNET)), key=lambda r: -r["p"])
    G2 = G.copy()
    if asset_id in G2:
        G2.remove_edges_from(list(G2.in_edges(asset_id)) + list(G2.out_edges(asset_id)))
    a = info[0]["a"]
    return {"id": asset_id, "zone": info[0]["zone"], "roles": info[0]["roles"],
            **{k: a.get(k) for k in ("ip", "hostname", "public_ip", "image", "owner", "criticality", "crown_jewel", "cloud", "instance_id", "imds_v2")},
            "inbound": [{"nodes": p["nodes"], "likelihood": p["likelihood"],
                         "hops": [{"p": h["p"], "via": _via(h["cves"][0])} for h in p["hops"]]} for p in inbound],
            "blast_radius": reach,
            "isolate": {"before": exp["org_exposure"], "after": paths.exposure(G2, m)["org_exposure"]},
            "findings": [f for f in _worklist(G, exp) if f["asset"] == asset_id]}


@app.get("/worklist")
def get_worklist():
    """Every finding, ranked by its role in attack routes (P1 fix now ... P4 backlog), with due dates and owners."""
    return _worklist()


class FindingStatus(BaseModel):
    asset: str = Field(max_length=300)
    cve: str = Field(max_length=100)
    status: Literal["open", "accepted", "false_positive"]
    note: str = Field(default="", max_length=2000)
    until: date | None = None  # accepted risk expires and the finding reopens


@app.put("/findings/status")
def set_finding_status(body: FindingStatus):
    """Accept a risk (with a reason and an expiry) or mark a false positive; 'open' undoes either.
    False positives drop out of the attack graph; accepted risks still count, they just leave the queue."""
    if not db.run("MATCH (a:Asset {id: $a})-[:EXPOSES]->(:Service)-[:HAS_VULN]->(:CVE {id: $c}) RETURN 1 LIMIT 1",
                  a=body.asset, c=body.cve):
        raise HTTPException(404, f"{body.cve} is not a finding on {body.asset}")
    if body.status in ("accepted", "false_positive") and not body.note.strip():
        raise HTTPException(400, "give a reason, so the decision can be reviewed later")
    sid = f"{body.asset}|{body.cve}"
    if body.status == "open":
        db.run("MATCH (x:Suppression {id: $id}) DELETE x", id=sid)
    else:
        db.run("""MERGE (x:Suppression {id: $id}) SET x.asset = $a, x.cve = $c, x.status = $s, x.note = $n,
                  x.until = $u, x.at = $at""", id=sid, a=body.asset, c=body.cve, s=body.status, n=body.note.strip(),
               u=body.until and body.until.isoformat(), at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    return {"id": sid, "status": body.status}


class ComponentCheckReq(BaseModel):
    asset: str = Field(max_length=300)
    cve: str = Field(max_length=100)
    force: bool = False


@app.post("/worklist/component-check")
def component_check_endpoint(body: ComponentCheckReq):
    """Ask the configured LLM whether this finding's vulnerable part looks like it's actually in use, or
    just an unrelated part of the same package (e.g. a client library, when the CVE is in a server that
    isn't running). Advisory only, cached per (asset, CVE): never changes the attack graph. Confirm or
    reject the suggestion the normal way, via PUT /findings/status."""
    try:
        return component_check.check(body.asset, body.cve, body.force)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.get("/history")
def get_history():
    return history.timeline()


@app.post("/history")
def take_snapshot():
    return history.capture("Saved by hand") or {"skipped": "nothing changed since the latest snapshot"}


@app.get("/changes")
def get_changes(since: str | None = None):
    """Today compared with a snapshot (default: the latest, i.e. what the last sync or import changed)."""
    snap = history.load(since)
    if not snap:
        return {"since": None}
    d = history.diff(snap["data"], history.state())
    wl = {(f["asset"], f["cve"]): f for f in _worklist()}
    pick = lambda f: {k: f[k] for k in ("asset", "cve", "tier", "reason", "kev", "epss", "owner")}
    d["new_findings"] = sorted((pick(wl[tuple(k.split("|", 1))]) for k in d["new_findings"] if tuple(k.split("|", 1)) in wl),
                               key=lambda f: (f["tier"], -(f["epss"] or 0)))
    d["fixed_findings"] = [dict(zip(("asset", "cve"), k.split("|", 1))) for k in d["fixed_findings"]]
    kev = {r["id"]: r for r in db.run("""UNWIND $ids AS id MATCH (c:CVE {id: id})
        RETURN c.id AS id, c.kev_name AS name, c.kev_added AS added, c.kev_due AS due,
               coalesce(c.kev_ransomware, false) AS ransomware""", ids=d["new_kev"])}
    d["new_kev"] = [{**kev.get(c, {"id": c}), "assets": sorted({f["asset"] for f in wl.values() if f["cve"] == c}),
                     "owners": sorted({f["owner"] for f in wl.values() if f["cve"] == c and f["owner"]})}
                    for c in d["new_kev"]]
    return {"since": {k: snap[k] for k in ("id", "at", "reason")}, **d}


# ---------- alerts ----------
def _alert_after_sync():
    """What the sync just changed (against the snapshot taken before it), to Slack / Teams. Never fails the sync."""
    try:
        hooks, _ = alerts.parse(config.ALERT_WEBHOOKS)
        msg = hooks and alerts.message(get_changes(), config.PUBLIC_UI_URL)
        if msg:
            alerts.send(msg, hooks)
    except Exception:
        logging.exception("alert after sync failed")


@app.get("/alerts")
def alert_status():
    """Where alerts go (kind and host only: webhook URLs are secrets), the last one sent, and what the next would say."""
    hooks, bad = alerts.parse(config.ALERT_WEBHOOKS)
    return {"webhooks": [{"kind": k, "host": urlsplit(u).hostname} for k, u in hooks], "invalid": bad,
            "min_rise": config.ALERT_MIN_RISE, "link": bool(config.PUBLIC_UI_URL), "last": alerts.last(),
            "preview": alerts.message(get_changes(), config.PUBLIC_UI_URL)}


@app.post("/alerts/test")
def alert_test():
    """Send what the next alert would say now, or a short test message when nothing needs one."""
    hooks, bad = alerts.parse(config.ALERT_WEBHOOKS)
    if not hooks:
        raise HTTPException(400, "No webhook set: add ALERT_WEBHOOKS to .env and restart the API"
                                 + (f" ({bad} entr{'y' if bad == 1 else 'ies'} there aren't valid URLs)" if bad else ""))
    msg = alerts.message(get_changes(), config.PUBLIC_UI_URL) or {
        "title": "Test alert from Threat paths", "since": None,
        "sections": [{"heading": "Nothing needs you right now", "lines": [
            "No newly exploited CVEs on your assets, new attack routes or exposure rise since the last sync. A real alert lists them here."]}],
        "link": f"{config.PUBLIC_UI_URL.rstrip('/')}/#Changes" if config.PUBLIC_UI_URL else None}
    msg = {**msg, "title": f"Test: {msg['title']}" if not msg["title"].startswith("Test") else msg["title"]}
    return {"title": msg["title"], "results": alerts.send(msg, hooks)}


@app.get("/search")
def search(q: str = Query(min_length=2, max_length=100)):
    """Top-bar search: assets by name, IP, hostname or owner; CVEs found in the environment."""
    return {
        "assets": db.run("""MATCH (a:Asset) WHERE a.id <> 'INTERNET' AND any(v IN [a.id, a.ip, a.hostname, a.owner]
                            WHERE toLower(v) CONTAINS toLower($q)) RETURN a.id AS id, a.owner AS owner LIMIT 8""", q=q),
        "cves": db.run("""MATCH (a:Asset)-[:EXPOSES]->(:Service)-[:HAS_VULN]->(c:CVE) WHERE c.id CONTAINS toUpper($q)
                          RETURN c.id AS id, coalesce(c.kev, false) AS kev, count(DISTINCT a) AS assets
                          ORDER BY kev DESC, id LIMIT 8""", q=q),
    }


def _with_owners(result: dict) -> dict:
    """Name who does each patch step: the owners of the assets carrying those CVEs (or the IAM role's host)."""
    ids = {c for s in result["plan"] if s["id"].startswith("patch:") for c in s["id"][6:].split(",")}
    owners = {r["c"]: r["o"] for r in db.run("""MATCH (a:Asset)-[:EXPOSES]->()-[:HAS_VULN]->(c:CVE) WHERE c.id IN $ids
        RETURN c.id AS c, collect(DISTINCT coalesce(a.owner, 'unassigned')) AS o""", ids=sorted(ids))}
    hosts = {r["id"]: r["o"] for r in db.run("MATCH (a:Asset) RETURN a.id AS id, coalesce(a.owner, 'unassigned') AS o")}
    for s in result["plan"]:
        found = set()
        for c in s["id"][6:].split(",") if s["id"].startswith("patch:") else []:
            if c.startswith("MOVE:"):  # the owner of the asset it leads into
                found |= {hosts.get(c.split("#")[0].split("->")[1], "unassigned")}
                continue
            found |= {hosts.get(c[4:].split("/")[0], "unassigned")} if c.startswith("IAM:") else set(owners.get(c, []))
        s["owners"] = sorted(found)
    return result


# ---------- analysis ----------
def _hop_details(m: edges.Model, hop: dict) -> dict:
    cves = [{"id": c, **{k: m.cves[c][k] for k in ("kev", "epss", "cvss", "av")},
             "techniques": sorted(m.cves[c]["techniques"])} for c in hop["cves"][:10]]
    techs = {t for c in hop["cves"] for t in m.cves[c]["techniques"]}
    breakers = sorted({ctl for t in techs for ctl in m.tech_controls.get(t, ()) if ctl not in m.implemented | m.asset_controls.get(hop["to"], set())})
    return {**hop, "cve_count": len(hop["cves"]), "cves": cves,
            "unimplemented_controls": [{"id": c, "framework": m.control_kind.get(c)} for c in breakers[:25]]}


def _via(cid: str) -> str:
    """Short, human label for what an attacker uses on a hop."""
    return edges.edge_label(cid)


@app.get("/exposure")
def get_exposure(k: int = Query(config.PATHS_K, ge=1, le=20)):
    m = edges.load_model()
    exp = paths.exposure(edges.build_graph(m), m, k)
    return {"org_exposure": exp["org_exposure"],
            "targets": [{"id": t, "exposure": v["exposure"], "criticality": v["criticality"],
                         "path_count": len(v["paths"]),
                         "top_path": v["paths"][0]["nodes"] if v["paths"] else None,
                         "top_hops": [{"p": h["p"], "via": _via(h["cves"][0]), "kev": m.cves[h["cves"][0]]["kev"]}
                                      for h in v["paths"][0]["hops"]] if v["paths"] else []}
                        for t, v in sorted(exp["targets"].items(), key=lambda x: -x[1]["exposure"])]}


@app.get("/paths")
def get_paths(target: str, k: int = Query(config.PATHS_K, ge=1, le=20)):
    m = edges.load_model()
    if target not in m.assets:
        raise HTTPException(404, f"unknown asset {target}")
    found = paths.top_paths(edges.build_graph(m), target, k)
    groups = actors.groups()
    return [{**p, "hops": [_hop_details(m, h) for h in p["hops"]],
             "actors": actors.rank(actors.hop_techniques(m, p), groups)} for p in found]


@app.get("/replay")
def get_replay(target: str, route: int = Query(0, ge=0, le=19), k: int = Query(config.PATHS_K, ge=1, le=20)):
    """One attack route, step by step: the exploit, technique, odds, detection and fix for each hop."""
    m = edges.load_model()
    if target not in m.assets:
        raise HTTPException(404, f"unknown asset {target}")
    found = paths.top_paths(edges.build_graph(m), target, max(k, route + 1))
    if route >= len(found):
        raise HTTPException(404, f"{target} has {len(found)} route(s) from the internet")
    p = found[route]
    return {"target": target, "route": route, "routes": len(found), "nodes": p["nodes"], "likelihood": p["likelihood"],
            "steps": replay.steps(m, target, p)}


@app.get("/chokepoints")
def get_chokepoints(k: int = Query(config.PATHS_K, ge=1, le=20)):
    """The assets and exploits the attack routes depend on, and the fewest assets that cut every route."""
    m, G, exp = _analysis(k)
    return chokepoints.analyse(m, G, exp, k)


@app.get("/controls")
def get_controls(steps: int = Query(10, ge=1, le=50), framework: str | None = None,
                 rank: Literal["risk", "hour"] = "risk", budget: float | None = Query(None, gt=0, le=100_000)):
    """framework: comma list of nist_800_53, aws, attack, d3fend, patch. Every step is costed in engineering hours;
    rank=hour picks the most risk cut per hour, budget stops when no further fix fits in the hours left."""
    fws = set(framework.split(",")) if framework else None
    cve_assets, mine, est = effort.facts(), effort.overrides(), {}

    def hours(cand, fw):
        est[cand] = effort.estimate(cand, fw, cve_assets, mine)
        return est[cand]["hours"]

    res = controls.prioritize(edges.load_model(), steps=steps, frameworks=fws, hours=hours, budget=budget, per_hour=rank == "hour")
    for s in res["plan"]:
        s.update(basis=est[s["id"]]["basis"], estimate_is_yours=est[s["id"]]["yours"])
    return _with_owners({**res, "rank": rank, "budget": budget})


class EffortReq(BaseModel):
    hours: float | None = Field(None, gt=0, le=10_000)  # null: back to the default estimate


@app.put("/effort/{fix_id:path}")
def set_effort(fix_id: str, body: EffortReq):
    """Your team's estimate for one fix: a control id, or patch:CVE-... as the plan names it."""
    effort.save(fix_id, body.hours)
    return {"id": fix_id, "hours": body.hours}


class ControlState(BaseModel):
    implemented: bool


@app.put("/controls/{control_id}")
def set_control(control_id: str, body: ControlState):
    res = db.run("""MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND n.id = $id
                    SET n.implemented = $v, n.manual = true RETURN n.id AS id, n.implemented AS implemented""",
                 id=control_id, v=body.implemented)
    if not res:
        raise HTTPException(404, f"unknown control {control_id}")
    return res[0]


class SimReq(BaseModel):
    levers: list[str] = Field(default=[], max_length=200)  # ids from /simulate/levers


@app.get("/simulate/levers")
def sim_levers(k: int = Query(config.PATHS_K, ge=1, le=20)):
    return simulate.levers(edges.load_model(), k)


@app.post("/simulate")
def sim(req: SimReq, k: int = Query(config.PATHS_K, ge=1, le=20)):
    """What-if: score the environment with these controls / patches applied. Nothing is saved."""
    return simulate.simulate(edges.load_model(), req.levers, k)


@app.get("/report")
def report():
    """Executive summary: exposure, most likely path per crown jewel, who could run it, top fixes."""
    m = edges.load_model()
    exp = paths.exposure(edges.build_graph(m), m)
    groups = actors.groups()
    targets = []
    for t, v in sorted(exp["targets"].items(), key=lambda x: -x[1]["exposure"]):
        top = v["paths"][0] if v["paths"] else None
        targets.append({
            "id": t, "exposure": v["exposure"], "criticality": v["criticality"], "path_count": len(v["paths"]),
            "path": top and {"nodes": top["nodes"], "likelihood": top["likelihood"],
                             "hops": [{"from": h["from"], "to": h["to"], "p": h["p"],
                                       "cves": [{"id": c, "kev": m.cves[c]["kev"]} for c in h["cves"][:3]]}
                                      for h in top["hops"]]},
            "actors": actors.rank(actors.hop_techniques(m, top), groups) if top else [],
        })
    stats = db.run("""
        MATCH (:Service)-[:HAS_VULN]->(c:CVE) WITH DISTINCT c
        RETURN count(c) AS cves, count(CASE WHEN c.kev THEN 1 END) AS kev,
               count(CASE WHEN c.kev_ransomware THEN 1 END) AS ransomware, max(c.epss_date) AS epss_date""")[0]
    stats["assets"] = len([a for a in m.assets if a != "INTERNET"])
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="minutes"),
            "org_exposure": exp["org_exposure"], "targets": targets,
            "plan": _with_owners(controls.prioritize(m, steps=5)), "stats": stats}


@app.post("/analysis/materialize")
def materialize():
    return {"edges": edges.materialize(edges.build_graph(edges.load_model()))}


# ---------- advisory, detection, deploy gate ----------
class AdvisoryReq(BaseModel):
    text: str = Field(min_length=10, max_length=50_000)
    use_llm: bool = False  # also ask the LLM for product names the environment's package list wouldn't spell the same


@app.post("/advisory")
def check_advisory(req: AdvisoryReq):
    """'Does this advisory affect us?' Paste an advisory, alert or article: affected assets, owners, routes, fix impact."""
    cves = sorted({c.upper() for c in advisory.CVE_RE.findall(req.text)})
    products, provider, note = advisory.extract_products(req.text) if req.use_llm else ([], None, None)
    products = sorted(set(products) | set(advisory.mentioned_products(req.text)))
    m, G, exp = _analysis()
    wl = _worklist(G, exp)
    known = advisory.intel(cves)
    hits = [f for f in wl if f["cve"] in set(cves)]
    found = sorted({f["cve"] for f in hits})
    sim = simulate.simulate(m, ["patch:" + ",".join(found)]) if found else None
    on_route = {c for t in exp["targets"].values() for p in t["paths"] for h in p["hops"]
                for c in h["cves"][:controls.TOP_CVES] if c in set(found)}
    return {
        "cves": [{"id": c, "known": c in known, **known.get(c, {}),
                  "assets": sorted({f["asset"] for f in hits if f["cve"] == c}), "on_route": c in on_route} for c in cves],
        "findings": hits, "products": products, "product_matches": advisory.product_matches(products),
        "provider": provider, "note": note,
        "exposure": sim and {"before": sim["before"], "after": sim["after"],
                             "targets": [t for t in sim["targets"] if t["after"] < t["before"] - 1e-9]},
    }


@app.get("/detection")
def get_detection():
    """Per hop of every attack route: would a public Sigma rule fire on the logs you collect?"""
    m, _, exp = _analysis()
    return detection.coverage(m, exp, detection.rules(), detection.collected(), detection.technique_tactics(), detection.asset_env())


class LogSources(BaseModel):
    logsources: list[str] = Field(max_length=500)


@app.put("/detection/logsources")
def set_logsources(body: LogSources):
    """The log feeds your SIEM ingests, as Sigma log-source keys (e.g. aws/cloudtrail, webserver)."""
    detection.save_collected(body.logsources)
    return {"collected": sorted(set(body.logsources))}


@app.post("/gate/trivy")
async def gate_trivy(file: UploadFile, asset: str | None = None, format: Literal["json", "markdown"] = "json"):
    """CI deploy gate: would shipping this image open attack routes? Dry run against today's graph; saves nothing.
    format=markdown returns the PR comment as text with the verdict in the X-Gate-Verdict header."""
    d = _bad_input(trivy.parse, await _read(file))
    targets = _bad_input(trivy.match_assets, d, asset)
    m = edges.load_model(use_running=False)  # a new image runs different software, so judge it on all it installs
    m2, old, unscored = gate.with_scan(m, targets, d["vulns"])
    res = {**gate.check(m, m2, targets, old, [v["cve"] for v in d["vulns"]]), "artifact": d["artifact"], "unscored": len(unscored)}
    res["markdown"] = gate.markdown(res, d["artifact"])
    if format == "markdown":
        return PlainTextResponse(res["markdown"], headers={"X-Gate-Verdict": res["verdict"]})
    return res


# ---------- RAG ----------
class AskReq(BaseModel):
    question: str = Field(min_length=3, max_length=2000)


@app.post("/ask")
def ask(req: AskReq):
    from .rag import answer  # lazy: loads embedding model on first use
    try:
        return answer.ask(req.question)
    except RuntimeError as e:
        raise HTTPException(503, str(e))
