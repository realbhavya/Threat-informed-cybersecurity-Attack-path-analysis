"""MCP server: lets Claude or any MCP client ask the attack graph questions, with the same answers as the dashboard.

Every tool is a thin, read-only client of the REST API (same validation, same API key), trimmed to what an
agent needs so answers stay small. Nothing is changed: marking controls or accepting risk stays a human step.

  python -m app.mcp_server          stdio (Claude Desktop: run it through docker compose exec, see README)
  python -m app.mcp_server --http   Streamable HTTP on :8001/mcp (Claude Code: claude mcp add --transport http)
"""
import hmac
import os
import sys
from urllib.parse import quote

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from . import config

API_URL = os.getenv("MCP_API_URL", "http://127.0.0.1:8000")
READ = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

mcp = MCPServer(
    "threat-paths",
    instructions=(
        "Threat-informed attack-path analysis of this organisation: assets, crown jewels, scanned CVEs enriched with "
        "CISA KEV, EPSS, NVD and MITRE ATT&CK, and the attack routes from the internet they enable. Exposure is the "
        "modelled chance an attacker reaches a crown jewel. Start with get_exposure. Cite CVE and ATT&CK ids as given; "
        "every figure comes from the platform, so do not estimate your own."),
)


async def _api(method: str, path: str, **kw):
    headers = {"X-API-Key": config.API_KEY} if config.API_KEY else {}
    try:
        async with httpx.AsyncClient(base_url=API_URL, timeout=120, headers=headers) as c:
            r = await c.request(method, path, **kw)
    except httpx.HTTPError as e:
        raise ToolError(f"The platform API at {API_URL} isn't reachable ({type(e).__name__}). Is it running?")
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
        raise ToolError(f"{detail}")  # its text reaches the agent, so it can correct the call
    return r.json()


def _pick(d: dict, *keys) -> dict:
    return {k: d.get(k) for k in keys}


@mcp.tool(annotations=READ)
async def get_exposure() -> dict:
    """Organisation-wide exposure and, for each crown jewel, its exposure and most likely route from the internet."""
    return await _api("GET", "/exposure")


@mcp.tool(annotations=READ)
async def get_attack_paths(target: str, k: int = 3) -> list[dict]:
    """The k most likely attack routes from the internet to one asset (usually a crown jewel). Each hop lists the
    strongest CVEs an attacker could use there, with KEV status, EPSS and ATT&CK techniques, and the unimplemented
    controls that would weaken it; each route lists the threat groups known to use its techniques."""
    paths = await _api("GET", f"/paths?target={quote(target)}&k={k}")
    return [{"nodes": p["nodes"], "likelihood": p["likelihood"],
             "hops": [{**_pick(h, "from", "to", "p", "cve_count"), "cves": h["cves"][:5],
                       "controls": [c["id"] for c in h["unimplemented_controls"][:10]]} for h in p["hops"]],
             "threat_groups": [_pick(a, "name", "hops_covered", "hops_total", "techniques") for a in p["actors"]]}
            for p in paths]


@mcp.tool(annotations=READ)
async def replay_route(target: str, route: int = 0) -> dict:
    """One route to `target` step by step: the exploit used on each hop (NVD, CISA KEV, EPSS), the ATT&CK technique
    of the move, the odds so far, whether a public detection rule would see it, and what patching that step leaves."""
    r = await _api("GET", f"/replay?target={quote(target)}&route={route}")
    for s in r["steps"]:
        s["detection"]["rules"] = [x["title"] for x in s["detection"]["rules"]]
        s["stops"] = [x["id"] for x in s["stops"]]
    return r


@mcp.tool(annotations=READ)
async def get_worklist(owner: str | None = None, asset: str | None = None, cve: str | None = None,
                       tier: int | None = None, limit: int = 25) -> dict:
    """Open vulnerability findings ranked by their role in attack routes. Tier 1 = fix now (7 days), 2 = this month,
    3 = this quarter, 4 = backlog. Filter by owner team, asset, CVE id or tier."""
    rows = [f for f in await _api("GET", "/worklist") if f["status"] == "open"
            and (owner is None or f["owner"] == owner) and (asset is None or f["asset"] == asset)
            and (cve is None or f["cve"] == cve.upper()) and (tier is None or f["tier"] == tier)]
    return {"matching": len(rows), "findings": [
        _pick(f, "asset", "owner", "cve", "tier", "reason", "due", "days_left", "kev", "epss", "cvss", "on_route", "summary")
        for f in rows[:max(1, min(limit, 200))]]}


@mcp.tool(annotations=READ)
async def get_asset(asset_id: str) -> dict:
    """One asset: owner, zone, routes into it, its blast radius (what an attacker reaches from it), what isolating it
    does to exposure, and its findings."""
    a = await _api("GET", f"/assets/{quote(asset_id, safe='')}")
    a["findings_total"] = len(a["findings"])
    a["findings"] = [_pick(f, "cve", "tier", "reason", "kev", "epss", "due") for f in a["findings"][:15]]
    a["blast_radius"] = [_pick(r, "id", "p", "crown_jewel") for r in a["blast_radius"][:15]]
    return a


@mcp.tool(annotations=READ)
async def get_chokepoints() -> dict:
    """Assets and exploits the attack routes depend on, what fixing each does to exposure, and per crown jewel the
    fewest assets whose lockdown cuts every route."""
    return await _api("GET", "/chokepoints")


@mcp.tool(annotations=READ)
async def get_fix_plan(budget_hours: float | None = None, rank: str = "hour",
                       frameworks: str = "patch,nist_800_53", steps: int = 10) -> dict:
    """Ordered remediation plan. rank='hour' picks the most risk cut per engineering hour, rank='risk' the most risk
    cut. budget_hours limits the plan to the hours available. frameworks: comma list of patch, nist_800_53, attack,
    d3fend, aws. Hours are team estimates or rough defaults (see each step's basis)."""
    q = f"/controls?steps={steps}&framework={quote(frameworks)}&rank={quote(rank)}" + (f"&budget={budget_hours}" if budget_hours else "")
    return await _api("GET", q)


@mcp.tool(annotations=READ)
async def simulate_fixes(fixes: list[str]) -> dict:
    """What-if: exposure with these fixes applied, nothing saved. Use ids as the fix plan names them: a control id
    (SI-2, M1051, amazon_guardduty) or patch:CVE-YYYY-NNNN (several tied CVEs: patch:CVE-A,CVE-B)."""
    r = await _api("POST", "/simulate", json={"levers": fixes})
    return {k: r[k] for k in ("before", "after", "targets")}


@mcp.tool(annotations=READ)
async def check_advisory(text: str) -> dict:
    """Does this advisory affect us? Paste a vendor advisory, CISA alert or article: returns the CVEs and products it
    names that you run, the affected assets and owners, and what patching them does to exposure."""
    r = await _api("POST", "/advisory", json={"text": text})
    r["findings"] = [_pick(f, "asset", "owner", "cve", "tier", "due", "kev") for f in r.get("findings", [])[:30]]
    return r


@mcp.tool(annotations=READ)
async def get_detection_coverage() -> dict:
    """Per hop of every attack route, would a public SigmaHQ rule fire on the logs you collect (exact-CVE rule,
    generic technique rules, logs missing, or blind), and which log source to turn on next."""
    d = await _api("GET", "/detection")
    d["hops"] = [{**_pick(h, "from", "to", "grade", "cves", "techniques", "rule_count"), "rules": [r["title"] for r in h["rules"][:3]]}
                 for h in d["hops"]]
    return d


@mcp.tool(annotations=READ)
async def get_changes() -> dict:
    """What changed since the last sync or import: newly exploited CVEs on your assets, new and closed attack routes,
    new and fixed findings, EPSS jumps and the exposure change."""
    d = await _api("GET", "/changes")
    for k in ("new_findings", "fixed_findings"):
        if k in d:
            d[f"{k}_total"], d[k] = len(d[k]), d[k][:25]
    return d


@mcp.tool(annotations=READ)
async def search(query: str) -> dict:
    """Find assets (by id, IP, hostname or owner) and CVEs present in the environment."""
    return await _api("GET", f"/search?q={quote(query)}")


def http_app():
    """Streamable HTTP app; when API_KEY is set, clients send it as X-API-Key (or Authorization: Bearer)."""
    hosts = [h.strip() for h in os.getenv("MCP_ALLOWED_HOSTS", "localhost:*,127.0.0.1:*").split(",") if h.strip()]
    app = mcp.streamable_http_app(transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=[f"http://{h}" for h in hosts]))
    if not config.API_KEY:
        return app

    async def guarded(scope, receive, send):
        if scope["type"] == "http":
            h = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            key = h.get("x-api-key") or h.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(key.encode(), config.API_KEY.encode()):
                await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain")]})
                await send({"type": "http.response.body", "body": b"missing or wrong API key"})
                return
        await app(scope, receive, send)
    return guarded


if __name__ == "__main__":
    if "--http" in sys.argv:
        import uvicorn
        uvicorn.run(http_app(), host="0.0.0.0", port=int(os.getenv("MCP_PORT", "8001")))
    else:
        mcp.run()  # stdio
