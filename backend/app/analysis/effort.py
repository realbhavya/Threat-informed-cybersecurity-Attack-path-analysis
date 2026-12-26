"""Engineering effort per fix, in hours: rough defaults that a team overrides with its own estimates.

A patch costs per asset it touches: a fixed version is released (bump, rebuild, redeploy) or it isn't
(workaround: config change, WAF rule, isolation). A control is an organisation-wide programme, so its
default is far larger. Overrides are stored per fix id (Effort nodes) and always win.
"""
from .. import db

DEFAULT_HOURS = {
    "patch_fixed": 2,     # per asset: bump the package, rebuild, redeploy
    "patch_no_fix": 12,   # per asset: no fixed version yet, so a workaround
    "iam": 2,             # narrow or revoke one role's access
    "move": 8,            # rotate a credential, fix a misconfiguration, tighten a process
    "aws": 8,             # turn on and tune an AWS security service
    "attack": 24,         # roll out an ATT&CK mitigation
    "d3fend": 24,         # deploy a D3FEND countermeasure
    "nist_800_53": 40,    # implement a NIST 800-53 control
}


def facts() -> dict:
    """cve id -> {asset id: a fixed version is released for every package carrying it there}"""
    out = {}
    for r in db.run("""MATCH (a:Asset)-[:EXPOSES]->(:Service)-[v:HAS_VULN]->(c:CVE)
                       RETURN c.id AS c, a.id AS a, all(x IN collect(v) WHERE x.fixed IS NOT NULL OR x.source <> 'trivy') AS fixed"""):
        out.setdefault(r["c"], {})[r["a"]] = r["fixed"]
    return out


def overrides() -> dict:
    return {r["id"]: r["hours"] for r in db.run("MATCH (e:Effort) RETURN e.id AS id, e.hours AS hours")}


def save(fix_id: str, hours: float | None) -> None:
    if hours is None:
        db.run("MATCH (e:Effort {id: $id}) DELETE e", id=fix_id)
    else:
        db.run("MERGE (e:Effort {id: $id}) SET e.hours = $h", id=fix_id, h=float(hours))


def estimate(fix_id: str, framework: str | None, cve_assets: dict, mine: dict) -> dict:
    """{hours, basis}: the team's own number if set, else a default from what the fix touches."""
    if fix_id in mine:
        return {"hours": mine[fix_id], "basis": "your estimate", "yours": True}
    if framework == "iam":
        return {"hours": DEFAULT_HOURS["iam"], "basis": "change one role's access", "yours": False}
    if framework == "move":
        return {"hours": DEFAULT_HOURS["move"], "basis": "close one access route", "yours": False}
    if fix_id.startswith("patch:"):
        per_asset = {}
        for cid in fix_id[6:].split(","):
            for asset, fixed in cve_assets.get(cid, {}).items():
                per_asset[asset] = per_asset.get(asset, True) and fixed
        n_fixed = sum(per_asset.values())
        n_none = len(per_asset) - n_fixed
        parts = [f"{n} asset{'s' if n != 1 else ''} × {DEFAULT_HOURS[k]} h {label}"
                 for n, k, label in ((n_fixed, "patch_fixed", "to upgrade"), (n_none, "patch_no_fix", "for a workaround, no fix released")) if n]
        hours = n_fixed * DEFAULT_HOURS["patch_fixed"] + n_none * DEFAULT_HOURS["patch_no_fix"]
        return {"hours": hours or DEFAULT_HOURS["patch_fixed"], "basis": ", ".join(parts) or "one change", "yours": False}
    return {"hours": DEFAULT_HOURS.get(framework, 40), "basis": "typical rollout of this kind of control", "yours": False}
