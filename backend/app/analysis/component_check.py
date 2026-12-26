"""Advisory only: asks the configured LLM whether a finding's vulnerable part looks like it is actually in
use, or whether the scanner only matched an unrelated part of the same package (e.g. a client library loaded
by something else, when the CVE is in a server component that isn't running). Cached per (asset, CVE) on
the HAS_VULN relationship. Never changes the attack graph or exposure on its own: a person confirms it as a
false positive the same way as any other finding (PUT /findings/status), same as the result of a pentest.

A pilot (see git history / session notes) found this worth building: an open chat LLM (Ollama) correctly
judged a known LDAP client-vs-server case and a known Tomcat default-config case from plain text reasoning,
where a specialized small "decision model" (Laya, 421M) answered "yes, exploitable" on both — confidently
wrong in exactly the direction that matters here. So this calls the general-purpose llm.chat(), not a
dedicated classifier."""
import json
from datetime import datetime, timezone

from .. import db, llm

QUESTION = (
    "A vulnerability scanner found this CVE because a package is installed. Based only on the CVE's own "
    "description and what is known to be running, does the CVE's vulnerable functionality look like it is "
    "actually in use here, or does it look like only an unrelated part of the same package is present "
    "(for example: a client library loaded by something else, while the CVE is in a server component that "
    "isn't running)? If you aren't sure, say so."
)


def _state(description: str | None, packages: list[str], running: list[str] | None) -> str:
    pkgs = ", ".join(sorted({p for p in packages if p})) or "unknown"
    runtime = ("No list of running software was collected for this host." if running is None else
               "Processes/packages confirmed running on this host: " + (", ".join(sorted(running)) or "none"))
    return f"CVE description: {description or '(no description)'}\nPackage(s) carrying this CVE: {pkgs}\n{runtime}"


def judge(description: str | None, packages: list[str], running: list[str] | None) -> dict:
    """{'exploitable': True/False/None, 'reason': str, 'provider': str|None}. None means genuinely unsure."""
    prompt = (f"{QUESTION}\n\n{_state(description, packages, running)}\n\n"
              'Answer with only a JSON object: {"exploitable": true, false, or null, "reason": "one sentence"}')
    try:
        text, provider = llm.chat([{"role": "user", "content": prompt}])
    except Exception as e:
        return {"exploitable": None, "reason": f"couldn't ask: {e}", "provider": None}
    try:
        start, end = text.index("{"), text.rindex("}") + 1
        parsed = json.loads(text[start:end])
        exploitable = parsed.get("exploitable")
        if exploitable not in (True, False, None):
            exploitable = None
        return {"exploitable": exploitable, "reason": str(parsed.get("reason", ""))[:300], "provider": provider}
    except Exception:
        return {"exploitable": None, "reason": f"unparsable answer: {text[:200]}", "provider": provider}


def check(asset: str, cve: str, force: bool = False) -> dict:
    """Cached per (asset, CVE): runs judge() once and stores it, unless force=True."""
    rows = db.run("""MATCH (a:Asset {id: $a})-[:EXPOSES]->(:Service)-[v:HAS_VULN]->(c:CVE {id: $c})
                     RETURN c.description AS description, collect(DISTINCT v.package) AS packages, a.running AS running,
                            v.llm_exploitable AS cached, v.llm_reason AS cached_reason,
                            v.llm_provider AS cached_provider, v.llm_at AS cached_at
                     LIMIT 1""", a=asset, c=cve)
    if not rows:
        raise ValueError(f"{cve} is not a finding on {asset}")
    r = rows[0]
    if r["cached_at"] and not force:
        return {"exploitable": r["cached"], "reason": r["cached_reason"], "provider": r["cached_provider"],
                "at": r["cached_at"], "cached": True}
    result = judge(r["description"], r["packages"], r["running"])
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.run("""MATCH (a:Asset {id: $a})-[:EXPOSES]->(:Service)-[v:HAS_VULN]->(c:CVE {id: $c})
              SET v.llm_exploitable = $e, v.llm_reason = $r, v.llm_provider = $p, v.llm_at = $at""",
           a=asset, c=cve, e=result["exploitable"], r=result["reason"], p=result["provider"], at=at)
    return {**result, "at": at, "cached": False}
