"""Alerts to Slack or Microsoft Teams after each threat-data sync, so what changed reaches people unprompted.

An alert goes out only when the sync changed something a person must act on:
  - a CVE on your assets is newly listed by CISA as exploited in the wild
  - a new attack route to a crown jewel
  - organisation exposure rose by at least ALERT_MIN_RISE
  - a new fix-now (P1) finding
Webhooks come from ALERT_WEBHOOKS (comma separated). The kind is read from the host (hooks.slack.com; Teams
Workflows on logic.azure.com / powerplatform.com / office.com) or forced with a prefix: slack=URL, teams=URL,
json=URL (the raw alert, for any other receiver). Webhook URLs are secrets: they are never logged or returned.
"""
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from . import config, db

MAX_ITEMS = 10  # per section; the rest is summarised as "and N more"
TEAMS_HOSTS = (".logic.azure.com", ".powerplatform.com", ".powerautomate.com", ".office.com")
_secret_urls: set[str] = set()


class _HideWebhooks(logging.Filter):
    """httpx logs every request URL at INFO; a webhook URL is the credential, so those lines are dropped."""
    def filter(self, record: logging.LogRecord) -> bool:
        return not any(u in record.getMessage() for u in _secret_urls)


logging.getLogger("httpx").addFilter(_HideWebhooks())


def parse(raw: list[str]) -> tuple[list[tuple[str, str]], int]:
    """-> ([(kind, url)], number of entries that aren't usable webhooks)"""
    hooks, bad = [], 0
    for item in raw:
        kind, url = item.split("=", 1) if "=" in item.split("://")[0] else ("", item)
        host = urlsplit(url).hostname or ""
        kind = kind.strip().lower() or ("slack" if host.endswith("slack.com") else "teams" if host.endswith(TEAMS_HOSTS) else "json")
        if kind in ("slack", "teams", "json") and urlsplit(url).scheme in ("http", "https") and host:
            hooks.append((kind, url.strip()))
        else:
            bad += 1
    return hooks, bad


def _pct(x: float) -> str:
    return f"{x * 100:.{2 if 0 < x < 0.01 else 1}f}%"


def _cap(lines: list[str]) -> list[str]:
    return lines[:MAX_ITEMS] + ([f"and {len(lines) - MAX_ITEMS} more"] if len(lines) > MAX_ITEMS else [])


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def message(ch: dict, ui_url: str | None = None, min_rise: float = config.ALERT_MIN_RISE) -> dict | None:
    """The alert for a /changes result, or None when nothing in it needs a person."""
    if not ch.get("since"):
        return None
    sections, titles = [], []
    kev = [k for k in ch.get("new_kev", []) if k.get("assets")]
    if kev:
        titles.append(f"{_plural(len(kev), 'CVE')} on your assets newly exploited in the wild")
        sections.append({"heading": "Newly listed by CISA as exploited (KEV)", "lines": _cap([
            f"{k['id']}{': ' + k['name'] if k.get('name') else ''}. On {', '.join(k['assets'])}"
            + (f", owned by {', '.join(k['owners'])}" if k.get("owners") else "")
            + (f". CISA due date {k['due']}" if k.get("due") else "") + (". Used in ransomware campaigns" if k.get("ransomware") else "") + "."
            for k in kev])})
    routes = ch.get("new_routes", [])
    if routes:
        titles.append(f"{_plural(len(routes), 'new attack route')} to crown jewels")
        sections.append({"heading": "New attack routes", "lines": _cap([" > ".join("Internet" if n == "INTERNET" else n for n in r) for r in routes])})
    e = ch["exposure"]
    if e["after"] - e["before"] >= min_rise:
        titles.append(f"exposure up to {_pct(e['after'])}")
        sections.append({"heading": "Exposure went up", "lines": [f"Organisation exposure {_pct(e['before'])} to {_pct(e['after'])}."] + _cap([
            f"{t['id']}: {_pct(t['before'])} to {_pct(t['after'])}" for t in ch.get("targets", []) if t["after"] - t["before"] >= min_rise])})
    p1 = [f for f in ch.get("new_findings", []) if f["tier"] == 1]
    if p1:
        titles.append(f"{_plural(len(p1), 'new fix-now finding')}")
        sections.append({"heading": "New fix-now findings", "lines": _cap([
            f"{f['cve']} on {f['asset']} ({f['owner'] or 'no owner'}): {f['reason']}" for f in p1])})
    if not sections:
        return None
    rest = titles[1:]
    title = titles[0][0].upper() + titles[0][1:] + (f", plus {', '.join(rest[:-1]) + ' and ' + rest[-1] if len(rest) > 1 else rest[0]}" if rest else "")
    return {"title": title, "sections": sections, "since": ch["since"],
            "link": f"{ui_url.rstrip('/')}/#Changes" if ui_url else None}


def _esc(s: str) -> str:  # Slack mrkdwn control characters
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack(msg: dict) -> dict:
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": msg["title"][:150]}}]
    for s in msg["sections"]:
        text = f"*{_esc(s['heading'])}*\n" + "\n".join(f"• {_esc(line)}" for line in s["lines"])
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}})
    if msg.get("link"):
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open what changed"}, "url": msg["link"]}]})
    return {"text": msg["title"], "blocks": blocks}


def teams(msg: dict) -> dict:
    """Adaptive Card, the format Teams Workflows webhooks take (the old Office 365 connectors are retired)."""
    body = [{"type": "TextBlock", "text": msg["title"], "weight": "Bolder", "size": "Medium", "wrap": True}]
    for s in msg["sections"]:
        body += [{"type": "TextBlock", "text": s["heading"], "weight": "Bolder", "wrap": True, "spacing": "Medium"},
                 {"type": "TextBlock", "text": "\n".join(f"- {line}" for line in s["lines"]), "wrap": True}]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
    if msg.get("link"):
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open what changed", "url": msg["link"]}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


FORMATS = {"slack": slack, "teams": teams, "json": lambda m: m}


def send(msg: dict, hooks: list[tuple[str, str]]) -> list[dict]:
    """Post to every webhook; a failing one never stops the others or the sync that called this."""
    results = []
    _secret_urls.update(url for _, url in hooks)
    for kind, url in hooks:
        res = {"kind": kind, "host": urlsplit(url).hostname}
        try:
            r = httpx.post(url, json=FORMATS[kind](msg), timeout=10)
            res.update(ok=r.is_success, status=r.status_code)
        except httpx.HTTPError as e:
            res.update(ok=False, error=type(e).__name__)  # not str(e): it can contain the secret URL
        results.append(res)
    db.run("MERGE (m:Meta {id: 'alerts'}) SET m.at = $at, m.title = $t, m.results = $r",
           at=datetime.now(timezone.utc).isoformat(timespec="seconds"), t=msg["title"], r=json.dumps(results))
    if not all(r["ok"] for r in results):
        logging.warning("alert delivery failed: %s", results)
    return results


def last() -> dict | None:
    r = db.run("MATCH (m:Meta {id: 'alerts'}) RETURN m.at AS at, m.title AS title, m.results AS results")
    return {**r[0], "results": json.loads(r[0]["results"] or "[]")} if r else None
