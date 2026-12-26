from app import alerts

CHANGES = {
    "since": {"id": "s1", "at": "2026-12-24T06:00:00+00:00", "reason": "Before threat-data sync"},
    "exposure": {"before": 0.050, "after": 0.062},
    "targets": [{"id": "db-prod", "before": 0.01, "after": 0.02}, {"id": "s3", "before": 0.1, "after": 0.1}],
    "new_kev": [{"id": "CVE-2026-1", "name": "Acme RCE", "due": "2027-01-14", "ransomware": True, "assets": ["web"], "owners": ["web-team"]},
                {"id": "CVE-2026-2", "assets": [], "owners": []}],  # listed, but on none of our assets: not alert-worthy
    "new_routes": [["INTERNET", "web", "db-prod"]],
    "new_findings": [{"asset": "web", "cve": "CVE-2026-1", "tier": 1, "reason": "Best exploit on a route to db-prod", "owner": None},
                     {"asset": "web", "cve": "CVE-2026-9", "tier": 3, "reason": "Reachable", "owner": None}],
}


def test_parse_webhooks_detects_kind_and_rejects_junk():
    hooks, bad = alerts.parse(["https://hooks.slack.com/services/T/B/x",
                               "https://prod-12.westus.logic.azure.com/workflows/abc?api-version=1&sig=x=y",
                               "teams=https://example.com/hook", "https://example.org/in", "not a url", "fax=https://x.io"])
    assert [k for k, _ in hooks] == ["slack", "teams", "teams", "json"]
    assert hooks[1][1].endswith("sig=x=y") and hooks[2][1] == "https://example.com/hook" and bad == 2


def test_message_only_what_needs_a_person():
    msg = alerts.message(CHANGES, "https://paths.example.com/")
    assert msg["title"] == ("1 CVE on your assets newly exploited in the wild, plus 1 new attack route to crown jewels, "
                            "exposure up to 6.2% and 1 new fix-now finding")
    kev = msg["sections"][0]["lines"]
    assert kev == ["CVE-2026-1: Acme RCE. On web, owned by web-team. CISA due date 2027-01-14. Used in ransomware campaigns."]
    assert msg["sections"][1]["lines"] == ["Internet > web > db-prod"]
    assert msg["sections"][2]["lines"] == ["Organisation exposure 5.0% to 6.2%.", "db-prod: 1.0% to 2.0%"]
    assert msg["link"] == "https://paths.example.com/#Changes"
    quiet = {**CHANGES, "new_kev": CHANGES["new_kev"][1:], "new_routes": [], "new_findings": CHANGES["new_findings"][1:],
             "exposure": {"before": 0.05, "after": 0.0505}}
    assert alerts.message(quiet) is None  # nothing on our assets, rise under the threshold
    assert alerts.message({"since": None}) is None


def test_slack_and_teams_payloads():
    msg = alerts.message(CHANGES, "https://paths.example.com")
    s = alerts.slack(msg)
    assert s["text"] == msg["title"] and s["blocks"][0]["type"] == "header"
    assert "Internet &gt; web &gt; db-prod" in s["blocks"][2]["text"]["text"]  # mrkdwn escaped
    assert s["blocks"][-1]["elements"][0]["url"] == "https://paths.example.com/#Changes"
    card = alerts.teams(msg)["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["type"] == "AdaptiveCard" and card["content"]["actions"][0]["type"] == "Action.OpenUrl"
    msg["sections"] = [{"heading": "x", "lines": [f"l{i}" for i in range(alerts.MAX_ITEMS + 3)]}]
    assert alerts._cap(msg["sections"][0]["lines"])[-1] == "and 3 more"


def test_webhook_urls_never_logged(caplog, monkeypatch):
    import logging
    import httpx
    url = "https://hooks.slack.com/services/T0/B0/secret"
    monkeypatch.setattr(alerts.db, "run", lambda *a, **k: [])
    def post(u, **kw):
        logging.getLogger("httpx").info('HTTP Request: POST %s "HTTP/1.1 500"', u)
        raise httpx.ConnectError(f"failed to reach {u}")
    monkeypatch.setattr(alerts.httpx, "post", post)
    with caplog.at_level(logging.INFO):
        res = alerts.send(alerts.message(CHANGES), [("slack", url)])
    assert res == [{"kind": "slack", "host": "hooks.slack.com", "ok": False, "error": "ConnectError"}]
    assert "secret" not in caplog.text and "secret" not in str(res)
