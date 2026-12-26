import json

import pytest
from mcp import Client

from app import mcp_server


def _fake_api(routes):
    async def api(method, path, **kw):
        for prefix, body in routes.items():
            if path.startswith(prefix):
                if isinstance(body, Exception):
                    raise body
                return body
        raise AssertionError(path)
    return api


@pytest.mark.anyio
async def test_tools_are_read_only_trimmed_and_report_api_errors(monkeypatch):
    rows = [{"asset": "web", "owner": "t1", "cve": f"CVE-2026-{i}", "tier": 1 + i % 2, "status": "open", "reason": "r",
             "due": "2027-01-01", "days_left": 7, "kev": False, "epss": 0.1, "cvss": 9.8, "on_route": True, "summary": "s",
             "packages": ["big"]} for i in range(40)] + [{"asset": "web", "owner": "t1", "cve": "CVE-X", "tier": 1, "status": "accepted"}]
    monkeypatch.setattr(mcp_server, "_api", _fake_api({
        "/worklist": rows, "/paths": mcp_server.ToolError("unknown asset nope")}))
    async with Client(mcp_server.mcp) as c:
        tools = (await c.list_tools()).tools
        assert len(tools) == 12 and all(t.annotations.read_only_hint for t in tools)
        r = await c.call_tool("get_worklist", {"tier": 1, "limit": 5})
        body = json.loads(r.content[0].text)
        assert body["matching"] == 20 and len(body["findings"]) == 5  # accepted finding left out, 20 of tier 1
        assert "packages" not in body["findings"][0]
        bad = await c.call_tool("get_attack_paths", {"target": "nope"})
        assert bad.is_error and "unknown asset nope" in bad.content[0].text
