"""End-to-end tests of the REST API and the MCP tools on the same app."""

import json
from dataclasses import replace

from fastapi.testclient import TestClient

from vuln_mcp.server import create_app


def test_rest_check(settings, service):
    with TestClient(create_app(settings, service)) as client:
        resp = client.get(
            "/v1/check", params={"ecosystem": "pip", "package": "requests", "version": "2.19.0"}
        )
    assert resp.status_code == 200
    assert resp.json()["recommended_version"] == "2.31.0"


def test_rest_rejects_unknown_ecosystem(settings, service):
    with TestClient(create_app(settings, service)) as client:
        resp = client.get(
            "/v1/check", params={"ecosystem": "cobol", "package": "x", "version": "1"}
        )
    assert resp.status_code == 422


def test_rest_rate_limit_returns_503(settings, service, fake_github):
    fake_github.rate_limited = True
    with TestClient(create_app(settings, service)) as client:
        resp = client.get(
            "/v1/check", params={"ecosystem": "pip", "package": "requests", "version": "2.19.0"}
        )
    assert resp.status_code == 503 and "Retry-After" in resp.headers


def test_api_key_required_when_configured(settings, service):
    app = create_app(replace(settings, api_key="s3cret"), service)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        params = {"ecosystem": "pip", "package": "requests", "version": "2.32.3"}
        assert client.get("/v1/check", params=params).status_code == 401
        ok = client.get("/v1/check", params=params, headers={"Authorization": "Bearer s3cret"})
        assert ok.status_code == 200


async def test_mcp_tools_are_listed_as_read_only(settings, service):
    mcp = create_app(settings, service).state.mcp
    tools = {t.name: t for t in await mcp.list_tools()}

    assert set(tools) == {"check_package", "check_dependencies", "get_advisory"}
    assert all(t.annotations.read_only_hint for t in tools.values())


async def test_mcp_check_package_tool(settings, service):
    mcp = create_app(settings, service).state.mcp
    result = await mcp.call_tool(
        "check_package", {"ecosystem": "pip", "package": "requests", "version": "2.19.0"}
    )
    assert not result.is_error
    data = result.structured_content or json.loads(result.content[0].text)
    assert data["finding_count"] == 2


MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2025-06-18",
}


def _rpc(client, method, params, rpc_id=1):
    resp = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params},
    )
    assert resp.status_code == 200, resp.text
    # Streamable HTTP answers as a server-sent event: "event: message\ndata: {...}"
    data_line = next(line for line in resp.text.splitlines() if line.startswith("data:"))
    return json.loads(data_line[len("data:") :])


def test_mcp_over_http_end_to_end(settings, service):
    """What an agent actually does: initialize, then call a tool over JSON-RPC at /mcp."""
    with TestClient(create_app(settings, service), base_url="http://localhost:8000") as client:
        init = _rpc(
            client,
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test-agent", "version": "1"},
            },
        )
        assert init["result"]["serverInfo"]["name"] == "github-vulnerability-checker"

        call = _rpc(
            client,
            "tools/call",
            {
                "name": "check_package",
                "arguments": {"ecosystem": "pip", "package": "requests", "version": "2.19.0"},
            },
            rpc_id=2,
        )
        assert call["result"]["isError"] is False
        assert call["result"]["structuredContent"]["recommended_version"] == "2.31.0"

        bad = _rpc(
            client,
            "tools/call",
            {
                "name": "get_advisory",
                "arguments": {"advisory_id": "GHSA-zzzz-zzzz-zzzz"},
            },
            rpc_id=3,
        )
        assert bad["result"]["isError"] is True  # the agent sees the error, server keeps running


def test_mcp_rejects_unknown_host(settings, service):
    with TestClient(create_app(settings, service), base_url="http://evil.example") as client:
        resp = client.post("/mcp", headers=MCP_HEADERS, json={})
    assert resp.status_code == 421
