from __future__ import annotations

import json
from pathlib import Path

import pytest

from revilay import cli, client, mcp_server


def test_revilay_init_wizard_non_interactive_writes_valid_env(tmp_path: Path):
    env_file = tmp_path / ".env"
    rc = cli.run_init_wizard(
        [
            "--non-interactive",
            "--skip-verify",
            "--client-id",
            "aps-cid-123",
            "--client-secret",
            "aps-csecret-456",
            "--entra-tenant-id",
            "11111111-1111-1111-1111-111111111111",
            "--allowed-domain",
            "example.com",
            "--generate-api-key",
            "--env-file",
            str(env_file),
        ]
    )
    assert rc == 0
    content = env_file.read_text(encoding="utf-8")
    kv = dict(line.split("=", 1) for line in content.splitlines() if "=" in line and not line.startswith("#"))

    assert kv["APS_CLIENT_ID"] == "aps-cid-123"
    assert kv["APS_CLIENT_SECRET"] == "aps-csecret-456"
    assert kv["APS_WEBHOOK_SECRET"].isalnum()
    assert len(kv["APS_WEBHOOK_SECRET"]) == 40
    assert kv["REVILAY_API_KEY"].isalnum()
    assert kv["REQUIRE_WEBHOOK_SIGNATURE"] == "true"
    assert kv["ENTRA_TENANT_ID"] == "11111111-1111-1111-1111-111111111111"
    assert kv["ALLOWED_EMAIL_DOMAIN"] == "example.com"


def test_client_derive_api_base_url_and_legacy_fallback(monkeypatch: pytest.MonkeyPatch):
    assert client.derive_api_base_url("https://revilay-abc.a.run.app") == "https://revilay-abc.a.run.app/api"
    assert client.derive_api_base_url("https://revilay-abc.a.run.app/api/run") == "https://revilay-abc.a.run.app/api"

    monkeypatch.setenv("AZURE_FUNCTION_URL", "https://legacy-func.azurewebsites.net/api/run")
    assert client.derive_api_base_url() == "https://legacy-func.azurewebsites.net/api"

    monkeypatch.setenv("REVILAY_BASE_URL", "https://modern.azurecontainerapps.io")
    assert client.derive_api_base_url() == "https://modern.azurecontainerapps.io/api"


def test_mcp_server_stdio_jsonrpc_protocol(monkeypatch: pytest.MonkeyPatch):
    init_resp = mcp_server.handle_stdio_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "revilay"

    list_resp = mcp_server.handle_stdio_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {
        "run_revit_script",
        "list_webhooks",
        "add_revit_sync_webhook",
        "add_revit_publish_webhook",
        "add_file_version_webhook",
        "remove_webhook",
        "remove_all_webhooks",
        "check_auth_status",
    }.issubset(tool_names)

    monkeypatch.setattr(
        mcp_server,
        "_call_remote_webhooks_api",
        lambda **_kw: {"status": "ok", "count": 2, "webhooks": [{"hookId": "h1"}, {"hookId": "h2"}]},
    )
    call_resp = mcp_server.handle_stdio_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_webhooks", "arguments": {}}}
    )
    assert call_resp is not None
    assert call_resp["result"]["isError"] is False
    parsed_content = json.loads(call_resp["result"]["content"][0]["text"])
    assert parsed_content["count"] == 2
