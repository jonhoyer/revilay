from __future__ import annotations

import json
from pathlib import Path

import pytest

from revilay import cli, client, mcp_server


def test_revilay_init_wizard_non_interactive_writes_autodesk_native_env(tmp_path: Path):
    env_file = tmp_path / ".env"
    rc = cli.run_init_wizard(
        [
            "--non-interactive",
            "--skip-verify",
            "--client-id",
            "aps-cid-123",
            "--client-secret",
            "aps-csecret-456",
            "--aps-hub-id",
            "b.99999999-8888-7777-6666-555555555555",
            "--env-file",
            str(env_file),
        ]
    )
    assert rc == 0
    content = env_file.read_text(encoding="utf-8")
    kv = dict(line.split("=", 1) for line in content.splitlines() if "=" in line and not line.startswith("#"))

    assert kv["APS_CLIENT_ID"] == "aps-cid-123"
    assert kv["APS_CLIENT_SECRET"] == "aps-csecret-456"
    assert kv["APS_HUB_ID"] == "99999999-8888-7777-6666-555555555555"
    assert kv["APS_WEBHOOK_SECRET"].isalnum()
    assert len(kv["APS_WEBHOOK_SECRET"]) == 40
    assert kv["REQUIRE_WEBHOOK_SIGNATURE"] == "true"
    assert "REVILAY_API_KEY" not in kv
    assert "ENTRA_TENANT_ID" not in kv


def test_client_derive_api_base_url_and_legacy_fallback(monkeypatch: pytest.MonkeyPatch):
    assert client.derive_api_base_url("https://revilay-abc.a.run.app") == "https://revilay-abc.a.run.app/api"
    assert client.derive_api_base_url("https://revilay-abc.a.run.app/api/auth/login") == "https://revilay-abc.a.run.app/api"

    monkeypatch.setenv("AZURE_FUNCTION_URL", "https://legacy-func.azurewebsites.net/api/run")
    assert client.derive_api_base_url() == "https://legacy-func.azurewebsites.net/api"

    monkeypatch.setenv("REVILAY_BASE_URL", "https://modern.azurecontainerapps.io")
    assert client.derive_api_base_url() == "https://modern.azurecontainerapps.io/api"


def test_mcp_server_stdio_jsonrpc_and_pin_commit_schema(monkeypatch: pytest.MonkeyPatch):
    init_resp = mcp_server.handle_stdio_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "revilay"

    list_resp = mcp_server.handle_stdio_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tools_by_name = {t["name"]: t for t in list_resp["result"]["tools"]}
    assert "pin_commit" in tools_by_name["add_revit_sync_webhook"]["inputSchema"]["properties"]
    assert "pin_commit" in tools_by_name["add_revit_publish_webhook"]["inputSchema"]["properties"]
    assert "pin_commit" in tools_by_name["add_file_version_webhook"]["inputSchema"]["properties"]

    captured_payload = {}

    def fake_remote_wh(method="GET", payload=None, **_kw):
        if payload:
            captured_payload.update(payload)
        return {"status": "ok", "scriptUpdateMode": "pinned_commit", "webhook": {"hookId": "h1"}}

    monkeypatch.setattr(mcp_server, "_call_remote_webhooks_api", fake_remote_wh)
    call_resp = mcp_server.handle_stdio_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "add_revit_sync_webhook",
                "arguments": {
                    "model_url": "https://acc.autodesk.eu/docs/files/projects/11111111-1111-1111-1111-111111111111",
                    "script": "https://github.com/owner/repo",
                    "pin_commit": True,
                },
            },
        }
    )
    assert call_resp is not None
    assert call_resp["result"]["isError"] is False
    assert captured_payload["pin_commit"] is True


def test_revilay_sync_token_cli_and_version_parity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    import tomllib
    import revilay

    repo_root = Path(__file__).resolve().parents[1]
    pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject_data["project"]["version"] == revilay.__version__ == "1.0.0"
    assert pyproject_data["project"]["authors"] == [{"name": "Jonas Hoyer"}]
    assert (repo_root / "LICENSE").is_file()

    src_mcp = (repo_root / "src" / "revilay" / "mcp_server.py").read_bytes()
    plugin_mcp = (repo_root / ".agents" / "plugins" / "revilay" / "mcp_server.py").read_bytes()
    assert src_mcp == plugin_mcp

    synced: list[dict] = []
    monkeypatch.setattr(cli, "get_access_token", lambda cid, csec: "tok-2lo-test")
    monkeypatch.setattr(
        cli,
        "get_3legged_token",
        lambda cid, csec, **kw: (synced.append({"cid": cid, "csec": csec, **kw}) or "tok-3lo-test"),
    )

    from revit_da_runner import load_dotenv as real_load_dotenv
    from revilay import config

    monkeypatch.setattr(config, "load_dotenv", real_load_dotenv)
    env_file = tmp_path / ".env"
    env_file.write_text("APS_CLIENT_ID=cid-sync\nAPS_CLIENT_SECRET=csec-sync\n", encoding="utf-8")
    monkeypatch.delenv("APS_CLIENT_ID", raising=False)
    monkeypatch.delenv("APS_CLIENT_SECRET", raising=False)

    rc = cli.run_sync_token(["--env-file", str(env_file), "--callback-url", "http://localhost:8080/"])
    assert rc == 0
    assert len(synced) == 1
    assert synced[0]["cid"] == "cid-sync"
    assert synced[0]["headless"] is False
    assert synced[0]["sync_to_cloud"] is True
    assert synced[0]["callback_url"] == "http://localhost:8080/"
