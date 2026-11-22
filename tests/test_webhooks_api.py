from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner

from revilay import sync_guard, webhooks
from revilay.app import app


def _signed_webhook_post(client: TestClient, payload: dict, secret: str = "TestWebhookSecret123", path: str = "/api/webhook"):
    raw = json.dumps(payload).encode("utf-8")
    sig = "sha1hash=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha1).hexdigest()
    return client.post(
        path,
        content=raw,
        headers={"Content-Type": "application/json", "x-adsk-signature": sig},
    )


def test_webhooks_crud_and_x_forwarded_callback_derivation(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("REVILAY_API_KEY", "test-key")
    headers = {"x-api-key": "test-key"}
    client = TestClient(app)

    monkeypatch.setattr(
        webhooks,
        "list_webhooks",
        lambda **kw: [{"hookId": "hook-emea-1", "region": kw.get("region") or "EMEA", "event": "model.sync"}],
    )
    r_list = client.get("/api/webhooks?region=EMEA", headers=headers)
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 1
    assert r_list.json()["webhooks"][0]["hookId"] == "hook-emea-1"

    captured_sync_kwargs: dict[str, Any] = {}

    def fake_add_sync(**kwargs):
        captured_sync_kwargs.update(kwargs)
        return {"hookId": "created-sync-1", "callbackUrl": kwargs.get("callback_url")}

    monkeypatch.setattr(webhooks, "add_revit_sync_webhook", fake_add_sync)

    # Simulate Cloud Run / Container Apps / API Gateway TLS-terminating reverse proxy headers
    r_create = client.post(
        "/api/webhooks",
        headers={
            **headers,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "revilay-prod.a.run.app",
        },
        json={
            "type": "sync",
            "model_url": "https://acc.autodesk.eu/docs/files/projects/123",
            "script": "print('hi')",
            "sync_with_central": True,
        },
    )
    assert r_create.status_code == 201
    assert captured_sync_kwargs["callback_url"] == "https://revilay-prod.a.run.app/api/webhook"
    assert captured_sync_kwargs["sync_with_central"] is True

    # Test file_version with MCP's `file_extension` alias
    captured_ver_kwargs: dict[str, Any] = {}

    def fake_add_ver(**kwargs):
        captured_ver_kwargs.update(kwargs)
        return {"hookId": "created-ver-1"}

    monkeypatch.setattr(webhooks, "add_file_version_webhook", fake_add_ver)
    r_ver = client.post(
        "/api/webhooks",
        headers={**headers, "X-Forwarded-Host": "revilay.azurecontainerapps.io"},
        json={
            "type": "version",
            "folder_or_file_url": "urn:adsk.wipemea:fs.folder:co.abc",
            "file_extension": ".ifc",
            "script": "print('ifc')",
        },
    )
    assert r_ver.status_code == 201
    assert captured_ver_kwargs["file_type"] == ".ifc"
    assert captured_ver_kwargs["callback_url"] == "https://revilay.azurecontainerapps.io/api/webhook"

    # Single delete via path param & bulk delete via `folder_or_file_url`
    monkeypatch.setattr(webhooks, "remove_webhook", lambda hook_id, **_kw: hook_id == "created-sync-1")
    r_del_ok = client.delete("/api/webhooks/created-sync-1", headers=headers)
    assert r_del_ok.status_code == 200
    assert r_del_ok.json()["removed"] is True

    r_del_404 = client.delete("/api/webhooks/missing-id", headers=headers)
    assert r_del_404.status_code == 404

    monkeypatch.setattr(webhooks, "remove_all_webhooks", lambda **kw: 3 if kw.get("folder_or_url") else 0)
    r_bulk = client.request(
        "DELETE",
        "/api/webhooks",
        headers=headers,
        json={"folder_or_file_url": "urn:adsk.wipemea:fs.folder:co.abc"},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["removedCount"] == 3


def test_webhook_callback_routing_for_c4r_and_data_events(monkeypatch: pytest.MonkeyPatch):
    secret = "TestWebhookSecret123"
    monkeypatch.setenv("APS_WEBHOOK_SECRET", secret)
    monkeypatch.setenv("APS_CLIENT_ID", "cid-1")
    monkeypatch.setenv("APS_CLIENT_SECRET", "csec-1")

    monkeypatch.setattr(runner, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(sync_guard, "check_and_consume_sync_guard", lambda *_a, **_kw: (False, None))

    recorded_syncs: list[tuple] = []
    monkeypatch.setattr(
        sync_guard,
        "record_sync_workitem",
        lambda tok, cid, mguid, wid: recorded_syncs.append((cid, mguid, wid)),
    )

    pipeline_calls: list[dict[str, Any]] = []

    def fake_execute_pipeline(**kwargs):
        pipeline_calls.append(kwargs)
        return {
            "status": "submitted",
            "runId": "run123",
            "workitemId": "wi-999",
            "workitemStatus": "pending",
        }

    monkeypatch.setattr(runner, "execute_pipeline", fake_execute_pipeline)
    client = TestClient(app)

    # 1. adsk.c4r model.sync in EMEA auto-builds Cloud Model dict and records sync guard WorkItem
    c4r_payload = {
        "resourceUrn": "urn:adsk.wipemea:dm.lineage:abc",
        "hook": {
            "hookId": "h-c4r",
            "system": "adsk.c4r",
            "event": "model.sync",
            "hookAttribute": {
                "script": "print('sync job')",
                "sync_with_central": True,
                "cli_args": ["--room", "101"],
            },
        },
        "payload": {
            "modelGuid": "m-guid-1",
            "projectGuid": "p-guid-1",
            "state": "SYNC_COMPLETE",
        },
    }
    r1 = _signed_webhook_post(client, c4r_payload, secret=secret)
    assert r1.status_code == 202
    assert r1.json()["workitemId"] == "wi-999"
    assert pipeline_calls[-1]["wait"] is False
    assert pipeline_calls[-1]["model"] == {
        "region": "EMEA",
        "projectGuid": "p-guid-1",
        "modelGuid": "m-guid-1",
    }
    assert pipeline_calls[-1]["cli_args"] == ["--room", "101"]
    assert recorded_syncs == [("cid-1", "m-guid-1", "wi-999")]

    # 2. data dm.version.added with use_triggered_file_as="extra_file" injects storageUrn under filename
    data_payload = {
        "resourceUrn": "urn:adsk.wipprod:fs.folder:co.123",
        "hook": {
            "hookId": "h-data",
            "system": "data",
            "event": "dm.version.added",
            "hookAttribute": {
                "script": "print('ifc import')",
                "model": "https://acc.autodesk.com/docs/files/projects/p1?entityId=urn:1",
                "use_triggered_file_as": "extra_file",
            },
        },
        "payload": {
            "name": "Structural.ifc",
            "ext": "ifc",
            "storageUrn": "urn:adsk.objects:os.object:wip.dm.prod/struct.ifc",
        },
    }
    r2 = _signed_webhook_post(client, data_payload, secret=secret)
    assert r2.status_code == 202
    assert pipeline_calls[-1]["extra_files"] == {
        "Structural.ifc": "urn:adsk.objects:os.object:wip.dm.prod/struct.ifc"
    }

    # 3. Webhook payload accidentally posted to /api/run still routes through Door 2 HMAC
    r3 = _signed_webhook_post(client, data_payload, secret=secret, path="/api/run")
    assert r3.status_code == 202
