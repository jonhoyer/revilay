from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner

from revilay import acc_authz, sync_guard, webhooks
from revilay.app import app
from tests.conftest import setup_autodesk_caller

PROJ_ID = "30cd5866-1234-4abc-9def-111122223333"
MODEL_URL = (
    f"https://acc.autodesk.eu/docs/files/projects/{PROJ_ID}"
    "?folderUrn=urn:adsk.wipemea:fs.folder:co.xyz&entityId=urn:adsk.wipemea:dm.lineage:lin1&modelGuid=m-guid-1&projectGuid="
    + PROJ_ID
)


def _signed_webhook_post(client: TestClient, payload: dict, secret: str = "TestWebhookSecret123", path: str = "/api/webhook"):
    raw = json.dumps(payload).encode("utf-8")
    sig = "sha1hash=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha1).hexdigest()
    return client.post(
        path,
        content=raw,
        headers={"Content-Type": "application/json", "x-adsk-signature": sig},
    )


def test_github_script_modes_auto_latest_vs_pin_commit(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-1", email="admin@acme.com")
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (True, None))
    monkeypatch.setattr(webhooks, "_get_tokens", lambda **_kw: ("tok-3lo", "tok-2lo", "tok-3lo"))
    monkeypatch.setattr(
        webhooks,
        "resolve_acc_context",
        lambda *_a, **_kw: {
            "region": "EMEA",
            "projectId": f"b.{PROJ_ID}",
            "folderUrn": "urn:adsk.wipemea:fs.folder:co.xyz",
            "lineageUrn": "urn:adsk.wipemea:dm.lineage:lin1",
            "modelGuid": "m-guid-1",
            "projectGuid": PROJ_ID,
            "fileName": "Arch.rvt",
            "fileExt": "rvt",
        },
    )

    fake_sha = "8f3a1c9b0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a"
    monkeypatch.setattr(
        webhooks,
        "_resolve_github_ref_and_sha",
        lambda owner, repo, ref, subpath, **_kw: (ref or "main", subpath, fake_sha),
    )

    captured_hooks: list[dict[str, Any]] = []

    def fake_add_webhook(**kwargs):
        captured_hooks.append(kwargs)
        attr = kwargs.get("hook_attribute") or {}
        return {
            "hookId": f"hook-{len(captured_hooks)}",
            "callbackUrl": kwargs.get("callback_url"),
            "hookAttribute": attr,
            "scriptUpdateMode": attr.get("scriptUpdateMode"),
            "pinnedCommitSha": attr.get("pinnedCommitSha"),
        }

    monkeypatch.setattr(webhooks, "add_webhook", fake_add_webhook)
    client = TestClient(app)

    # Mode A: pin_commit=False (default) -> keeps repo URL for automatic central updates
    r_auto = client.post(
        "/api/webhooks",
        headers={**headers, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "revilay-prod.a.run.app"},
        json={
            "type": "sync",
            "model_url": MODEL_URL,
            "script": "https://github.com/acme/revit-qa",
            "pin_commit": False,
        },
    )
    assert r_auto.status_code == 201
    assert r_auto.json()["scriptUpdateMode"] == "auto_latest"
    attr_auto = captured_hooks[-1]["hook_attribute"]
    assert attr_auto["script"] == "https://github.com/acme/revit-qa"
    assert attr_auto["projectId"] == f"b.{PROJ_ID}"
    assert captured_hooks[-1]["callback_url"] == "https://revilay-prod.a.run.app/api/webhook"

    # Mode B: pin_commit=True -> resolves and locks exact 40-char commit SHA
    r_pinned = client.post(
        "/api/webhooks",
        headers={**headers, "X-Forwarded-Host": "revilay-prod.a.run.app"},
        json={
            "type": "sync",
            "model_url": MODEL_URL,
            "script": "https://github.com/external-author/cool-tool/blob/main/check.py",
            "pin_commit": True,
        },
    )
    assert r_pinned.status_code == 201
    assert r_pinned.json()["scriptUpdateMode"] == "pinned_commit"
    attr_pin = captured_hooks[-1]["hook_attribute"]
    assert attr_pin["script"] == f"https://github.com/external-author/cool-tool/blob/{fake_sha}/check.py"
    assert attr_pin["pinnedCommitSha"] == fake_sha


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
    assert pipeline_calls[-1]["model"] == {
        "region": "EMEA",
        "projectGuid": "p-guid-1",
        "modelGuid": "m-guid-1",
    }
    assert pipeline_calls[-1]["cli_args"] == ["--room", "101"]
    assert recorded_syncs == [("cid-1", "m-guid-1", "wi-999")]

    data_payload = {
        "resourceUrn": "urn:adsk.wipprod:fs.folder:co.123",
        "hook": {
            "hookId": "h-data",
            "system": "data",
            "event": "dm.version.added",
            "hookAttribute": {
                "script": "print('ifc import')",
                "model": f"https://acc.autodesk.com/docs/files/projects/{PROJ_ID}?entityId=urn:1",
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
