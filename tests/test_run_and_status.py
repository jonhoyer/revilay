from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner
from revit_da_runner import auth as runner_auth

from revilay import acc_authz, webhooks
from revilay.app import app
from tests.conftest import setup_autodesk_caller

PROJ_ID = "44444444-4444-4444-4444-444444444444"
ACC_MODEL_URL = f"https://acc.autodesk.eu/docs/files/projects/{PROJ_ID}?entityId=urn:adsk.wipemea:dm.lineage:1"


def test_api_run_sync_and_async_forwarding_cli_args_and_force_cache(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-1", email="admin@acme.com")
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (True, None))
    client = TestClient(app)

    captured: list[dict[str, Any]] = []

    def fake_execute_pipeline(**kwargs):
        captured.append(kwargs)
        if not kwargs.get("wait", True):
            return {
                "status": "submitted",
                "runId": "r-async",
                "workitemId": "wi-async-1",
                "workitemStatus": "pending",
            }
        if "MISSING_3LO" in kwargs["script"]:
            raise RuntimeError(
                "No valid 3-legged OAuth token found in cloud storage or APS_REFRESH_TOKEN environment variable"
            )
        if "FAIL_SCRIPT" in kwargs["script"]:
            return {
                "status": "error",
                "runId": "r-err",
                "workitemId": "wi-err-1",
                "error": "ZeroDivisionError",
                "error_type": "ZeroDivisionError",
            }
        return {
            "status": "success",
            "runId": "r-sync",
            "workitemId": "wi-sync-1",
            "stdout": "Found 42 walls\n",
            "result": {"walls": 42},
        }

    monkeypatch.setattr(runner, "execute_pipeline", fake_execute_pipeline)

    assert client.post("/api/run", headers=headers, json={}).status_code == 400
    assert client.post("/api/run", headers=headers, json={"script": "x=1"}).status_code == 400

    r_async = client.post(
        "/api/run",
        headers=headers,
        json={
            "script": "https://github.com/owner/repo",
            "model": ACC_MODEL_URL,
            "wait": False,
            "cli_args": ["--level", "Level 2"],
            "force_cache": True,
            "dependencies": ["shapely"],
        },
    )
    assert r_async.status_code == 202
    assert r_async.json()["workitemId"] == "wi-async-1"
    assert r_async.json()["caller"] == "admin@acme.com"
    assert captured[-1]["cli_args"] == ["--level", "Level 2"]
    assert captured[-1]["force_cache"] is True

    monkeypatch.setenv("DEFAULT_TARGET_MODEL", ACC_MODEL_URL)
    r_sync = client.post("/api/run", headers=headers, json={"script": "print('ok')", "wait": True})
    assert r_sync.status_code == 200
    assert r_sync.json()["result"] == {"walls": 42}

    r_err = client.post("/api/run", headers=headers, json={"script": "FAIL_SCRIPT", "wait": True})
    assert r_err.status_code == 422

    r_no_3lo = client.post(
        "/api/run",
        headers=headers,
        json={"script": "MISSING_3LO", "wait": True, "sync_with_central": True},
    )
    assert r_no_3lo.status_code == 503
    assert "revilay sync-token" in r_no_3lo.json()["error"]


def test_api_status_polling_and_project_admin_task_routes(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-1", email="admin@acme.com")
    monkeypatch.setenv("APS_WEBHOOK_SECRET", "ValidSecret999")
    client = TestClient(app)

    acc_authz.record_workitem_owner("wi-123", "SUB-1", PROJ_ID, region="EMEA")

    monkeypatch.setattr(runner, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(runner, "ensure_bucket", lambda *_a, **_kw: "omniscript-test-123")
    monkeypatch.setattr(
        runner,
        "download_bytes_from_oss",
        lambda *_a, **_kw: json.dumps(
            {"status": "success", "stdout": "Hello\n", "stderr": "", "result": {"roomsUpdated": 12}}
        ).encode("utf-8"),
    )
    monkeypatch.setattr(
        runner,
        "get_signed_s3_download_url",
        lambda *_a, **_kw: "https://s3.amazonaws.com/signed/result.rvt",
    )
    monkeypatch.setattr(
        runner,
        "api_request",
        lambda *_a, **_kw: (200, {"id": "wi-123", "status": "success", "reportUrl": "https://report/wi-123.txt"}),
    )

    r_done = client.get("/api/status/wi-123?run_id=r1&download_result=true", headers=headers)
    assert r_done.status_code == 200
    assert r_done.json()["result"] == {"roomsUpdated": 12}
    assert r_done.json()["resultDownloadUrl"] == "https://s3.amazonaws.com/signed/result.rvt"

    # /api/tasks/* requires Autodesk Bearer JWT + active Project Admin on the target ACC project
    assert client.post("/api/tasks/refresh-token").status_code == 401
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (False, "Not Project Admin"))
    assert client.post(f"/api/tasks/refresh-token?project_id={PROJ_ID}", headers=headers).status_code == 403

    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (True, None))
    monkeypatch.setattr(runner_auth, "_load_cloud_token_cache", lambda *_a, **_kw: {"refresh_token": "rt-old"})
    refresh_calls: list[dict[str, Any]] = []

    def fake_refresh_3lo(cid_arg, csec_arg, rtok_arg, **kwargs):
        refresh_calls.append({"cid": cid_arg, "csec": csec_arg, "rtok": rtok_arg, **kwargs})
        return {"access_token": "at-new", "refresh_token": "rt-new", "expires_at": 1999999999}

    monkeypatch.setattr(runner, "refresh_3legged_token", fake_refresh_3lo)
    r_refresh = client.post(f"/api/tasks/refresh-token?project_id={PROJ_ID}", headers=headers)
    assert r_refresh.status_code == 200
    assert r_refresh.json()["expiresAt"] == 1999999999
    assert len(refresh_calls) == 1
    assert refresh_calls[0]["sync_to_cloud"] is True
    assert refresh_calls[0]["save_local"] is False

    from revilay import bootstrap as bs_mod

    monkeypatch.setattr(bs_mod, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(bs_mod, "ensure_state_bucket", lambda *_a, **_kw: "omniscript-state-abc")
    monkeypatch.setattr(
        bs_mod,
        "ensure_da_infrastructure",
        lambda *_a, **_kw: ("myapp", "myapp.OmniScript+prod", "myapp.OmniScriptActivity+prod", "omniscript-test-abc"),
    )
    monkeypatch.setattr(webhooks, "configure_webhook_secret", lambda **_kw: {"US": "created", "EMEA": "created"})

    r_boot = client.post("/api/tasks/bootstrap", headers=headers, json={"project_id": PROJ_ID})
    assert r_boot.status_code == 200
    assert r_boot.json()["appBundleId"] == "myapp.OmniScript+prod"
