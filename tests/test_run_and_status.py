from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner
from revit_da_runner import auth as runner_auth

from revilay import webhooks
from revilay.app import app


def test_api_run_sync_and_async_forwarding_cli_args_and_force_cache(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("REVILAY_API_KEY", "run-key")
    headers = {"x-api-key": "run-key"}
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

    # Validation errors
    assert client.post("/api/run", headers=headers, json={}).status_code == 400
    assert client.post("/api/run", headers=headers, json={"script": "x=1"}).status_code == 400
    assert (
        client.post(
            "/api/run",
            headers=headers,
            json={"script": "x=1", "model": "urn:m", "cli_args": "not-a-list"},
        ).status_code
        == 400
    )

    # Async submission (wait=False -> 202) with cli_args and force_cache
    r_async = client.post(
        "/api/run",
        headers=headers,
        json={
            "script": "https://github.com/owner/repo",
            "model": "https://acc.autodesk.eu/docs/files/projects/1",
            "wait": False,
            "cli_args": ["--level", "Level 2"],
            "force_cache": True,
            "dependencies": ["shapely"],
        },
    )
    assert r_async.status_code == 202
    assert r_async.json()["workitemId"] == "wi-async-1"
    assert r_async.json()["caller"] == "api-key-caller"
    assert captured[-1]["cli_args"] == ["--level", "Level 2"]
    assert captured[-1]["force_cache"] is True
    assert captured[-1]["dependencies"] == ["shapely"]

    # Sync completion (wait=True -> 200) using DEFAULT_TARGET_MODEL fallback
    monkeypatch.setenv("DEFAULT_TARGET_MODEL", "urn:adsk.objects:os.object:bucket/default.rvt")
    r_sync = client.post("/api/run", headers=headers, json={"script": "print('ok')", "wait": True})
    assert r_sync.status_code == 200
    assert r_sync.json()["result"] == {"walls": 42}
    assert captured[-1]["model"] == "urn:adsk.objects:os.object:bucket/default.rvt"

    # Sync script error -> 422
    r_err = client.post("/api/run", headers=headers, json={"script": "FAIL_SCRIPT", "wait": True})
    assert r_err.status_code == 422
    assert r_err.json()["error_type"] == "ZeroDivisionError"


def test_api_status_polling_and_results_retrieval(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("REVILAY_API_KEY", "poll-key")
    monkeypatch.setenv("APS_CLIENT_ID", "aps-id")
    monkeypatch.setenv("APS_CLIENT_SECRET", "aps-sec")
    headers = {"x-api-key": "poll-key"}
    client = TestClient(app)

    monkeypatch.setattr(runner, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(runner, "ensure_bucket", lambda *_a, **_kw: "omniscript-test-123")
    monkeypatch.setattr(
        runner,
        "download_bytes_from_oss",
        lambda *_a, **_kw: json.dumps(
            {
                "status": "success",
                "stdout": "Hello from Revit 2026\n",
                "stderr": "",
                "result": {"roomsUpdated": 12},
            }
        ).encode("utf-8"),
    )
    monkeypatch.setattr(
        runner,
        "get_signed_s3_download_url",
        lambda *_a, **_kw: "https://s3.amazonaws.com/signed/result.rvt",
    )

    state = {"status": "inprogress"}
    monkeypatch.setattr(
        runner,
        "api_request",
        lambda method, url, **_kw: (
            200,
            {"id": "wi-123", "status": state["status"], "reportUrl": "https://report.example/wi-123.txt"},
        ),
    )

    # In-progress poll
    r_prog = client.get("/api/status/wi-123?run_id=r1", headers=headers)
    assert r_prog.status_code == 200
    assert r_prog.json()["workitemStatus"] == "inprogress"
    assert "resultDownloadUrl" not in r_prog.json()

    # Completed poll fetches results.json and S3 download URL
    state["status"] = "success"
    r_done = client.get("/api/status/wi-123?run_id=r1&download_result=true", headers=headers)
    assert r_done.status_code == 200
    body = r_done.json()
    assert body["status"] == "success"
    assert body["result"] == {"roomsUpdated": 12}
    assert body["resultDownloadUrl"] == "https://s3.amazonaws.com/signed/result.rvt"


def test_interim_refresh_token_and_bootstrap_routes(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("REVILAY_API_KEY", "cron-key")
    monkeypatch.setenv("APS_CLIENT_ID", "aps-id")
    monkeypatch.setenv("APS_CLIENT_SECRET", "aps-sec")
    monkeypatch.setenv("APS_WEBHOOK_SECRET", "ValidSecret999")
    headers = {"x-api-key": "cron-key"}
    client = TestClient(app)

    monkeypatch.setattr(runner, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(runner_auth, "_load_cloud_token_cache", lambda *_a, **_kw: {"refresh_token": "rt-old"})
    monkeypatch.setattr(
        runner,
        "refresh_3legged_token",
        lambda cid, csec, rtok, **_kw: {"access_token": "at-new", "refresh_token": "rt-new", "expires_at": 1999999999},
    )

    r_refresh = client.post("/api/tasks/refresh-token", headers=headers)
    assert r_refresh.status_code == 200
    assert r_refresh.json()["status"] == "ok"
    assert r_refresh.json()["expiresAt"] == 1999999999

    # Test /api/tasks/bootstrap
    from revilay import bootstrap as bs_mod

    monkeypatch.setattr(bs_mod, "get_access_token", lambda *_a, **_kw: "tok-2lo")
    monkeypatch.setattr(bs_mod, "ensure_state_bucket", lambda *_a, **_kw: "omniscript-state-abc")
    monkeypatch.setattr(
        bs_mod,
        "ensure_da_infrastructure",
        lambda *_a, **_kw: ("myapp", "myapp.OmniScript+prod", "myapp.OmniScriptActivity+prod", "omniscript-test-abc"),
    )
    monkeypatch.setattr(webhooks, "configure_webhook_secret", lambda **_kw: {"US": "created", "EMEA": "created"})

    r_boot = client.post("/api/tasks/bootstrap", headers=headers, json={})
    assert r_boot.status_code == 200
    bdata = r_boot.json()
    assert bdata["appBundleId"] == "myapp.OmniScript+prod"
    assert bdata["webhookSecret"] == {"US": "created", "EMEA": "created"}
