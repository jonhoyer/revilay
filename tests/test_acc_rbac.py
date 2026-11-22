from __future__ import annotations

from typing import Any
import urllib.parse

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner

from revilay import acc_authz, webhooks
from revilay.app import app
from tests.conftest import setup_autodesk_caller

PROJ_A = "11111111-1111-1111-1111-111111111111"
PROJ_B = "22222222-2222-2222-2222-222222222222"


def test_single_rule_project_admin_rbac_across_us_and_emea(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-ALICE", email="alice@acme.com")
    client = TestClient(app)

    seen_admin_requests: list[tuple[str, dict]] = []

    def fake_admin_api_request(method: str, url: str, token: str = None, data: bytes = None, headers: dict = None, **_kw):
        if "/authentication/v2/token" in url:
            return 200, {"access_token": "2lo-admin-tok", "expires_in": 3599}
        seen_admin_requests.append((url, dict(headers or {})))
        if PROJ_A in url and "alice%40acme.com" in url:
            return 200, {
                "results": [
                    {
                        "email": "alice@acme.com",
                        "status": "active",
                        "accessLevels": {"projectAdmin": True, "accountAdmin": False},
                    }
                ]
            }
        # On PROJ_B, Alice is a regular Collaborator (`projectAdmin: False`), NOT a Project Admin
        if PROJ_B in url:
            return 200, {
                "results": [
                    {
                        "email": "alice@acme.com",
                        "status": "active",
                        "accessLevels": {"projectAdmin": False, "accountAdmin": False},
                    }
                ]
            }
        return 200, {"results": []}

    monkeypatch.setattr(acc_authz, "api_request", fake_admin_api_request)
    monkeypatch.setattr(
        webhooks,
        "add_revit_sync_webhook",
        lambda **kw: {"hookId": "h-proj-a", "scriptUpdateMode": "auto_latest", "hookAttribute": kw.get("hook_attribute")},
    )
    monkeypatch.setattr(
        runner,
        "execute_pipeline",
        lambda **_kw: {"status": "submitted", "runId": "r1", "workitemId": "wi-proj-a", "workitemStatus": "pending"},
    )

    # 1. EMEA Project A (Alice is Project Admin) -> 201 on /api/webhooks and Region: EMEA header sent
    url_a_emea = f"https://acc.autodesk.eu/docs/files/projects/{PROJ_A}?folderUrn=urn:adsk.wipemea:fs.folder:co.A&entityId=urn:adsk.wipemea:dm.lineage:1"
    r_wh_ok = client.post(
        "/api/webhooks",
        headers={**headers, "X-Forwarded-Host": "revilay.acme.com"},
        json={"type": "sync", "model_url": url_a_emea, "script": "print('ok')"},
    )
    assert r_wh_ok.status_code == 201
    assert any(h.get("Region") == "EMEA" for _u, h in seen_admin_requests)

    # 2. Project B (Alice is only a Collaborator) -> 403 on BOTH /api/webhooks and /api/run!
    url_b = f"https://acc.autodesk.com/docs/files/projects/{PROJ_B}?folderUrn=urn:adsk.wipprod:fs.folder:co.B&entityId=urn:adsk.wipprod:dm.lineage:2"
    r_wh_denied = client.post(
        "/api/webhooks",
        headers={**headers, "X-Forwarded-Host": "revilay.acme.com"},
        json={"type": "sync", "model_url": url_b, "script": "print('nope')"},
    )
    assert r_wh_denied.status_code == 403
    assert "join this project in ACC first" in r_wh_denied.json()["error"]

    r_run_denied = client.post(
        "/api/run",
        headers=headers,
        json={"script": "print('nope')", "model": url_b, "wait": False},
    )
    assert r_run_denied.status_code == 403

    # 3. Project A /api/run succeeds (202) and records WorkItem ownership
    r_run_ok = client.post(
        "/api/run",
        headers=headers,
        json={"script": "print('ok')", "model": url_a_emea, "wait": False},
    )
    assert r_run_ok.status_code == 202
    assert r_run_ok.json()["workitemId"] == "wi-proj-a"


def test_webhook_list_filtering_delete_protection_and_workitem_isolation(monkeypatch: pytest.MonkeyPatch):
    alice_headers = setup_autodesk_caller(monkeypatch, sub="SUB-ALICE", email="alice@acme.com")
    client = TestClient(app)

    monkeypatch.setattr(
        acc_authz,
        "verify_project_admin",
        lambda pid, email, region="US": (
            (acc_authz.normalize_project_id(pid) == PROJ_A and email == "alice@acme.com"),
            "Not Project Admin",
        ),
    )

    all_hooks = [
        {"hookId": "hook-a", "region": "EMEA", "hookAttribute": {"projectId": f"b.{PROJ_A}", "region": "EMEA"}},
        {"hookId": "hook-b", "region": "US", "hookAttribute": {"projectId": f"b.{PROJ_B}", "region": "US"}},
    ]
    monkeypatch.setattr(webhooks, "list_webhooks", lambda **_kw: list(all_hooks))

    # GET /api/webhooks filters out Project B's webhook so Alice only sees Project A
    r_list = client.get("/api/webhooks", headers=alice_headers)
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 1
    assert r_list.json()["webhooks"][0]["hookId"] == "hook-a"

    # Alice trying to delete Project B's webhook -> 403 Forbidden
    r_del_b = client.delete("/api/webhooks/hook-b", headers=alice_headers)
    assert r_del_b.status_code == 403

    # WorkItem ownership isolation: Bob (not admin on Project A) cannot poll Alice's WorkItem
    acc_authz.record_workitem_owner("wi-alice-1", "SUB-ALICE", PROJ_A, region="EMEA")
    bob_headers = setup_autodesk_caller(monkeypatch, sub="SUB-BOB", email="bob@acme.com")
    r_bob_poll = client.get("/api/status/wi-alice-1", headers=bob_headers)
    assert r_bob_poll.status_code == 403


def test_optional_aps_hub_id_pinning_blocks_foreign_hub(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-ALICE", email="alice@acme.com")
    monkeypatch.setenv("APS_HUB_ID", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    client = TestClient(app)

    def fake_api_req(method: str, url: str, **_kw):
        if "/authentication/v2/token" in url:
            return 200, {"access_token": "2lo-tok", "expires_in": 3599}
        if url.endswith(f"/projects/{PROJ_A}"):
            return 200, {"id": PROJ_A, "accountId": "ffffffff-ffff-ffff-ffff-ffffffffffff"}
        return 200, {"results": []}

    monkeypatch.setattr(acc_authz, "api_request", fake_api_req)

    model_url = f"https://acc.autodesk.com/docs/files/projects/{PROJ_A}?entityId=urn:adsk.wipprod:dm.lineage:1"
    resp = client.post("/api/run", headers=headers, json={"script": "x=1", "model": model_url, "wait": False})
    assert resp.status_code == 403
    assert "APS_HUB_ID" in resp.json()["error"]
