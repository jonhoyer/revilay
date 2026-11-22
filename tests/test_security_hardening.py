from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import socket

from fastapi.testclient import TestClient
import pytest
import revit_da_runner as runner

from revilay import acc_authz, audit, security
from revilay.app import app
from tests.conftest import setup_autodesk_caller

PROJ_ID = "55555555-5555-5555-5555-555555555555"
ACC_MODEL_URL = f"https://acc.autodesk.com/docs/files/projects/{PROJ_ID}?entityId=urn:adsk.wipprod:dm.lineage:1"


def test_door2_fail_closed_by_default_and_replay_protection(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)

    # 1. Fail-closed by default when APS_WEBHOOK_SECRET is missing -> 500
    r_no_secret = client.post("/api/webhook", content=b"{}", headers={"Content-Type": "application/json"})
    assert r_no_secret.status_code == 500

    secret = "HardenedSecret999"
    monkeypatch.setenv("APS_WEBHOOK_SECRET", secret)

    def _sign(raw_bytes: bytes) -> str:
        return "sha1hash=" + hmac.new(secret.encode("utf-8"), raw_bytes, hashlib.sha1).hexdigest()

    # 2. Stale webhook event timestamp (> 600s old) rejected with 401
    stale_iso = (datetime.now(timezone.utc) - timedelta(minutes=25)).isoformat()
    stale_raw = json.dumps(
        {
            "hook": {"hookId": "h-stale", "system": "data", "event": "dm.version.added"},
            "payload": {"createTime": stale_iso},
        }
    ).encode("utf-8")
    r_stale = client.post(
        "/api/webhook",
        content=stale_raw,
        headers={"Content-Type": "application/json", "x-adsk-signature": _sign(stale_raw)},
    )
    assert r_stale.status_code == 401
    assert "stale" in r_stale.json()["error"].lower()

    # 3. Valid signed webhook runs once; exact byte-for-byte replay returns 200 duplicate_ignored!
    fresh_iso = datetime.now(timezone.utc).isoformat()
    valid_raw = json.dumps(
        {
            "hook": {
                "hookId": "h-replay-test",
                "system": "data",
                "event": "dm.version.added",
                "hookAttribute": {"script": "print('run')", "model": ACC_MODEL_URL, "use_triggered_file_as": "ignore"},
            },
            "payload": {"createTime": fresh_iso, "name": "test.ifc", "ext": "ifc"},
        }
    ).encode("utf-8")
    sig = _sign(valid_raw)

    calls = []
    monkeypatch.setattr(
        runner,
        "execute_pipeline",
        lambda **kw: calls.append(kw) or {"status": "submitted", "runId": "r1", "workitemId": "wi-1", "workitemStatus": "pending"},
    )

    r_first = client.post(
        "/api/webhook",
        content=valid_raw,
        headers={"Content-Type": "application/json", "x-adsk-signature": sig},
    )
    assert r_first.status_code == 202
    assert len(calls) == 1

    r_replay = client.post(
        "/api/webhook",
        content=valid_raw,
        headers={"Content-Type": "application/json", "x-adsk-signature": sig},
    )
    assert r_replay.status_code == 200
    assert r_replay.json()["status"] == "duplicate_ignored"
    assert len(calls) == 1  # Never executed a second time!


def test_max_body_size_cap_returns_413(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "2048")
    client = TestClient(app)

    huge_body = b'{"padding":"' + (b"A" * 4096) + b'"}'
    resp = client.post("/api/run", content=huge_body, headers={"Content-Type": "application/json"})
    assert resp.status_code == 413
    assert "exceeds maximum allowed size" in resp.json()["error"]
    assert resp.headers.get("x-request-id")


def test_rate_limit_middleware_returns_429_and_exempts_health(monkeypatch: pytest.MonkeyPatch):
    # Set rpm=2 -> burst_capacity=max(10, 1)=10 tokens
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    client = TestClient(app)

    # First 10 burst requests reach Door 1 (401); 11th request is throttled at the edge with 429 + Retry-After
    statuses = [client.get("/api/whoami").status_code for _ in range(11)]
    assert statuses[:10] == [401] * 10
    assert statuses[10] == 429

    throttled = client.get("/api/whoami")
    assert throttled.status_code == 429
    assert throttled.headers.get("retry-after") is not None
    assert throttled.headers.get("x-request-id") is not None

    # Liveness probes remain exempt even while client IP is throttled
    assert client.get("/api/health").status_code == 200
    assert client.get("/health").status_code == 200


def test_ssrf_guard_blocks_http_metadata_and_private_ips(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-1", email="admin@acme.com")
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (True, None))
    client = TestClient(app)

    bad_urls = [
        "http://github.com/owner/repo",                      # Plain HTTP blocked
        "https://169.254.169.254/latest/meta-data/iam/",     # Cloud instance metadata IP blocked
        "https://127.0.0.1:8080/internal.py",                # Loopback blocked
        "https://10.24.0.5/secret.py",                       # Private RFC1918 blocked
        "https://metadata.google.internal/computeMetadata/", # GCP metadata hostname blocked
        "https://[::ffff:169.254.169.254]/meta",             # IPv4-mapped IPv6 metadata blocked
    ]
    for bad_url in bad_urls:
        r = client.post("/api/run", headers=headers, json={"script": bad_url, "model": ACC_MODEL_URL, "wait": False})
        assert r.status_code == 400, f"Expected 400 for {bad_url}, got {r.status_code}"

    # DNS rebinding / hostname resolving to private IP is also blocked
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 443))],
    )
    r_dns = client.post(
        "/api/run",
        headers=headers,
        json={"script": "https://evil-rebind.example/s.py", "model": ACC_MODEL_URL, "wait": False},
    )
    assert r_dns.status_code == 400
    assert "restricted address" in r_dns.json()["error"]


def test_500_error_sanitization_and_structured_audit_log(monkeypatch: pytest.MonkeyPatch):
    headers = setup_autodesk_caller(monkeypatch, sub="SUB-AUDIT", email="auditor@acme.com")
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (True, None))
    monkeypatch.setattr(
        runner,
        "execute_pipeline",
        lambda **_kw: (_ for _ in ()).throw(RuntimeError("sensitive-internal-secret-path:/app/secret")),
    )
    client = TestClient(app)

    resp = client.post(
        "/api/run",
        headers={**headers, "X-Request-ID": "req-trace-12345"},
        json={"script": "print(1)", "model": ACC_MODEL_URL, "wait": False},
    )
    assert resp.status_code == 500
    body = resp.json()
    assert body["error"] == "Internal server error."
    assert "traceback" not in body
    assert "sensitive-internal-secret-path" not in json.dumps(body)
    assert body["correlationId"] == "req-trace-12345"
    assert resp.headers["x-request-id"] == "req-trace-12345"

    # Verify structured audit log emission on authorization denial
    monkeypatch.setattr(acc_authz, "verify_project_admin", lambda *_a, **_kw: (False, "Not a project admin"))
    r_denied = client.post(
        "/api/run",
        headers={**headers, "X-Request-ID": "req-audit-99999"},
        json={"script": "print(1)", "model": ACC_MODEL_URL, "wait": False},
    )
    assert r_denied.status_code == 403
    events = audit.get_recent_audit_events()
    assert any(
        e.get("event") == "run_pipeline"
        and e.get("outcome") == "denied"
        and e.get("callerSub") == "SUB-AUDIT"
        and e.get("projectId") == PROJ_ID
        and e.get("correlationId") == "req-audit-99999"
        for e in events
    )
