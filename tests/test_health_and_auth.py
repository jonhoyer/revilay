from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import time
import urllib.request

from fastapi.testclient import TestClient
import pytest

from revilay.app import app


def _make_jwt(payload: dict) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{header}.{body}.fakesignature"


class _FakeHTTPResponse:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False


def test_health_endpoints_report_revilay_and_flags(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)

    for path in ("/api/health", "/health", "/healthz"):
        resp = client.get(path)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["service"] == "revilay"
        assert data["apsCredentialsConfigured"] is False
        assert data["authConfigured"] is False
        assert data["webhookHmacConfigured"] is False

    monkeypatch.setenv("APS_CLIENT_ID", "real-client-id")
    monkeypatch.setenv("APS_CLIENT_SECRET", "real-client-secret")
    monkeypatch.setenv("ENTRA_TENANT_ID", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setenv("APS_WEBHOOK_SECRET", "AlphanumericSecret123")

    resp2 = client.get("/api/health")
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["apsCredentialsConfigured"] is True
    assert data2["authConfigured"] is True
    assert data2["entraAuthConfigured"] is True
    assert data2["webhookHmacConfigured"] is True


def test_door1_unauthenticated_rejected_on_non_localhost():
    client = TestClient(app)  # base_url is http://testserver
    resp = client.get("/api/whoami")
    assert resp.status_code == 401
    assert resp.json()["status"] == "error"


def test_door1_localhost_allowed_only_without_proxy_or_restrictions(monkeypatch: pytest.MonkeyPatch):
    local_client = TestClient(app, base_url="http://localhost:8080")
    resp = local_client.get("/api/whoami")
    assert resp.status_code == 200
    assert resp.json()["caller"] == "local-dev"

    # Reverse-proxied request spoofing Host: localhost MUST be rejected
    proxied_resp = local_client.get("/api/whoami", headers={"X-Forwarded-For": "203.0.113.10"})
    assert proxied_resp.status_code == 401

    # Setting an API key disables unauthenticated local-dev bypass
    monkeypatch.setenv("REVILAY_API_KEY", "my-secret-key")
    restricted_resp = local_client.get("/api/whoami")
    assert restricted_resp.status_code == 401


def test_door1_api_key_and_legacy_functions_key_fallback(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)
    monkeypatch.setenv("REVILAY_API_KEY", "super-secret-api-key")

    ok_resp = client.get("/api/whoami", headers={"x-api-key": "super-secret-api-key"})
    assert ok_resp.status_code == 200
    assert ok_resp.json()["caller"] == "api-key-caller"

    bad_resp = client.get("/api/whoami", headers={"x-api-key": "wrong-key"})
    assert bad_resp.status_code == 401

    # Verify legacy AZURE_FUNCTION_KEY + x-functions-key fallback
    monkeypatch.delenv("REVILAY_API_KEY")
    monkeypatch.setenv("AZURE_FUNCTION_KEY", "legacy-func-key")
    legacy_resp = client.get("/api/whoami", headers={"x-functions-key": "legacy-func-key"})
    assert legacy_resp.status_code == 200
    assert legacy_resp.json()["caller"] == "api-key-caller"


def test_door1_entra_bearer_verification_caching_and_allowlist(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)
    tenant_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    monkeypatch.setenv("ENTRA_TENANT_ID", tenant_id)
    monkeypatch.setenv("ALLOWED_EMAIL_DOMAIN", "acme.com")

    graph_calls = []

    def fake_urlopen(req: urllib.request.Request, timeout: int = 15):
        graph_calls.append(req.full_url)
        return _FakeHTTPResponse(
            200,
            {"userPrincipalName": "live.com#alice@acme.com", "mail": "alice@acme.com"},
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    valid_tok = _make_jwt(
        {
            "tid": tenant_id,
            "upn": "alice@acme.com",
            "exp": time.time() + 3600,
            "aud": "https://graph.microsoft.com",
        }
    )

    # First call hits Microsoft Graph; second call uses in-memory TTL cache
    r1 = client.get("/api/whoami", headers={"Authorization": f"Bearer {valid_tok}"})
    r2 = client.get("/api/whoami", headers={"Authorization": f"Bearer {valid_tok}"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["caller"] == "alice@acme.com"
    assert len(graph_calls) == 1

    # Disallowed user check even on cached token when ALLOWED_USERS changes
    monkeypatch.setenv("ALLOWED_USERS", "bob@acme.com")
    r_denied = client.get("/api/whoami", headers={"Authorization": f"Bearer {valid_tok}"})
    assert r_denied.status_code == 403

    # Wrong tenant rejected before Graph call
    wrong_tid_tok = _make_jwt({"tid": "99999999-9999-9999-9999-999999999999", "exp": time.time() + 3600})
    r_tid = client.get("/api/whoami", headers={"Authorization": f"Bearer {wrong_tid_tok}"})
    assert r_tid.status_code == 403
    assert len(graph_calls) == 1

    # Expired token rejected
    expired_tok = _make_jwt({"tid": tenant_id, "exp": time.time() - 10})
    r_exp = client.get("/api/whoami", headers={"Authorization": f"Bearer {expired_tok}"})
    assert r_exp.status_code == 401


def test_door1_easy_auth_only_trusted_when_website_auth_enabled(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)
    principal = {
        "claims": [
            {"typ": "tid", "val": "tenant-1"},
            {"typ": "preferred_username", "val": "eng@company.com"},
        ]
    }
    b64_header = base64.b64encode(json.dumps(principal).encode("utf-8")).decode("ascii")

    # Untrusted when WEBSITE_AUTH_ENABLED is not set
    untrusted = client.get("/api/whoami", headers={"X-MS-CLIENT-PRINCIPAL": b64_header})
    assert untrusted.status_code == 401

    # Trusted when WEBSITE_AUTH_ENABLED=true
    monkeypatch.setenv("WEBSITE_AUTH_ENABLED", "true")
    trusted = client.get("/api/whoami", headers={"X-MS-CLIENT-PRINCIPAL": b64_header})
    assert trusted.status_code == 200
    assert trusted.json()["caller"] == "eng@company.com"


def test_door2_webhook_hmac_over_exact_raw_bytes(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)
    secret = "MyAlphanumericSecret99"

    # Missing secret when REQUIRE_WEBHOOK_SIGNATURE=true -> 500
    monkeypatch.setenv("REQUIRE_WEBHOOK_SIGNATURE", "true")
    r_missing_cfg = client.post("/api/webhook", content=b"{}")
    assert r_missing_cfg.status_code == 500

    # Configure secret; capture irregular whitespace in raw JSON bytes to prove raw-byte HMAC
    monkeypatch.setenv("APS_WEBHOOK_SECRET", secret)
    raw_payload = b'{\n   "hook" : { "hookId": "h-1", "system": "adsk.c4r", "event": "model.sync" } ,\n  "payload": {}\n}'

    sha1_sig = "sha1hash=" + hmac.new(secret.encode("utf-8"), raw_payload, hashlib.sha1).hexdigest()
    sha256_sig = "sha256hash=" + hmac.new(secret.encode("utf-8"), raw_payload, hashlib.sha256).hexdigest()

    # Unsigned / wrong signature rejected with 401
    r_unsigned = client.post("/api/webhook", content=raw_payload, headers={"Content-Type": "application/json"})
    assert r_unsigned.status_code == 401

    r_bad_sig = client.post(
        "/api/webhook",
        content=raw_payload,
        headers={"Content-Type": "application/json", "x-adsk-signature": "sha1hash=deadbeef"},
    )
    assert r_bad_sig.status_code == 401

    # Valid SHA-1 signature over exact raw bytes succeeds
    r_sha1 = client.post(
        "/api/webhook",
        content=raw_payload,
        headers={"Content-Type": "application/json", "x-adsk-signature": sha1_sig},
    )
    assert r_sha1.status_code == 200
    assert r_sha1.json()["status"] == "acknowledged"

    # Valid SHA-256 signature over exact raw bytes also succeeds
    r_sha256 = client.post(
        "/api/webhook",
        content=raw_payload,
        headers={"Content-Type": "application/json", "x-adsk-signature": sha256_sig},
    )
    assert r_sha256.status_code == 200
    assert r_sha256.json()["hookId"] == "h-1"
