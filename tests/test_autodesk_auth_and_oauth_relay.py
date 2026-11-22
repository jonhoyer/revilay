from __future__ import annotations

import urllib.parse
import urllib.request

from fastapi.testclient import TestClient
import pytest

from revilay import oauth_relay
from revilay.app import app
from tests.conftest import FakeURLResponse, make_aps_jwt


def test_health_endpoints_report_fail_closed_defaults(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)

    for path in ("/api/health", "/health", "/healthz"):
        resp = client.get(path)
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["service"] == "revilay"
        assert data["apsCredentialsConfigured"] is False
        assert data["webhookSignatureRequired"] is True
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("cache-control") == "no-store"
        assert resp.headers.get("x-request-id")

    monkeypatch.setenv("APS_CLIENT_ID", "real-cid")
    monkeypatch.setenv("APS_CLIENT_SECRET", "real-csec")
    monkeypatch.setenv("APS_WEBHOOK_SECRET", "ValidSecret123")
    data2 = client.get("/api/health").json()
    assert data2["apsCredentialsConfigured"] is True
    assert data2["authConfigured"] is True
    assert data2["webhookHmacConfigured"] is True


def test_stateless_oauth_relay_login_callback_and_refresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APS_CLIENT_ID", "aps-app-1")
    monkeypatch.setenv("APS_CLIENT_SECRET", "aps-secret-xyz")
    client = TestClient(app)

    # Reject privileged/invalid port or bad cli_state
    assert client.get("/api/auth/login?port=80&cli_state=valid_state_1234").status_code == 400
    assert client.get("/api/auth/login?port=54321&cli_state=bad!").status_code == 400

    # Valid login redirects to Autodesk OAuth with read-only scopes and X-Forwarded-Host callback URL
    r_login = client.get(
        "/api/auth/login?port=54321&cli_state=cli_nonce_abcdef12",
        headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "revilay.acme.com"},
        follow_redirects=False,
    )
    assert r_login.status_code == 302
    loc = r_login.headers["location"]
    parsed = urllib.parse.urlparse(loc)
    qs = urllib.parse.parse_qs(parsed.query)
    assert parsed.netloc == "developer.api.autodesk.com"
    assert qs["client_id"] == ["aps-app-1"]
    assert qs["redirect_uri"] == ["https://revilay.acme.com/api/auth/callback"]
    assert qs["scope"] == ["openid user-profile:read data:read"]
    signed_state = qs["state"][0]

    # Tampered state is rejected on callback
    r_tamper = client.get(f"/api/auth/callback?code=authcode1&state={signed_state}tampered")
    assert r_tamper.status_code == 400

    # Valid callback exchanges code and renders auto-submitting POST form strictly to http://127.0.0.1:54321/callback
    monkeypatch.setattr(
        oauth_relay,
        "api_request",
        lambda method, url, **_kw: (
            200,
            {
                "access_token": "3lo-access-tok",
                "refresh_token": "3lo-refresh-tok",
                "expires_in": 3599,
                "scope": "openid user-profile:read data:read",
            },
        ),
    )
    r_cb = client.get(f"/api/auth/callback?code=authcode1&state={urllib.parse.quote(signed_state)}")
    assert r_cb.status_code == 200
    assert 'action="http://127.0.0.1:54321/callback"' in r_cb.text
    assert 'value="3lo-access-tok"' in r_cb.text
    assert 'value="cli_nonce_abcdef12"' in r_cb.text

    # Refresh succeeds for read-only token
    r_ref = client.post("/api/auth/refresh", json={"refresh_token": "3lo-refresh-tok"})
    assert r_ref.status_code == 200
    assert r_ref.json()["access_token"] == "3lo-access-tok"

    # Refresh refuses tokens that carry write/code scopes
    monkeypatch.setattr(
        oauth_relay,
        "api_request",
        lambda *_a, **_kw: (
            200,
            {"access_token": "priv-tok", "scope": "code:all data:write"},
        ),
    )
    r_ref_priv = client.post("/api/auth/refresh", json={"refresh_token": "priv-refresh"})
    assert r_ref_priv.status_code == 403


def test_autodesk_bearer_verification_confused_deputy_email_verified_and_cache(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APS_CLIENT_ID", "our-aps-client")
    monkeypatch.setenv("APS_CLIENT_SECRET", "our-aps-secret")
    client = TestClient(app)

    userinfo_calls = []
    verified_flag = {"val": True}

    def fake_urlopen(req: urllib.request.Request, timeout: int = 15):
        userinfo_calls.append(req.full_url)
        return FakeURLResponse(
            200,
            {
                "sub": "ADSK-99",
                "email": "Alice@Acme.com",
                "email_verified": verified_flag["val"],
                "name": "Alice",
            },
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    # 1. Missing token -> 401
    assert client.get("/api/whoami").status_code == 401

    # 2. Confused-Deputy attack: token issued to a different third-party APS app -> 403 without hitting /userinfo
    foreign_tok = make_aps_jwt(client_id="some-other-aps-app", userid="ADSK-99")
    r_foreign = client.get("/api/whoami", headers={"Authorization": f"Bearer {foreign_tok}"})
    assert r_foreign.status_code == 403
    assert len(userinfo_calls) == 0

    # 3. Expired token -> 401
    expired_tok = make_aps_jwt(client_id="our-aps-client", exp_offset=-30)
    assert client.get("/api/whoami", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401

    # 4. Unverified Autodesk email -> 403
    verified_flag["val"] = False
    unver_tok = make_aps_jwt(client_id="our-aps-client", userid="ADSK-UNVER")
    r_unver = client.get("/api/whoami", headers={"Authorization": f"Bearer {unver_tok}"})
    assert r_unver.status_code == 403
    assert len(userinfo_calls) == 1

    # 5. Valid token hits /userinfo once and caches subsequent calls
    verified_flag["val"] = True
    valid_tok = make_aps_jwt(client_id="our-aps-client", userid="ADSK-99")
    r1 = client.get("/api/whoami", headers={"Authorization": f"Bearer {valid_tok}"})
    r2 = client.get("/api/whoami", headers={"Authorization": f"Bearer {valid_tok}"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["caller"] == "alice@acme.com"
    assert r1.json()["sub"] == "ADSK-99"
    assert len(userinfo_calls) == 2
