from __future__ import annotations

import base64
import json
import socket
import time
import urllib.request

import pytest

from revilay import acc_authz, audit, auth, bootstrap, config, security, sync_guard

_ENV_VARS_TO_ISOLATE = (
    "APS_CLIENT_ID",
    "APS_CLIENT_SECRET",
    "APS_PUBLIC_CLIENT_ID",
    "APS_HUB_ID",
    "APS_WEBHOOK_SECRET",
    "APS_REFRESH_TOKEN",
    "APS_THREE_LEGGED_TOKEN",
    "APS_CALLER_TOKEN",
    "REVILAY_BEARER_TOKEN",
    "REQUIRE_WEBHOOK_SIGNATURE",
    "REVILAY_ALLOW_UNSIGNED_WEBHOOKS",
    "WEBHOOK_MAX_AGE_SECONDS",
    "MAX_REQUEST_BODY_BYTES",
    "RATE_LIMIT_PER_MINUTE",
    "EXPOSE_ERROR_DETAILS",
    "REVILAY_BASE_URL",
    "AZURE_FUNCTION_URL",
    "REVILAY_WEBHOOK_URL",
    "AZURE_WEBHOOK_URL",
    "REVILAY_API_KEY",
    "AZURE_FUNCTION_KEY",
    "DEFAULT_TARGET_MODEL",
    "DEFAULT_WEBHOOK_SCRIPT",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "REVILAY_AUTO_BOOTSTRAP",
    "WEBHOOK_SYNC_POST_FINISH_SECONDS",
)


@pytest.fixture(autouse=True)
def isolate_env_and_caches(monkeypatch: pytest.MonkeyPatch):
    """Ensure every test runs with a clean environment, empty caches, and deterministic public DNS for github.com."""
    monkeypatch.setattr(config, "load_dotenv", lambda *_a, **_kw: None)
    for var in _ENV_VARS_TO_ISOLATE:
        monkeypatch.delenv(var, raising=False)

    # Provide offline-safe public IP resolution for github.com / api.example.com in SSRF checks unless overridden
    real_getaddrinfo = socket.getaddrinfo

    def _safe_test_getaddrinfo(host, port, *args, **kwargs):
        if host in ("github.com", "raw.githubusercontent.com", "hooks.example.com", "files.example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", port or 443))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _safe_test_getaddrinfo)

    auth.clear_auth_cache()
    acc_authz.reset_acc_authz_caches()
    security.reset_webhook_replay_cache()
    security.reset_rate_limit_cache()
    audit.clear_recent_audit_events()
    sync_guard.reset_sync_state_cache()
    bootstrap.reset_bootstrap_cache()
    yield
    auth.clear_auth_cache()
    acc_authz.reset_acc_authz_caches()
    security.reset_webhook_replay_cache()
    security.reset_rate_limit_cache()
    audit.clear_recent_audit_events()
    sync_guard.reset_sync_state_cache()
    bootstrap.reset_bootstrap_cache()


def make_aps_jwt(
    *,
    client_id: str = "test-aps-cid",
    userid: str = "ADSK-USER-1",
    exp_offset: float = 3600.0,
    scope: str = "openid user-profile:read data:read",
) -> str:
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {
                    "client_id": client_id,
                    "userid": userid,
                    "scope": scope,
                    "exp": time.time() + exp_offset,
                }
            ).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{payload}.sig"


class FakeURLResponse:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False


def setup_autodesk_caller(
    monkeypatch: pytest.MonkeyPatch,
    *,
    client_id: str = "test-aps-cid",
    sub: str = "ADSK-USER-1",
    email: str = "admin@acme.com",
    email_verified: bool = True,
) -> dict[str, str]:
    """Configure `APS_CLIENT_ID` / `APS_CLIENT_SECRET`, mock `/userinfo`, and return Bearer headers."""
    monkeypatch.setenv("APS_CLIENT_ID", client_id)
    monkeypatch.setenv("APS_CLIENT_SECRET", "test-aps-csecret")

    def _fake_urlopen(req: urllib.request.Request, timeout: int = 15):
        if "userinfo" in req.full_url:
            return FakeURLResponse(
                200,
                {
                    "sub": sub,
                    "email": email,
                    "email_verified": email_verified,
                    "name": "Test Project Admin",
                },
            )
        raise AssertionError(f"Unexpected urlopen URL: {req.full_url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    tok = make_aps_jwt(client_id=client_id, userid=sub)
    return {"Authorization": f"Bearer {tok}"}
