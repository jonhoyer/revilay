"""
Two-Door Authentication for `revilay` (100% Autodesk-Native):
  - Door 1 (`/api/run`, `/api/status`, `/api/webhooks`, `/api/whoami`):
    Autodesk 3-Legged OAuth Bearer JWT (`Authorization: Bearer <token>`) verified via:
      1. JWT `exp` check + `client_id` pinning against `APS_CLIENT_ID` (Confused-Deputy defense)
      2. `GET https://api.aps.autodesk.com/userinfo` (`email_verified == True`, 5-min TTL cache)
    *(Static `REVILAY_API_KEY` via `x-api-key` is used strictly for headless `/api/tasks/*` cron routes
      and optional `/api/whoami` health checks.)*
  - Door 2 (`POST /api/webhook`):
    Fail-closed HMAC-SHA1 / HMAC-SHA256 verification of Autodesk's `x-adsk-signature` header
    computed over the exact raw HTTP request body bytes.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import time
from typing import Optional
import urllib.error
import urllib.request

from fastapi import Request
from fastapi.responses import JSONResponse

from . import audit, config
from .webhooks import verify_webhook_signature

APS_USERINFO_URL = "https://api.aps.autodesk.com/userinfo"


@dataclass(frozen=True)
class CallerPrincipal:
    sub: str
    email: str
    name: Optional[str] = None
    auth_type: str = "autodesk_3lo"


# In-memory cache of verified Autodesk 3LO tokens: sha256(token) -> (CallerPrincipal, token_client_id, expires_at)
_VERIFIED_APS_TOKENS: dict[str, tuple[CallerPrincipal, str, float]] = {}


def clear_auth_cache() -> None:
    """Clear the in-memory verified Autodesk token cache (used in tests)."""
    _VERIFIED_APS_TOKENS.clear()


def json_error(message: str, status_code: int = 401) -> JSONResponse:
    return JSONResponse(
        content={
            "status": "error",
            "error": message,
            "correlationId": audit.get_correlation_id(),
        },
        status_code=status_code,
    )


def get_client_ip(request: Request) -> Optional[str]:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def decode_jwt_payload(token: str) -> Optional[dict]:
    """Decode the unverified payload section of a JWT (`header.payload.signature`)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _allowed_aps_client_ids() -> set[str]:
    cid, _ = config.get_aps_credentials()
    pub_cid = config.get_aps_public_client_id()
    return {v for v in (cid, pub_cid) if v}


def verify_autodesk_bearer_token(
    token: str,
) -> tuple[bool, Optional[CallerPrincipal], Optional[str], int]:
    """Verify an Autodesk 3-legged OAuth Bearer JWT:
    1. Checks `exp` and pins `client_id` against this server's `APS_CLIENT_ID` (Confused-Deputy defense).
    2. Verifies cryptographic authenticity and `email_verified == True` via `GET https://api.aps.autodesk.com/userinfo`
       with a 5-minute in-memory TTL cache.
    """
    now = time.time()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    allowed_cids = _allowed_aps_client_ids()

    cached = _VERIFIED_APS_TOKENS.get(token_hash)
    if cached:
        principal, tok_cid, expires_at = cached
        if now < expires_at:
            if allowed_cids and tok_cid not in allowed_cids:
                return (
                    False,
                    None,
                    "Autodesk token client_id does not match this revilay application.",
                    403,
                )
            return True, principal, None, 200
        _VERIFIED_APS_TOKENS.pop(token_hash, None)

    claims = decode_jwt_payload(token)
    if not claims:
        return False, None, "Malformed Bearer JWT token.", 401

    exp = float(claims.get("exp") or 0)
    if exp and now >= exp:
        return False, None, "Autodesk Bearer token has expired. Run `revilay login` or refresh.", 401

    tok_cid = str(claims.get("client_id") or "").strip()
    if allowed_cids:
        if not tok_cid or tok_cid not in allowed_cids:
            return (
                False,
                None,
                "Autodesk token client_id does not match this revilay application.",
                403,
            )

    req = urllib.request.Request(
        APS_USERINFO_URL,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status != 200:
                return False, None, f"Autodesk UserInfo rejected token (HTTP {resp.status}).", 401
            profile = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return False, None, f"Autodesk UserInfo verification rejected token (HTTP {e.code}).", 401
    except Exception as e:
        return False, None, f"Could not verify token against Autodesk UserInfo: {e}", 401

    if not isinstance(profile, dict):
        return False, None, "Invalid response from Autodesk UserInfo.", 401

    if profile.get("email_verified") is not True:
        return (
            False,
            None,
            "Autodesk account email address is not verified (`email_verified != true`).",
            403,
        )

    sub = str(profile.get("sub") or claims.get("userid") or "").strip()
    email = str(profile.get("email") or "").strip().lower()
    name = str(profile.get("name") or "").strip() or None
    if not sub or not email:
        return (
            False,
            None,
            "Autodesk UserInfo response did not include required 'sub' and 'email' claims (ensure 'user-profile:read' scope).",
            403,
        )

    principal = CallerPrincipal(sub=sub, email=email, name=name, auth_type="autodesk_3lo")
    ttl = min(exp if exp > now else now + 300, now + 300)
    _VERIFIED_APS_TOKENS[token_hash] = (principal, tok_cid, ttl)
    return True, principal, None, 200


def authenticate_caller(
    request: Request,
    *,
    allow_api_key: bool = False,
) -> tuple[bool, Optional[CallerPrincipal], Optional[JSONResponse]]:
    """Door 1 Authentication Guard for Autodesk 3-Legged OAuth callers (plus optional API key when `allow_api_key=True`)."""
    config.load_env()
    client_ip = get_client_ip(request)

    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header.split(" ", 1)[1].strip()
        ok, principal, err_reason, status_code = verify_autodesk_bearer_token(raw_token)
        if ok and principal is not None:
            return True, principal, None
        audit.emit_audit_event(
            "door1_auth",
            "rejected",
            client_ip=client_ip,
            resource=request.url.path,
            detail=err_reason,
        )
        return False, None, json_error(f"Autodesk authentication failed: {err_reason}", status_code=status_code)

    if allow_api_key:
        configured_key = config.get_api_key()
        provided_key = (
            request.headers.get("x-api-key")
            or request.headers.get("x-functions-key")
            or ""
        ).strip()
        if provided_key:
            if configured_key and hmac.compare_digest(configured_key, provided_key):
                return (
                    True,
                    CallerPrincipal(sub="api-key-caller", email="api-key-caller", auth_type="api_key"),
                    None,
                )
            audit.emit_audit_event(
                "door1_api_key",
                "rejected",
                client_ip=client_ip,
                resource=request.url.path,
                detail="Invalid x-api-key.",
            )
            return False, None, json_error("Invalid API key.", status_code=401)

    audit.emit_audit_event(
        "door1_auth",
        "rejected",
        client_ip=client_ip,
        resource=request.url.path,
        detail="Missing Authorization Bearer token.",
    )
    return (
        False,
        None,
        json_error(
            "Authentication required. Sign in with your Autodesk account via `revilay login` "
            "and send `Authorization: Bearer <token>`.",
            status_code=401,
        ),
    )


def authenticate_task_api_key(request: Request) -> tuple[bool, Optional[CallerPrincipal], Optional[JSONResponse]]:
    """Strict API-key guard for headless cron / maintenance endpoints (`/api/tasks/*`)."""
    config.load_env()
    configured_key = config.get_api_key()
    client_ip = get_client_ip(request)
    if not configured_key:
        return (
            False,
            None,
            json_error("Server does not have REVILAY_API_KEY configured for /api/tasks/*.", status_code=503),
        )

    provided_key = (
        request.headers.get("x-api-key")
        or request.headers.get("x-functions-key")
        or ""
    ).strip()
    if provided_key and hmac.compare_digest(configured_key, provided_key):
        return (
            True,
            CallerPrincipal(sub="api-key-caller", email="api-key-caller", auth_type="api_key"),
            None,
        )

    audit.emit_audit_event(
        "task_api_key",
        "rejected",
        client_ip=client_ip,
        resource=request.url.path,
        detail="Missing or invalid x-api-key on /api/tasks/*.",
    )
    return False, None, json_error("Valid `x-api-key` header required for /api/tasks/*.", status_code=401)


async def get_raw_body(request: Request) -> bytes:
    """Async FastAPI dependency that captures exact raw HTTP body bytes before JSON deserialization."""
    return await request.body()


def verify_webhook_request_or_reject(
    request: Request,
    raw_body: bytes,
) -> tuple[bool, Optional[JSONResponse]]:
    """Door 2 Fail-Closed Authentication Guard for `POST /api/webhook`.
    Verifies `x-adsk-signature` (`sha1hash=` or `sha256hash=`) over exact `raw_body` bytes.
    """
    config.load_env()
    webhook_secret = config.get_webhook_secret()
    require_sig = config.require_webhook_signature()
    client_ip = get_client_ip(request)

    if not webhook_secret:
        if require_sig:
            audit.emit_audit_event(
                "door2_webhook_hmac",
                "error",
                client_ip=client_ip,
                detail="Missing APS_WEBHOOK_SECRET while REQUIRE_WEBHOOK_SIGNATURE=true.",
            )
            return (
                False,
                json_error("Server is missing APS_WEBHOOK_SECRET configuration.", status_code=500),
            )
        logging.warning(
            "APS_WEBHOOK_SECRET is not set and REVILAY_ALLOW_UNSIGNED_WEBHOOKS is enabled; "
            "accepting /api/webhook without HMAC verification (LOCAL DEV ONLY)."
        )
        return True, None

    sig_header = request.headers.get("x-adsk-signature") or ""
    if not verify_webhook_signature(raw_body, sig_header, secret_token=webhook_secret):
        logging.warning("Rejected /api/webhook request: invalid or missing x-adsk-signature.")
        audit.emit_audit_event(
            "door2_webhook_hmac",
            "rejected",
            client_ip=client_ip,
            detail="Invalid or missing x-adsk-signature header.",
        )
        return (
            False,
            json_error("Unauthorized: invalid or missing x-adsk-signature header.", status_code=401),
        )

    return True, None
