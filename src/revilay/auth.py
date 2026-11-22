"""
Two-Door Authentication for `revilay`:
  - Door 1 (`/api/run`, `/api/status`, `/api/webhooks`, `/api/whoami`, `/api/tasks/*`):
    1. Microsoft Entra ID / OIDC Bearer JWT (`Authorization: Bearer <token>`) verified against
       Microsoft Graph with an in-memory TTL cache + tenant/user/domain allowlist checks.
    2. Static API key (`x-api-key` or legacy `x-functions-key` / `?code=`) checked via constant-time
       comparison against `REVILAY_API_KEY` (or legacy `AZURE_FUNCTION_KEY`).
    3. Azure Easy Auth (`X-MS-CLIENT-PRINCIPAL`), trusted ONLY when `WEBSITE_AUTH_ENABLED=true`.
    4. Direct localhost convenience (`localhost` / `127.0.0.1` without proxy forwarding headers)
       when no auth restrictions are configured.
  - Door 2 (`POST /api/webhook`):
    Cryptographic HMAC-SHA1 / HMAC-SHA256 verification of Autodesk's `x-adsk-signature` header
    computed over the exact raw HTTP request body bytes.
"""

from __future__ import annotations

import base64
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

from . import config
from .webhooks import verify_webhook_signature

# In-memory cache of verified Entra Bearer tokens: sha256(token) -> (principal_name, tenant_id, expires_at)
_VERIFIED_ENTRA_TOKENS: dict[str, tuple[str, str, float]] = {}


def clear_auth_cache() -> None:
    """Clear the in-memory verified JWT cache (useful in tests)."""
    _VERIFIED_ENTRA_TOKENS.clear()


def json_error(message: str, status_code: int = 401) -> JSONResponse:
    return JSONResponse(
        content={"status": "error", "error": message},
        status_code=status_code,
    )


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


def normalize_identity_email(identity: Optional[str]) -> Optional[str]:
    """Strip Entra external identity prefixes like `live.com#user@gmail.com` -> `user@gmail.com`."""
    if not identity or not isinstance(identity, str):
        return None
    cleaned = identity.strip()
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[1]
    return cleaned


def is_allowed_user(email_or_upn: Optional[str]) -> bool:
    """Check `ALLOWED_USERS` (comma-separated emails) and `ALLOWED_EMAIL_DOMAIN` if configured."""
    allowed_users_raw = config.get_allowed_users()
    allowed_domain = config.get_allowed_email_domain()

    if not allowed_users_raw and not allowed_domain:
        return True
    if not email_or_upn:
        return False

    norm = (normalize_identity_email(email_or_upn) or "").lower()
    if allowed_users_raw:
        allowed_set = {
            (normalize_identity_email(u) or "").lower()
            for u in allowed_users_raw.split(",")
            if u.strip()
        }
        if allowed_set and norm not in allowed_set:
            return False

    if allowed_domain and not norm.endswith(f"@{allowed_domain}"):
        return False

    return True


def verify_entra_bearer_token(
    token: str,
    expected_tenant_id: Optional[str] = None,
) -> tuple[bool, Optional[str], Optional[str], int]:
    """Verify a Microsoft Entra ID Bearer JWT token (`Authorization: Bearer <token>`).

    Returns `(is_valid, caller_identity, error_reason, http_status_code)`.
    """
    now = time.time()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    cached = _VERIFIED_ENTRA_TOKENS.get(token_hash)
    if cached:
        principal_name, tenant_id, expires_at = cached
        if now < expires_at:
            if expected_tenant_id and tenant_id and tenant_id.lower() != expected_tenant_id.lower():
                return (
                    False,
                    None,
                    f"Token tenant '{tenant_id}' does not match required ENTRA_TENANT_ID '{expected_tenant_id}'.",
                    403,
                )
            if not is_allowed_user(principal_name):
                return (
                    False,
                    None,
                    f"User '{principal_name}' is not authorized by ALLOWED_USERS / ALLOWED_EMAIL_DOMAIN.",
                    403,
                )
            return True, principal_name, None, 200
        _VERIFIED_ENTRA_TOKENS.pop(token_hash, None)

    claims = decode_jwt_payload(token)
    if not claims:
        return False, None, "Malformed Bearer JWT token.", 401

    exp = float(claims.get("exp") or 0)
    if exp and now >= exp:
        return False, None, "Entra ID Bearer token has expired.", 401

    tid = (claims.get("tid") or "").strip()
    if expected_tenant_id and tid.lower() != expected_tenant_id.lower():
        return (
            False,
            None,
            f"Token tenant '{tid}' does not match required ENTRA_TENANT_ID '{expected_tenant_id}'.",
            403,
        )

    claim_identity = normalize_identity_email(
        claims.get("email")
        or claims.get("upn")
        or claims.get("preferred_username")
        or claims.get("unique_name")
        or claims.get("appid")
        or claims.get("oid")
    )

    aud = (claims.get("aud") or "").lower()
    is_arm_token = "management.core.windows.net" in aud or "management.azure.com" in aud

    verify_url = (
        "https://management.azure.com/tenants?api-version=2020-01-01"
        if is_arm_token
        else "https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName,mail,displayName"
    )
    req = urllib.request.Request(
        verify_url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                resp_data = json.loads(resp.read().decode("utf-8"))
                verified_identity = (
                    normalize_identity_email(resp_data.get("userPrincipalName") or resp_data.get("mail"))
                    if not is_arm_token and isinstance(resp_data, dict)
                    else None
                ) or claim_identity or "entra-authenticated-user"
                ttl = min(exp if exp > now else now + 300, now + 300)
                _VERIFIED_ENTRA_TOKENS[token_hash] = (verified_identity, tid, ttl)
                if not is_allowed_user(verified_identity):
                    return (
                        False,
                        None,
                        f"User '{verified_identity}' is not in ALLOWED_USERS / ALLOWED_EMAIL_DOMAIN.",
                        403,
                    )
                return True, verified_identity, None, 200
    except urllib.error.HTTPError as e:
        return False, None, f"Microsoft Entra token verification rejected token (HTTP {e.code}).", 401
    except Exception as e:
        return False, None, f"Could not verify Entra token against Microsoft: {e}", 401

    return False, None, "Unable to verify Entra Bearer token.", 401


def authenticate_caller(request: Request) -> tuple[bool, Optional[str], Optional[JSONResponse]]:
    """Door 1 Authentication Guard for human, CLI, and MCP agent endpoints."""
    config.load_env()
    expected_tenant_id = config.get_entra_tenant_id()

    # 1. Azure App Service / Container Apps Easy Auth (trusted ONLY when WEBSITE_AUTH_ENABLED=true)
    if config.is_website_auth_enabled():
        principal_b64 = request.headers.get("x-ms-client-principal")
        principal_name = request.headers.get("x-ms-client-principal-name")
        if principal_b64:
            try:
                padded = principal_b64 + "=" * (-len(principal_b64) % 4)
                principal_obj = json.loads(base64.b64decode(padded).decode("utf-8"))
                claims_list = principal_obj.get("claims") or []
                claims_map = {c.get("typ"): c.get("val") for c in claims_list if isinstance(c, dict)}
                tid = (
                    claims_map.get("http://schemas.microsoft.com/identity/claims/tenantid")
                    or claims_map.get("tid")
                    or ""
                )
                if expected_tenant_id and tid and tid.lower() != expected_tenant_id.lower():
                    return False, None, json_error(f"Unauthorized Entra tenant '{tid}'.", status_code=403)
                caller = normalize_identity_email(
                    principal_name
                    or claims_map.get("preferred_username")
                    or claims_map.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
                    or claims_map.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress")
                ) or "entra-authenticated-user"
                if not is_allowed_user(caller):
                    return False, None, json_error(f"Caller '{caller}' is not authorized.", status_code=403)
                return True, caller, None
            except Exception as e:
                logging.warning("Failed to parse X-MS-CLIENT-PRINCIPAL header: %s", e)

    # 2. Standard OIDC / Microsoft Entra ID Bearer JWT (`Authorization: Bearer <token>`)
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header.split(" ", 1)[1].strip()
        ok, caller, err_reason, status_code = verify_entra_bearer_token(raw_token, expected_tenant_id)
        if ok:
            return True, caller, None
        return False, None, json_error(f"Entra ID authentication failed: {err_reason}", status_code=status_code)

    # 3. Static API key fallback (`x-api-key` or legacy `x-functions-key` / `?code=`)
    configured_key = config.get_api_key()
    provided_key = (
        request.headers.get("x-api-key")
        or request.headers.get("x-functions-key")
        or request.query_params.get("code")
        or ""
    ).strip()
    if provided_key:
        if configured_key and hmac.compare_digest(configured_key, provided_key):
            return True, "api-key-caller", None
        return False, None, json_error("Invalid API key.", status_code=401)

    # 4. Direct localhost dev convenience when no auth restrictions are set and not behind a reverse proxy
    hostname = (request.url.hostname or "").lower()
    is_proxied = bool(
        request.headers.get("x-forwarded-for")
        or request.headers.get("x-forwarded-host")
        or request.headers.get("forwarded")
    )
    has_user_restrictions = bool(config.get_allowed_users() or config.get_allowed_email_domain())
    if (
        hostname in ("localhost", "127.0.0.1")
        and not is_proxied
        and not expected_tenant_id
        and not configured_key
        and not has_user_restrictions
    ):
        return True, "local-dev", None

    return (
        False,
        None,
        json_error(
            "Authentication required. Provide a Microsoft Entra ID Bearer token in "
            "`Authorization: Bearer <token>` or a valid `x-api-key` header.",
            status_code=401,
        ),
    )


async def get_raw_body(request: Request) -> bytes:
    """Async FastAPI dependency that captures exact raw HTTP body bytes before JSON deserialization."""
    return await request.body()


def verify_webhook_request_or_reject(
    request: Request,
    raw_body: bytes,
) -> tuple[bool, Optional[JSONResponse]]:
    """Door 2 Authentication Guard for `POST /api/webhook` (called by Autodesk APS Webhooks).
    Verifies `x-adsk-signature` (`sha1hash=` or `sha256hash=`) over exact `raw_body` bytes.
    """
    config.load_env()
    webhook_secret = config.get_webhook_secret()
    require_sig = config.require_webhook_signature()

    if not webhook_secret:
        if require_sig:
            return (
                False,
                json_error("Server is missing APS_WEBHOOK_SECRET configuration.", status_code=500),
            )
        logging.warning(
            "APS_WEBHOOK_SECRET is not set; accepting /api/webhook without HMAC verification. "
            "Set APS_WEBHOOK_SECRET and run `revilay-webhooks set-secret` to enforce signature verification."
        )
        return True, None

    sig_header = request.headers.get("x-adsk-signature") or ""
    if not verify_webhook_signature(raw_body, sig_header, secret_token=webhook_secret):
        logging.warning("Rejected /api/webhook request: invalid or missing x-adsk-signature ('%s').", sig_header)
        return (
            False,
            json_error("Unauthorized: invalid or missing x-adsk-signature header.", status_code=401),
        )

    return True, None
