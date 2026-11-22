"""
Stateless Server-Assisted Autodesk OAuth 2.0 Relay (`/api/auth/login`, `/api/auth/callback`, `/api/auth/refresh`).

Allows colleagues and MCP clients (`revilay login` / `revilay-mcp`) to sign in with their
Autodesk Account using the server's `APS_CLIENT_ID` + `APS_CLIENT_SECRET`:
  - `APS_CLIENT_SECRET` never leaves the cloud server.
  - Only ONE Callback URL (`https://<revilay-host>/api/auth/callback`) is registered in the APS Portal.
  - Redirects from `/api/auth/callback` are strictly locked to `http://127.0.0.1:<port>/callback`
    verified by an expiring HMAC-SHA256 `state` signature.
  - Caller tokens are strictly scoped to read-only (`openid user-profile:read data:read`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from typing import Any
import urllib.parse

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from revit_da_runner import APS_BASE_URL, api_request

from . import audit, config

OAUTH_READONLY_SCOPE = "openid user-profile:read data:read"
ALLOWED_CALLER_SCOPES = {"openid", "user-profile:read", "data:read", "user:read"}
STATE_TTL_SECONDS = 600  # 10 minutes
_SAFE_CLI_STATE_RE = re.compile(r"^[A-Za-z0-9_\-]{8,128}$")


def _state_signing_key(client_secret: str) -> bytes:
    return hashlib.sha256(f"revilay-oauth-state-v1:{client_secret}".encode("utf-8")).digest()


def sign_oauth_state(payload: dict[str, Any], client_secret: str) -> str:
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = base64.urlsafe_b64encode(body_bytes).rstrip(b"=").decode("ascii")
    sig = hmac.new(_state_signing_key(client_secret), body_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body_b64}.{sig}"


def verify_oauth_state(state_token: str, client_secret: str) -> dict[str, Any]:
    if not state_token or "." not in state_token:
        raise ValueError("Malformed OAuth state parameter.")
    body_b64, provided_sig = state_token.rsplit(".", 1)
    expected_sig = hmac.new(_state_signing_key(client_secret), body_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ValueError("Invalid OAuth state signature.")

    padded = body_b64 + "=" * (-len(body_b64) % 4)
    data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid OAuth state payload.")

    exp = float(data.get("exp") or 0)
    if time.time() >= exp:
        raise ValueError("OAuth login state has expired. Please retry `revilay login`.")
    return data


def derive_oauth_callback_url(request: Request) -> str:
    """Derive the public `/api/auth/callback` redirect URI registered on the APS application."""
    base_url = config.get_base_url()
    if base_url:
        parsed = urllib.parse.urlparse(base_url)
        prefix = re.sub(r"/api(/.*)?$", "", parsed.path).rstrip("/")
        return f"{parsed.scheme}://{parsed.netloc}{prefix}/api/auth/callback"

    fwd_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    fwd_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()

    netloc = fwd_host or request.url.netloc
    hostname = (netloc.split(":")[0] if netloc else "").strip("[]").lower()
    is_local = hostname in ("localhost", "127.0.0.1", "::1")
    scheme = fwd_proto or ("http" if is_local and request.url.scheme == "http" else "https")
    return f"{scheme}://{netloc}/api/auth/callback"


def _validate_readonly_token_scopes(token_resp: dict[str, Any]) -> None:
    scope_str = str(token_resp.get("scope") or "").strip()
    if not scope_str:
        return
    granted = {s.strip() for s in scope_str.split() if s.strip()}
    disallowed = granted - ALLOWED_CALLER_SCOPES
    if disallowed:
        raise PermissionError(
            f"Refused token containing privileged scopes ({', '.join(sorted(disallowed))}); "
            "caller relay tokens must remain strictly read-only."
        )


def handle_auth_login(request: Request) -> RedirectResponse | JSONResponse:
    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        return JSONResponse(
            content={
                "status": "error",
                "error": "Server is missing APS_CLIENT_ID / APS_CLIENT_SECRET configuration.",
                "correlationId": audit.get_correlation_id(),
            },
            status_code=500,
        )

    raw_port = request.query_params.get("port", "")
    cli_state = request.query_params.get("cli_state", "")
    try:
        port = int(raw_port)
    except ValueError:
        port = -1

    if port < 1024 or port > 65535:
        return JSONResponse(
            content={
                "status": "error",
                "error": "Query parameter 'port' must be an integer between 1024 and 65535.",
                "correlationId": audit.get_correlation_id(),
            },
            status_code=400,
        )

    if not _SAFE_CLI_STATE_RE.fullmatch(cli_state):
        return JSONResponse(
            content={
                "status": "error",
                "error": "Query parameter 'cli_state' must be 8-128 URL-safe characters.",
                "correlationId": audit.get_correlation_id(),
            },
            status_code=400,
        )

    redirect_uri = derive_oauth_callback_url(request)
    signed_state = sign_oauth_state(
        {
            "port": port,
            "cli_state": cli_state,
            "redirect_uri": redirect_uri,
            "nonce": secrets.token_hex(8),
            "exp": time.time() + STATE_TTL_SECONDS,
        },
        csecret,
    )

    authorize_params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "scope": OAUTH_READONLY_SCOPE,
            "state": signed_state,
        }
    )
    authorize_url = f"{APS_BASE_URL}/authentication/v2/authorize?{authorize_params}"
    return RedirectResponse(url=authorize_url, status_code=302)


def handle_auth_callback(request: Request) -> HTMLResponse | JSONResponse:
    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        return JSONResponse(
            content={"status": "error", "error": "Server is missing APS credentials."},
            status_code=500,
        )

    oauth_error = request.query_params.get("error")
    if oauth_error:
        desc = request.query_params.get("error_description") or oauth_error
        return HTMLResponse(
            content=f"<html><body><h3>Autodesk authentication failed</h3><p>{html.escape(desc)}</p></body></html>",
            status_code=400,
        )

    code = (request.query_params.get("code") or "").strip()
    state_token = (request.query_params.get("state") or "").strip()
    if not code or not state_token:
        return JSONResponse(
            content={"status": "error", "error": "Missing 'code' or 'state' query parameter."},
            status_code=400,
        )

    try:
        state_data = verify_oauth_state(state_token, csecret)
    except ValueError as exc:
        audit.emit_audit_event("oauth_callback", "rejected", detail=str(exc))
        return JSONResponse(
            content={"status": "error", "error": str(exc), "correlationId": audit.get_correlation_id()},
            status_code=400,
        )

    port = int(state_data["port"])
    if port < 1024 or port > 65535:
        return JSONResponse(content={"status": "error", "error": "Invalid callback port."}, status_code=400)

    cli_state = str(state_data["cli_state"])
    redirect_uri = str(state_data["redirect_uri"])

    b64_auth = base64.b64encode(f"{cid}:{csecret}".encode("utf-8")).decode("ascii")
    form_data = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
        }
    ).encode("utf-8")

    st, token_resp = api_request(
        "POST",
        f"{APS_BASE_URL}/authentication/v2/token",
        data=form_data,
        headers={
            "Authorization": f"Basic {b64_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    if st != 200 or not isinstance(token_resp, dict) or "access_token" not in token_resp:
        audit.emit_audit_event("oauth_callback", "error", detail=f"Token exchange failed ({st})")
        return JSONResponse(
            content={"status": "error", "error": "Failed to exchange Autodesk authorization code."},
            status_code=502,
        )

    try:
        _validate_readonly_token_scopes(token_resp)
    except PermissionError as exc:
        return JSONResponse(content={"status": "error", "error": str(exc)}, status_code=403)

    # Hardcoded strictly to loopback 127.0.0.1:<verified_port>/callback via POST form
    loopback_action = f"http://127.0.0.1:{port}/callback"
    fields = {
        "access_token": str(token_resp["access_token"]),
        "refresh_token": str(token_resp.get("refresh_token") or ""),
        "expires_in": str(token_resp.get("expires_in", 3600)),
        "cli_state": cli_state,
    }
    inputs_html = "\n".join(
        f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}" />'
        for k, v in fields.items()
    )
    page = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>revilay — Autodesk Sign-In</title></head>
<body style="font-family:sans-serif;padding:2rem;" onload="document.getElementById('f').submit()">
  <h3>Completing Autodesk sign-in for revilay...</h3>
  <form id="f" method="POST" action="{loopback_action}">
    {inputs_html}
    <noscript><button type="submit">Continue to revilay</button></noscript>
  </form>
</body>
</html>"""
    return HTMLResponse(content=page, status_code=200)


def handle_auth_refresh(raw_body: bytes) -> JSONResponse:
    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        return JSONResponse(
            content={"status": "error", "error": "Server is missing APS credentials."},
            status_code=500,
        )

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        return JSONResponse(content={"status": "error", "error": "Request body must be valid JSON."}, status_code=400)

    refresh_tok = str((body if isinstance(body, dict) else {}).get("refresh_token") or "").strip()
    if not refresh_tok:
        return JSONResponse(content={"status": "error", "error": "Missing 'refresh_token'."}, status_code=400)

    b64_auth = base64.b64encode(f"{cid}:{csecret}".encode("utf-8")).decode("ascii")
    form_data = urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_tok,
            "scope": OAUTH_READONLY_SCOPE,
        }
    ).encode("utf-8")

    st, token_resp = api_request(
        "POST",
        f"{APS_BASE_URL}/authentication/v2/token",
        data=form_data,
        headers={
            "Authorization": f"Basic {b64_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    if st != 200 or not isinstance(token_resp, dict) or "access_token" not in token_resp:
        return JSONResponse(
            content={"status": "error", "error": "Failed to refresh Autodesk token. Run `revilay login` again."},
            status_code=401,
        )

    try:
        _validate_readonly_token_scopes(token_resp)
    except PermissionError as exc:
        audit.emit_audit_event("oauth_refresh", "denied", detail=str(exc))
        return JSONResponse(content={"status": "error", "error": str(exc)}, status_code=403)

    expires_in = int(token_resp.get("expires_in", 3600))
    return JSONResponse(
        content={
            "status": "ok",
            "access_token": token_resp["access_token"],
            "refresh_token": token_resp.get("refresh_token") or refresh_tok,
            "expires_in": expires_in,
            "expires_at": time.time() + expires_in,
            "scope": token_resp.get("scope", OAUTH_READONLY_SCOPE),
        },
        status_code=200,
    )
