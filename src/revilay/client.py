"""
Remote client SDK and CLI (`revilay-client`) to invoke a hosted `revilay` endpoint
(`/api/run`, `/api/status`, `/api/webhooks`, `/api/whoami`) without needing local
`APS_CLIENT_ID` or `APS_CLIENT_SECRET` credentials.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

from revit_da_runner import (
    RemoteRevitError,
    api_request,
    normalize_dependency_list,
    resolve_output_model_path,
    resolve_script,
)

from . import config

DEFAULT_REVILAY_URL = "http://localhost:8080/api/run"
DEFAULT_ENTRA_PUBLIC_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
DEFAULT_ENTRA_SCOPE = "https://management.core.windows.net//user_impersonation openid email profile offline_access"

HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".revilay_entra_token_cache.json")
LEGACY_HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".omniscript_entra_token_cache.json")
_ENTRA_TOKEN_CACHE: dict[str, Any] = {"token": None, "expires_at": 0.0}


def _local_token_cache_path() -> str:
    return os.path.join(os.getcwd(), ".entra_token_cache.json")


def _inspect_jwt_claims(token: str) -> dict[str, Any]:
    if not token or "." not in token:
        return {}
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {}
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return {}


def _load_local_entra_cache() -> Optional[dict[str, Any]]:
    for path in (_local_token_cache_path(), HOME_TOKEN_CACHE_PATH, LEGACY_HOME_TOKEN_CACHE_PATH):
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
    return None


def _save_local_entra_cache(token_data: dict[str, Any]) -> None:
    for path in (HOME_TOKEN_CACHE_PATH, _local_token_cache_path()):
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(token_data, f, indent=2)
        except Exception:
            pass


def _refresh_entra_token(
    refresh_token: str,
    tenant_id: Optional[str] = None,
    client_id: Optional[str] = None,
    scope: Optional[str] = None,
) -> dict[str, Any]:
    authority_tenant = tenant_id or "organizations"
    cid = client_id or DEFAULT_ENTRA_PUBLIC_CLIENT_ID
    target_scope = scope or DEFAULT_ENTRA_SCOPE
    token_url = f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/token"
    form_data = urllib.parse.urlencode(
        {
            "client_id": cid,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "scope": target_scope,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        token_url,
        data=form_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    data["expires_at"] = time.time() + float(data.get("expires_in", 3600))
    _save_local_entra_cache(data)
    return data


def _entra_browser_pkce_login(
    tenant_id: Optional[str] = None,
    client_id: Optional[str] = None,
    scope: Optional[str] = None,
    select_account: bool = False,
) -> dict[str, Any]:
    authority_tenant = tenant_id or "organizations"
    cid = client_id or DEFAULT_ENTRA_PUBLIC_CLIENT_ID
    target_scope = scope or DEFAULT_ENTRA_SCOPE

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("localhost", 0))
        port = s.getsockname()[1]
    redirect_uri = f"http://localhost:{port}"

    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge_str = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    state = secrets.token_urlsafe(16)

    auth_result: dict[str, Optional[str]] = {"code": None, "error": None}

    class _CallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("state", [None])[0] != state:
                auth_result["error"] = "State mismatch in OAuth callback."
            elif "error" in qs:
                auth_result["error"] = qs.get("error_description", qs["error"])[0]
            elif "code" in qs:
                auth_result["code"] = qs["code"][0]

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = "Microsoft Entra ID authentication complete. You may close this browser tab."
            if auth_result["error"]:
                msg = f"Authentication error: {auth_result['error']}"
            self.wfile.write(
                f"<html><body style='font-family:sans-serif;padding:2rem;'><h3>{msg}</h3></body></html>".encode("utf-8")
            )

    params = {
        "client_id": cid,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": target_scope,
        "state": state,
        "code_challenge": code_challenge_str,
        "code_challenge_method": "S256",
    }
    if select_account:
        params["prompt"] = "select_account"

    auth_url = f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/authorize?{urllib.parse.urlencode(params)}"
    server = HTTPServer(("localhost", port), _CallbackHandler)
    server.timeout = 180

    print("   Opening browser for Microsoft Entra ID sign-in...")
    webbrowser.open(auth_url)
    server.handle_request()
    server.server_close()

    if auth_result["error"]:
        raise RuntimeError(f"Microsoft Entra login failed: {auth_result['error']}")
    if not auth_result["code"]:
        raise RuntimeError("Microsoft Entra login timed out or was cancelled.")

    token_url = f"https://login.microsoftonline.com/{authority_tenant}/oauth2/v2.0/token"
    form_data = urllib.parse.urlencode(
        {
            "client_id": cid,
            "grant_type": "authorization_code",
            "code": auth_result["code"],
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
            "scope": target_scope,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        token_url,
        data=form_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        token_data = json.loads(resp.read().decode("utf-8"))

    token_data["expires_at"] = time.time() + float(token_data.get("expires_in", 3600))
    _save_local_entra_cache(token_data)
    return token_data


def get_entra_bearer_token(
    tenant_id: Optional[str] = None,
    scope: Optional[str] = None,
    interactive_fallback: bool = True,
    select_account: bool = False,
) -> Optional[str]:
    """Acquire a Microsoft Entra ID Bearer token for authenticating with `revilay`."""
    config.load_env()
    tenant_id = tenant_id or config.get_entra_tenant_id()
    client_id = config.get_entra_client_id()

    if select_account:
        _ENTRA_TOKEN_CACHE["token"] = None
        token_data = _entra_browser_pkce_login(
            tenant_id=tenant_id, client_id=client_id, scope=scope, select_account=True
        )
        tok = token_data["access_token"]
        _ENTRA_TOKEN_CACHE["token"] = tok
        _ENTRA_TOKEN_CACHE["expires_at"] = float(token_data.get("expires_at", time.time() + 3600))
        return tok

    explicit_tok = os.environ.get("ENTRA_BEARER_TOKEN", "").strip()
    if explicit_tok:
        return explicit_tok

    now = time.time()
    if _ENTRA_TOKEN_CACHE["token"] and now < float(_ENTRA_TOKEN_CACHE["expires_at"]) - 60:
        return _ENTRA_TOKEN_CACHE["token"]

    disk_cache = _load_local_entra_cache()
    if isinstance(disk_cache, dict):
        cached_tok = disk_cache.get("access_token")
        exp_at = float(disk_cache.get("expires_at") or 0)
        if cached_tok and now < exp_at - 60:
            claims = _inspect_jwt_claims(cached_tok)
            if not tenant_id or (claims.get("tid", "").lower() == tenant_id.lower()):
                _ENTRA_TOKEN_CACHE["token"] = cached_tok
                _ENTRA_TOKEN_CACHE["expires_at"] = exp_at
                return cached_tok
        refresh_tok = disk_cache.get("refresh_token")
        if refresh_tok:
            try:
                refreshed = _refresh_entra_token(refresh_tok, tenant_id=tenant_id, client_id=client_id, scope=scope)
                tok = refreshed["access_token"]
                _ENTRA_TOKEN_CACHE["token"] = tok
                _ENTRA_TOKEN_CACHE["expires_at"] = float(refreshed.get("expires_at", now + 3600))
                return tok
            except Exception:
                pass

    target_scope = scope or (f"api://{client_id}/.default" if client_id else "https://graph.microsoft.com/.default")

    try:
        from azure.identity import DefaultAzureCredential  # type: ignore[import-not-found]

        cred_kwargs = {} if not tenant_id else {"additionally_allowed_tenants": ["*"]}
        cred = DefaultAzureCredential(**cred_kwargs)
        tok_obj = cred.get_token(target_scope, tenant_id=tenant_id)
        _ENTRA_TOKEN_CACHE["token"] = tok_obj.token
        _ENTRA_TOKEN_CACHE["expires_at"] = float(tok_obj.expires_on)
        return tok_obj.token
    except Exception:
        pass

    az_bin = shutil.which("az") or shutil.which("az.cmd")
    if az_bin:
        resource = f"api://{client_id}" if client_id else "https://graph.microsoft.com"
        cmd = [az_bin, "account", "get-access-token", "--resource", resource, "--output", "json"]
        if tenant_id:
            cmd.extend(["--tenant", tenant_id])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                token = data.get("accessToken")
                if token:
                    _ENTRA_TOKEN_CACHE["token"] = token
                    _ENTRA_TOKEN_CACHE["expires_at"] = now + 1800
                    return token
        except Exception:
            pass

    if interactive_fallback:
        token_data = _entra_browser_pkce_login(
            tenant_id=tenant_id, client_id=client_id, scope=scope, select_account=False
        )
        tok = token_data["access_token"]
        _ENTRA_TOKEN_CACHE["token"] = tok
        _ENTRA_TOKEN_CACHE["expires_at"] = float(token_data.get("expires_at", now + 3600))
        return tok

    return None


def derive_api_base_url(service_url: Optional[str] = None) -> str:
    """Derive the base `/api` URL (e.g. `https://revilay.example.com/api`) from `REVILAY_BASE_URL`."""
    config.load_env()
    raw = (service_url or "").strip() or config.get_base_url() or DEFAULT_REVILAY_URL
    parsed = urllib.parse.urlparse(raw)
    base_path = re.sub(r"/api/(run|webhooks|webhook|whoami|health|status.*|tasks.*)/?$", "/api", parsed.path)
    if not base_path.endswith("/api"):
        prefix = base_path.rstrip("/")
        base_path = f"{prefix}/api" if prefix else "/api"
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


def _build_auth_headers(
    endpoint_url: str,
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    parsed = urllib.parse.urlparse(endpoint_url or "")
    is_localhost = parsed.hostname in ("localhost", "127.0.0.1")

    key = (api_key or "").strip() or config.get_api_key()
    tok = bearer_token
    if not tok and not key and (
        not is_localhost or config.get_entra_tenant_id() or config.get_allowed_users()
    ):
        tok = get_entra_bearer_token(interactive_fallback=True)

    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    if key and "code=" not in endpoint_url:
        headers["x-api-key"] = key

    return headers


def call_revilay(
    script: str,
    model: Any,
    extra_files: Any = None,
    dependencies: Any = None,
    sync_with_central: bool = False,
    download_result: bool = True,
    output_path: Optional[str] = None,
    service_url: Optional[str] = None,
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
    github_token: Optional[str] = None,
    cli_args: Optional[list[str]] = None,
    force_cache: bool = False,
    timeout_seconds: int = 900,
    return_full_response: bool = False,
) -> Any:
    """Invoke a hosted `revilay` endpoint (`POST /api/run`) asynchronously and poll `/api/status/{id}`."""
    config.load_env()
    if not model:
        raise ValueError("A target 'model' (ACC Cloud Model URL, GUID dict, OSS URN, or local .rvt path) is required.")

    api_base = derive_api_base_url(service_url)
    run_endpoint = f"{api_base}/run"
    key = api_key or config.get_api_key()
    gh_token = config.get_github_token(github_token)

    script_bytes, script_label, detected_deps = resolve_script(
        script,
        return_deps=True,
        github_token=gh_token,
        cli_args=cli_args,
        force_cache=force_cache,
    )
    script_code_str = script_bytes.decode("utf-8")
    all_deps = normalize_dependency_list(
        detected_deps + (normalize_dependency_list(dependencies) if dependencies else [])
    )

    payload: dict[str, Any] = {
        "script": script_code_str,
        "model": model,
        "extra_files": extra_files,
        "dependencies": all_deps if all_deps else None,
        "sync_with_central": bool(sync_with_central),
        "download_result": bool(download_result),
        "wait": False,
    }
    if force_cache:
        payload["force_cache"] = True
    if gh_token:
        payload["github_token"] = gh_token

    print(f"1. Calling revilay: {run_endpoint}")
    print(f"   Sending {script_label} ({len(script_bytes)} bytes) as inline string payload...")

    headers = _build_auth_headers(run_endpoint, api_key=key, bearer_token=bearer_token)
    req = urllib.request.Request(
        run_endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            status_code = resp.status
            resp_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status_code = e.code
        resp_body = e.read().decode("utf-8", errors="replace")

    try:
        submission = json.loads(resp_body)
    except Exception:
        raise RuntimeError(f"revilay returned HTTP {status_code}: {resp_body}")

    if status_code >= 400 or "workitemId" not in submission:
        raise RuntimeError(f"revilay error (HTTP {status_code}): {submission.get('error', resp_body)}")

    workitem_id = submission["workitemId"]
    run_id = submission.get("runId")
    print(f"2. revilay submitted WorkItem! ID: {workitem_id} (runId={run_id}) (Press Ctrl+C to stop polling)")

    start_time = time.time()
    status_endpoint = (
        f"{api_base}/status/{workitem_id}?"
        f"{urllib.parse.urlencode({'run_id': run_id or '', 'download_result': 'true' if download_result else 'false'})}"
    )
    final_status_data: dict[str, Any] = {}
    report_output_path = os.path.join(os.getcwd(), "workitem_report.txt")
    results_json_path = os.path.join(os.getcwd(), "results.json")

    try:
        while True:
            time.sleep(5)
            elapsed = int(time.time() - start_time)
            poll_headers = _build_auth_headers(status_endpoint, api_key=key, bearer_token=bearer_token)
            poll_req = urllib.request.Request(status_endpoint, headers=poll_headers, method="GET")
            try:
                with urllib.request.urlopen(poll_req, timeout=60) as presp:
                    poll_status = presp.status
                    poll_resp = json.loads(presp.read().decode("utf-8", errors="replace"))
            except urllib.error.HTTPError as e:
                poll_status = e.code
                poll_resp = e.read().decode("utf-8", errors="replace")

            if poll_status != 200 or not isinstance(poll_resp, dict):
                raise RuntimeError(f"Failed to poll WorkItem status ({poll_status}): {poll_resp}")

            wi_status = poll_resp.get("workitemStatus") or poll_resp.get("status")
            queue_pos = poll_resp.get("approximateQueuePosition")
            queue_info = f", queue position: {queue_pos}" if queue_pos is not None and wi_status == "pending" else ""
            print(f"   [WorkItem {workitem_id}] status: {wi_status} ({elapsed}s{queue_info})")

            if wi_status not in ("pending", "inprogress"):
                final_status_data = poll_resp
                report_url = poll_resp.get("reportUrl")
                if report_url:
                    print(f"   Downloading execution report from: {report_url}")
                    _, report_bytes = api_request("GET", report_url)
                    if report_bytes:
                        report_text = (
                            report_bytes.decode("utf-8", errors="replace")
                            if isinstance(report_bytes, bytes)
                            else json.dumps(report_bytes, indent=2)
                        )
                        with open(report_output_path, "w", encoding="utf-8") as rf:
                            rf.write(report_text)
                        print(f"   Saved full report to: {report_output_path}")

                if wi_status != "success":
                    raise RuntimeError(
                        f"WorkItem {workitem_id} ended with status '{wi_status}'. Check {report_output_path} for details."
                    )
                break

            if timeout_seconds and elapsed >= timeout_seconds:
                raise TimeoutError(f"WorkItem {workitem_id} timed out after {timeout_seconds}s.")
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)

    with open(results_json_path, "w", encoding="utf-8") as rf:
        json.dump(final_status_data, rf, indent=2)

    if final_status_data.get("stdout"):
        print("\n--- Python stdout ---")
        sys.stdout.write(final_status_data["stdout"])
        if not final_status_data["stdout"].endswith("\n"):
            print()
        print("---------------------")

    if final_status_data.get("stderr"):
        print("\n--- Python stderr ---", file=sys.stderr)
        sys.stderr.write(final_status_data["stderr"])
        if not final_status_data["stderr"].endswith("\n"):
            print(file=sys.stderr)
        print("---------------------", file=sys.stderr)

    if final_status_data.get("warning"):
        print(f"\nWARNING: {final_status_data['warning']}", file=sys.stderr)

    if final_status_data.get("status") == "error":
        raise RemoteRevitError(
            final_status_data.get("error", "Unknown remote error"),
            final_status_data.get("error_type", "Exception"),
            final_status_data.get("traceback", ""),
        )

    download_url = final_status_data.get("resultDownloadUrl")
    resolved_output_path = resolve_output_model_path(output_path) if download_result else None
    if resolved_output_path and download_url:
        parent_dir = os.path.dirname(resolved_output_path)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        print(f"4. Downloading modified Revit model to '{resolved_output_path}'...")
        _, model_bytes = api_request("GET", download_url)
        if isinstance(model_bytes, (bytes, bytearray)):
            with open(resolved_output_path, "wb") as mf:
                mf.write(model_bytes)

    if sync_with_central:
        print("   Changes were synchronized directly back to the central Cloud Model in ACC/Docs.")

    print("\nDone! End-to-end revilay pipeline succeeded.")
    if return_full_response:
        if resolved_output_path and download_url:
            final_status_data["localOutputPath"] = resolved_output_path
        final_status_data["syncedWithCentral"] = bool(sync_with_central)
        return final_status_data
    return final_status_data.get("result")


def call_revilay_webhooks(
    method: str = "GET",
    payload: Optional[dict[str, Any]] = None,
    query_params: Optional[dict[str, Any]] = None,
    hook_id: Optional[str] = None,
    service_url: Optional[str] = None,
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
) -> dict[str, Any]:
    """Invoke `/api/webhooks` on `revilay` to list, register, or remove APS webhooks remotely."""
    config.load_env()
    api_base = derive_api_base_url(service_url)
    url = f"{api_base}/webhooks/{hook_id}" if hook_id else f"{api_base}/webhooks"
    if query_params:
        clean_params = {k: v for k, v in query_params.items() if v is not None}
        if clean_params:
            url = f"{url}?{urllib.parse.urlencode(clean_params)}"

    key = api_key or config.get_api_key()
    headers = _build_auth_headers(url, api_key=key, bearer_token=bearer_token)

    if isinstance(payload, dict) and isinstance(payload.get("script"), str):
        raw_script = payload["script"].strip()
        if (
            "\n" not in raw_script
            and "\r" not in raw_script
            and not raw_script.startswith(("http://", "https://", "urn:"))
        ):
            for candidate in (raw_script, os.path.join(os.getcwd(), raw_script)):
                try:
                    if os.path.isfile(candidate):
                        with open(candidate, "r", encoding="utf-8") as sf:
                            payload = dict(payload, script=sf.read())
                        break
                except OSError:
                    pass

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            status_code = resp.status
            resp_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status_code = e.code
        resp_body = e.read().decode("utf-8", errors="replace")

    try:
        parsed = json.loads(resp_body)
    except Exception:
        raise RuntimeError(f"revilay `/api/webhooks` returned HTTP {status_code}: {resp_body}")

    if status_code >= 400 and parsed.get("status") != "not_found":
        raise RuntimeError(f"revilay `/api/webhooks` error (HTTP {status_code}): {parsed.get('error', resp_body)}")

    return parsed


def test_connection(
    service_url: Optional[str] = None,
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
    pick_account: bool = False,
    send_no_token: bool = False,
) -> bool:
    """Test Door 1 authentication and eligibility against `GET /api/whoami` on `revilay`."""
    config.load_env()
    api_base = derive_api_base_url(service_url)
    whoami_url = f"{api_base}/whoami"

    print("=== Testing revilay Authentication & Eligibility ===")
    print(f"Target Endpoint : {whoami_url}")

    if send_no_token:
        print("Local Token     : (Deliberately invalid to test rejection)")
        headers = {"Content-Type": "application/json", "Authorization": "Bearer invalid_test_token"}
    else:
        key = (api_key or "").strip() or config.get_api_key()
        tok = bearer_token
        if not tok and (pick_account or not key):
            tok = get_entra_bearer_token(interactive_fallback=True, select_account=pick_account)

        if tok:
            claims = _inspect_jwt_claims(tok)
            id_claims: dict[str, Any] = {}
            disk_cache = _load_local_entra_cache()
            if isinstance(disk_cache, dict) and disk_cache.get("id_token"):
                id_claims = _inspect_jwt_claims(disk_cache["id_token"])
            local_user = (
                claims.get("email")
                or claims.get("upn")
                or claims.get("preferred_username")
                or claims.get("unique_name")
                or id_claims.get("email")
                or id_claims.get("preferred_username")
                or id_claims.get("upn")
                or "(unknown)"
            )
            if isinstance(local_user, str) and "#" in local_user:
                local_user = local_user.split("#", 1)[1]
            local_tid = claims.get("tid") or id_claims.get("tid") or "(unknown)"
            print(f"Local Account   : {local_user}")
            print(f"Local Tenant ID : {local_tid}")
        elif key:
            print("Auth Method     : Static API Key (x-api-key)")
        else:
            print("Local Account   : (No Entra token or API key found locally)")

        headers = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        if key:
            headers["x-api-key"] = key

    req = urllib.request.Request(whoami_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status_code = resp.status
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        status_code = e.code
        raw_err = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw_err)
        except Exception:
            body = {"status": "error", "error": raw_err}

    print(f"Server Response : HTTP {status_code}")
    print(json.dumps(body, indent=2))
    return status_code == 200 and body.get("eligible") is True


# Backwards-compatible aliases for legacy scripts
call_azure_function = call_revilay
call_azure_webhooks_api = call_revilay_webhooks


def cli_main(argv: Optional[list[str]] = None) -> None:
    """Entrypoint for `revilay-client` (and `revilay run`)."""
    config.load_env()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    script_cli_args: list[str] = []
    if "--" in raw_argv:
        sep_idx = raw_argv.index("--")
        script_cli_args = raw_argv[sep_idx + 1 :]
        raw_argv = raw_argv[:sep_idx]

    if raw_argv and raw_argv[0].lower() in ("whoami", "test-auth"):
        raw_argv[0] = "--whoami"

    parser = argparse.ArgumentParser(
        prog="revilay-client",
        description="Invoke a hosted revilay endpoint (/api/run, /api/whoami) via Entra ID SSO or API key.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  revilay-client --whoami
  revilay-client --whoami --pick-account
  revilay-client -s "https://github.com/owner/repo" -m "https://acc.autodesk.eu/docs/files/projects/..." --sync -- --level "Level 1"
  revilay-client -s my_script.py -m "https://acc.autodesk.eu/docs/files/projects/..." --download -o result.rvt""",
    )
    parser.add_argument("-s", "--script", help="Path to local .py file/folder, GitHub URL, or inline Python code.")
    parser.add_argument("-m", "--model", help="Target ACC Cloud Model URL, OSS URN, or local .rvt file path.")
    parser.add_argument("-e", "--extra-files", nargs="+", help="Optional extra input files (URLs, paths, or name=url).")
    parser.add_argument("-d", "--deps", "--dependencies", dest="dependencies", nargs="+", help="Optional pip packages.")
    parser.add_argument(
        "--sync",
        "--sync-with-central",
        dest="sync_with_central",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Synchronize changes back to Central in ACC (default: False).",
    )
    parser.add_argument(
        "--download",
        "--download-result",
        dest="download_result",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Download modified .rvt model locally (defaults to True when --no-sync, False when --sync).",
    )
    parser.add_argument("-o", "--output", default=None, help="Local destination path for downloaded .rvt model.")
    parser.add_argument(
        "-u",
        "--url",
        "--service-url",
        dest="service_url",
        default=config.get_base_url() or DEFAULT_REVILAY_URL,
        help="revilay base/endpoint URL (defaults to REVILAY_BASE_URL).",
    )
    parser.add_argument("--api-key", default=None, help="Optional static API key (`x-api-key`).")
    parser.add_argument("--no-cache", "--force-deps", dest="force_cache", action="store_true", help="Force cache refresh.")
    parser.add_argument("--whoami", "--test-auth", dest="whoami", action="store_true", help="Test GET /api/whoami.")
    parser.add_argument("--pick-account", "--login", dest="pick_account", action="store_true", help="Force Entra account picker.")
    parser.add_argument("--no-token", "--fail", dest="no_token", action="store_true", help="Send invalid token to test rejection.")

    args = parser.parse_args(raw_argv)

    if args.whoami:
        ok = test_connection(
            service_url=args.service_url,
            api_key=args.api_key,
            pick_account=args.pick_account,
            send_no_token=args.no_token,
        )
        sys.exit(0 if ok else 1)

    if not args.script or not args.model:
        parser.error("Both --script (-s) and --model (-m) are required (or pass --whoami to test authentication).")

    parsed_extra = None
    if args.extra_files:
        parsed_extra = []
        for item in args.extra_files:
            if "=" in item and not item.startswith(("http://", "https://", "urn:")):
                k, v = item.split("=", 1)
                parsed_extra.append({k.strip(): v.strip()})
            else:
                parsed_extra.append(item)

    download_flag = (not args.sync_with_central) if args.download_result is None else args.download_result
    tok = get_entra_bearer_token(interactive_fallback=True, select_account=args.pick_account) if args.pick_account else None

    call_revilay(
        script=args.script,
        model=args.model,
        extra_files=parsed_extra,
        dependencies=args.dependencies,
        sync_with_central=args.sync_with_central,
        download_result=download_flag,
        output_path=args.output,
        service_url=args.service_url,
        api_key=args.api_key,
        bearer_token=tok,
        cli_args=script_cli_args or None,
        force_cache=args.force_cache,
    )


if __name__ == "__main__":
    cli_main()
