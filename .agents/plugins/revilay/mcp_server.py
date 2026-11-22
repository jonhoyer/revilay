"""
revilay Standalone Thin MCP Server (`revilay-mcp` / `.agents/plugins/revilay/mcp_server.py`).

100% self-contained (Python 3 standard library only — zero external dependencies or local
`APS_CLIENT_ID` / `APS_CLIENT_SECRET` required; upgrades to `FastMCP` automatically if `mcp` is installed).

Can be launched via `uvx --from revilay revilay-mcp` or dropped into any workspace inside
`.agents/plugins/revilay/mcp_server.py`.

Exposes Autodesk Platform Services (APS) Design Automation for Revit 2026 and ACC Webhooks
as Model Context Protocol (MCP) tools:
  1. `run_revit_script`          : Run Python code (including inline scripts) on a Revit model
  2. `list_webhooks`             : List active ACC / BIM 360 webhooks across US & EMEA
  3. `add_revit_sync_webhook`    : Trigger a script on Revit Cloud Model sync (`adsk.c4r` / `model.sync`)
  4. `add_revit_publish_webhook` : Trigger a script on Revit Cloud Model publish (`adsk.c4r` / `model.publish`)
  5. `add_file_version_webhook`  : Trigger a script on ACC folder file upload (`data` / `dm.version.added`)
  6. `remove_webhook`            : Delete a webhook by `hookId`
  7. `remove_all_webhooks`       : Bulk-delete webhooks by model/folder URL, event, or region
  8. `check_auth_status`         : Check Microsoft Entra ID / API key eligibility (`/api/whoami`)
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import traceback
from typing import Any, Dict, List, Optional, Union
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

DEFAULT_REVILAY_URL = "http://localhost:8080/api/run"
DEFAULT_ENTRA_PUBLIC_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
DEFAULT_ENTRA_SCOPE = "https://management.core.windows.net//user_impersonation openid email profile offline_access"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.getcwd()
HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".revilay_entra_token_cache.json")
LEGACY_HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".omniscript_entra_token_cache.json")
LOCAL_TOKEN_CACHE_PATH = os.path.join(WORKSPACE_DIR, ".entra_token_cache.json")
_ENTRA_TOKEN_CACHE: Dict[str, Any] = {"token": None, "expires_at": 0.0}


def _load_dotenv() -> None:
    """Load `.env` from current working directory or parent directories if present."""
    candidates = [
        os.path.join(WORKSPACE_DIR, ".env"),
        os.path.join(SCRIPT_DIR, ".env"),
        os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", "..", ".env")),
    ]
    for env_path in candidates:
        if os.path.isfile(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k and k not in os.environ:
                            os.environ[k] = v
            except OSError:
                pass


def _first_env(*names: str) -> str:
    for name in names:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return ""


def _inspect_jwt_claims(token: str) -> dict:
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


def _load_local_entra_cache() -> Optional[dict]:
    for path in (LOCAL_TOKEN_CACHE_PATH, HOME_TOKEN_CACHE_PATH, LEGACY_HOME_TOKEN_CACHE_PATH):
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if path != HOME_TOKEN_CACHE_PATH and not os.path.isfile(HOME_TOKEN_CACHE_PATH):
                    try:
                        with open(HOME_TOKEN_CACHE_PATH, "w", encoding="utf-8") as hf:
                            json.dump(data, hf, indent=2)
                    except Exception:
                        pass
                return data
            except Exception:
                pass
    return None


def _save_local_entra_cache(token_data: dict) -> None:
    for path in (HOME_TOKEN_CACHE_PATH, LOCAL_TOKEN_CACHE_PATH):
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
) -> dict:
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
) -> dict:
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

    auth_result: Dict[str, Optional[str]] = {"code": None, "error": None}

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

    print("   Opening browser for Microsoft Entra ID sign-in...", file=sys.stderr)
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
    _load_dotenv()
    tenant_id = tenant_id or _first_env("ENTRA_TENANT_ID", "AZURE_TENANT_ID") or None
    client_id = _first_env("ENTRA_CLIENT_ID", "AZURE_CLIENT_ID") or None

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
                refreshed = _refresh_entra_token(
                    refresh_tok, tenant_id=tenant_id, client_id=client_id, scope=scope
                )
                tok = refreshed["access_token"]
                _ENTRA_TOKEN_CACHE["token"] = tok
                _ENTRA_TOKEN_CACHE["expires_at"] = float(refreshed.get("expires_at", now + 3600))
                return tok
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


def _derive_api_base_url(service_url: Optional[str] = None) -> str:
    _load_dotenv()
    raw = service_url or _first_env("REVILAY_BASE_URL", "AZURE_FUNCTION_URL") or DEFAULT_REVILAY_URL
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
) -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}
    parsed = urllib.parse.urlparse(endpoint_url or "")
    is_localhost = parsed.hostname in ("localhost", "127.0.0.1")

    key = (api_key or "").strip() or _first_env("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")
    tok = bearer_token
    if not tok and not key and (
        not is_localhost
        or _first_env("ENTRA_TENANT_ID", "AZURE_TENANT_ID")
        or os.environ.get("ALLOWED_USERS")
    ):
        tok = get_entra_bearer_token(interactive_fallback=True)

    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    if key and "code=" not in endpoint_url:
        headers["x-api-key"] = key

    return headers


def _resolve_script_string(script: str) -> str:
    """Read local `.py` files into an inline string; pass inline code or GitHub/HTTP/OSS URLs as-is."""
    if not script or not isinstance(script, str):
        raise ValueError("`script` must be a non-empty Python code string, local .py file path, or URL.")
    stripped = script.strip()
    if "\n" not in stripped and "\r" not in stripped and not stripped.startswith(("http://", "https://", "urn:")):
        for candidate in (stripped, os.path.join(WORKSPACE_DIR, stripped), os.path.join(SCRIPT_DIR, stripped)):
            try:
                if os.path.isfile(candidate):
                    with open(candidate, "r", encoding="utf-8") as f:
                        return f.read()
            except OSError:
                pass
    return textwrap.dedent(script).strip() + "\n" if ("\n" in stripped or "\r" in stripped) else stripped


def _http_download_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def _call_remote_webhooks_api(
    method: str = "GET",
    payload: Optional[dict] = None,
    query_params: Optional[dict] = None,
    hook_id: Optional[str] = None,
) -> Dict[str, Any]:
    _load_dotenv()
    api_base = _derive_api_base_url()
    url = f"{api_base}/webhooks/{hook_id}" if hook_id else f"{api_base}/webhooks"
    if query_params:
        clean_params = {k: v for k, v in query_params.items() if v is not None}
        if clean_params:
            url = f"{url}?{urllib.parse.urlencode(clean_params)}"

    key = _first_env("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")
    headers = _build_auth_headers(url, api_key=key)

    if isinstance(payload, dict) and isinstance(payload.get("script"), str):
        payload = dict(payload, script=_resolve_script_string(payload["script"]))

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
        raise RuntimeError(
            f"revilay `/api/webhooks` error (HTTP {status_code}): {parsed.get('error', resp_body)}"
        )
    return parsed


@contextlib.contextmanager
def _capture_logs_to_stderr():
    """Redirect `sys.stdout` to `sys.stderr` during tool calls to keep MCP JSON-RPC `stdio` clean."""
    buf = io.StringIO()

    class _TeeStderr(io.TextIOBase):
        def write(self, s: str) -> int:
            buf.write(s)
            sys.stderr.write(s)
            sys.stderr.flush()
            return len(s)

        def flush(self) -> None:
            sys.stderr.flush()

    tee = _TeeStderr()
    with contextlib.redirect_stdout(tee):
        yield buf


# ==============================================================================
# Core MCP Tool Implementations
# ==============================================================================


def run_revit_script(
    script: str,
    model: str,
    extra_files: Optional[Union[List[str], Dict[str, str]]] = None,
    dependencies: Optional[List[str]] = None,
    sync_with_central: bool = False,
    download_result: bool = True,
    output_path: Optional[str] = None,
    cli_args: Optional[List[str]] = None,
    force_cache: bool = False,
    timeout_seconds: int = 900,
) -> Dict[str, Any]:
    """Execute a Python script inside Autodesk Revit 2026 via `revilay`."""
    with _capture_logs_to_stderr() as log_buf:
        try:
            _load_dotenv()
            api_base = _derive_api_base_url()
            run_endpoint = f"{api_base}/run"
            key = _first_env("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")
            gh_token = _first_env("GITHUB_TOKEN", "GH_TOKEN")

            script_payload = _resolve_script_string(script)
            payload: Dict[str, Any] = {
                "script": script_payload,
                "model": model,
                "extra_files": extra_files,
                "dependencies": dependencies,
                "sync_with_central": bool(sync_with_central),
                "download_result": bool(download_result),
                "wait": False,
            }
            if cli_args:
                payload["cli_args"] = list(cli_args)
            if force_cache:
                payload["force_cache"] = True
            if gh_token:
                payload["github_token"] = gh_token

            headers = _build_auth_headers(run_endpoint, api_key=key)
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

            submission = json.loads(resp_body)
            if status_code >= 400 or "workitemId" not in submission:
                return {
                    "status": "error",
                    "httpStatus": status_code,
                    "error": submission.get("error", resp_body),
                }

            workitem_id = submission["workitemId"]
            run_id = submission.get("runId")
            start_time = time.time()
            status_endpoint = (
                f"{api_base}/status/{workitem_id}?"
                f"{urllib.parse.urlencode({'run_id': run_id or '', 'download_result': 'true' if download_result else 'false'})}"
            )

            final_status_data: Dict[str, Any] = {}
            while True:
                time.sleep(5)
                elapsed = int(time.time() - start_time)
                poll_headers = _build_auth_headers(status_endpoint, api_key=key)
                poll_req = urllib.request.Request(status_endpoint, headers=poll_headers, method="GET")
                with urllib.request.urlopen(poll_req, timeout=60) as presp:
                    poll_resp = json.loads(presp.read().decode("utf-8", errors="replace"))

                wi_status = poll_resp.get("workitemStatus") or poll_resp.get("status")
                print(f"   [WorkItem {workitem_id}] status: {wi_status} ({elapsed}s)")

                if wi_status not in ("pending", "inprogress"):
                    final_status_data = poll_resp
                    break

                if timeout_seconds and elapsed >= timeout_seconds:
                    raise TimeoutError(f"WorkItem {workitem_id} timed out after {timeout_seconds}s.")

            download_url = final_status_data.get("resultDownloadUrl")
            local_saved_path = None
            if download_result and output_path and download_url:
                abs_out = os.path.abspath(output_path)
                os.makedirs(os.path.dirname(abs_out), exist_ok=True)
                model_bytes = _http_download_bytes(download_url)
                with open(abs_out, "wb") as mf:
                    mf.write(model_bytes)
                local_saved_path = abs_out

            return {
                "status": final_status_data.get("status", "success"),
                "workitemId": workitem_id,
                "workitemStatus": final_status_data.get("workitemStatus"),
                "stdout": final_status_data.get("stdout", ""),
                "stderr": final_status_data.get("stderr", ""),
                "result": final_status_data.get("result"),
                "warning": final_status_data.get("warning"),
                "error": final_status_data.get("error"),
                "error_type": final_status_data.get("error_type"),
                "traceback": final_status_data.get("traceback"),
                "reportUrl": final_status_data.get("reportUrl"),
                "syncedWithCentral": bool(sync_with_central and final_status_data.get("status") == "success"),
                "resultDownloadUrl": download_url,
                "localOutputPath": local_saved_path,
            }
        except Exception as exc:
            return {
                "status": "error",
                "error_type": type(exc).__name__,
                "error": str(exc),
                "traceback": traceback.format_exc(),
                "logs": log_buf.getvalue(),
            }


def list_webhooks(region: Optional[str] = None) -> Dict[str, Any]:
    """List all active APS / ACC webhooks across US and EMEA regions."""
    with _capture_logs_to_stderr():
        query = {"region": region} if region else None
        return _call_remote_webhooks_api(method="GET", query_params=query)


def add_revit_sync_webhook(
    model_url: str,
    script: str,
    sync_with_central: bool = False,
    download_result: bool = False,
    extra_files: Optional[Union[List[str], Dict[str, str]]] = None,
    dependencies: Optional[List[str]] = None,
    only_on_complete: bool = True,
) -> Dict[str, Any]:
    """Register or update a webhook (`adsk.c4r` / `model.sync`) on Revit Cloud Model sync."""
    with _capture_logs_to_stderr():
        payload = {
            "type": "sync",
            "model_url": model_url,
            "script": script,
            "sync_with_central": bool(sync_with_central),
            "download_result": bool(download_result),
            "extra_files": extra_files,
            "dependencies": dependencies,
            "only_on_complete": bool(only_on_complete),
        }
        return _call_remote_webhooks_api(method="POST", payload=payload)


def add_revit_publish_webhook(
    model_url: str,
    script: str,
    sync_with_central: bool = True,
    download_result: bool = False,
    extra_files: Optional[Union[List[str], Dict[str, str]]] = None,
    dependencies: Optional[List[str]] = None,
    only_on_complete: bool = True,
) -> Dict[str, Any]:
    """Register or update a webhook (`adsk.c4r` / `model.publish`) on Revit Cloud Model publish."""
    with _capture_logs_to_stderr():
        payload = {
            "type": "publish",
            "model_url": model_url,
            "script": script,
            "sync_with_central": bool(sync_with_central),
            "download_result": bool(download_result),
            "extra_files": extra_files,
            "dependencies": dependencies,
            "only_on_complete": bool(only_on_complete),
        }
        return _call_remote_webhooks_api(method="POST", payload=payload)


def add_file_version_webhook(
    folder_or_file_url: str,
    script: str,
    file_extension: Optional[str] = None,
    specific_file_only: bool = False,
    model: Optional[str] = None,
    use_triggered_file_as: str = "extra_file",
    sync_with_central: bool = False,
    download_result: bool = False,
    extra_files: Optional[Union[List[str], Dict[str, str]]] = None,
    dependencies: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Register or update a webhook (`data` / `dm.version.added`) on ACC folder file upload/version."""
    with _capture_logs_to_stderr():
        payload = {
            "type": "file_version",
            "folder_or_file_url": folder_or_file_url,
            "script": script,
            "file_type": file_extension,
            "specific_file_only": bool(specific_file_only),
            "model": model,
            "use_triggered_file_as": use_triggered_file_as,
            "sync_with_central": bool(sync_with_central),
            "download_result": bool(download_result),
            "extra_files": extra_files,
            "dependencies": dependencies,
        }
        return _call_remote_webhooks_api(method="POST", payload=payload)


def remove_webhook(hook_id: str, region: Optional[str] = None) -> Dict[str, Any]:
    """Delete a specific APS / ACC webhook by its `hook_id` UUID."""
    with _capture_logs_to_stderr():
        query = {"region": region} if region else None
        return _call_remote_webhooks_api(method="DELETE", hook_id=hook_id, query_params=query)


def remove_all_webhooks(
    folder_or_file_url: Optional[str] = None,
    event: Optional[str] = None,
    region: Optional[str] = None,
) -> Dict[str, Any]:
    """Bulk-remove active APS / ACC webhooks, optionally filtered by ACC model/folder URL, event, or region."""
    with _capture_logs_to_stderr():
        payload = {
            "all": True,
            "folder_or_url": folder_or_file_url,
            "event": event,
            "region": region,
        }
        return _call_remote_webhooks_api(method="DELETE", payload=payload)


def check_auth_status(pick_account: bool = False) -> Dict[str, Any]:
    """Verify caller authentication & eligibility status against `GET /api/whoami` on `revilay`."""
    with _capture_logs_to_stderr():
        _load_dotenv()
        api_base = _derive_api_base_url()
        whoami_url = f"{api_base}/whoami"
        key = _first_env("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")
        tok = get_entra_bearer_token(interactive_fallback=True, select_account=pick_account) if (pick_account or not key) else None
        headers = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        if key:
            headers["x-api-key"] = key

        req = urllib.request.Request(whoami_url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw)
            except Exception:
                return {"status": "error", "httpStatus": e.code, "error": raw}


# ==============================================================================
# MCP Server Registration (FastMCP with Zero-Dependency Stdio Fallback)
# ==============================================================================

_TOOLS_SPEC = [
    {
        "name": "run_revit_script",
        "fn": run_revit_script,
        "description": (
            "Execute a Python script (raw inline Python code written on the fly, a local .py file path, "
            "or a GitHub URL) inside Autodesk Revit 2026 via revilay + APS Design Automation against an "
            "ACC / BIM 360 Cloud Model URL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {
                    "type": "string",
                    "description": (
                        "Raw inline Python code string (using `doc`, `app`, `files`), "
                        "a local `.py` file path, or a GitHub URL."
                    ),
                },
                "model": {
                    "type": "string",
                    "description": "Target Revit model: full ACC Cloud Model browser URL or OSS URN.",
                },
                "extra_files": {
                    "description": "Optional list of URLs or dict {filename: url} exposed via the `files` dict in Python.",
                },
                "dependencies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pip packages (e.g. ['pandas', 'openpyxl']) for Python 3.12 win_amd64.",
                },
                "sync_with_central": {
                    "type": "boolean",
                    "description": "If True and `model` is a Cloud Model URL, syncs changes directly back to Central in ACC.",
                    "default": False,
                },
                "download_result": {
                    "type": "boolean",
                    "description": "If True, saves `result.rvt` and returns `resultDownloadUrl` / saves to `output_path`.",
                    "default": True,
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional local file path to save the resulting `.rvt` model.",
                },
                "cli_args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional CLI arguments (`sys.argv[1:]`) forwarded into GitHub/package scripts.",
                },
                "force_cache": {
                    "type": "boolean",
                    "description": "If True, forces rebuilding/re-uploading cached scripts and dependency wheels.",
                    "default": False,
                },
            },
            "required": ["script", "model"],
        },
    },
    {
        "name": "list_webhooks",
        "fn": list_webhooks,
        "description": "List all active APS / ACC webhooks across US and EMEA regions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "region": {
                    "type": "string",
                    "description": "Optional region filter ('US' or 'EMEA'). Omit to query both.",
                },
            },
        },
    },
    {
        "name": "add_revit_sync_webhook",
        "fn": add_revit_sync_webhook,
        "description": (
            "Register or update a webhook (`adsk.c4r` / `model.sync`) that triggers when a specific "
            "Revit Cloud Model is synchronized with Central in ACC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_url": {
                    "type": "string",
                    "description": "Full ACC / Autodesk Docs browser URL of the Revit Cloud Model.",
                },
                "script": {
                    "type": "string",
                    "description": "Raw inline Python code written on the fly, local `.py` path, or GitHub URL.",
                },
                "sync_with_central": {
                    "type": "boolean",
                    "description": "Whether the triggered Design Automation job should sync changes back to Central.",
                    "default": False,
                },
                "download_result": {
                    "type": "boolean",
                    "description": "Whether the triggered job should save `result.rvt`.",
                    "default": False,
                },
                "extra_files": {
                    "description": "Optional extra input files for the triggered job.",
                },
                "dependencies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pip packages for the triggered job.",
                },
                "only_on_complete": {
                    "type": "boolean",
                    "description": "Trigger only when `@.state == 'SYNC_COMPLETE'` (default True).",
                    "default": True,
                },
            },
            "required": ["model_url", "script"],
        },
    },
    {
        "name": "add_revit_publish_webhook",
        "fn": add_revit_publish_webhook,
        "description": (
            "Register or update a webhook (`adsk.c4r` / `model.publish`) that triggers when a specific "
            "Revit Cloud Model is published in ACC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_url": {
                    "type": "string",
                    "description": "Full ACC / Autodesk Docs browser URL of the Revit Cloud Model.",
                },
                "script": {
                    "type": "string",
                    "description": "Raw inline Python code written on the fly, local `.py` path, or GitHub URL.",
                },
                "sync_with_central": {
                    "type": "boolean",
                    "description": "Whether the triggered Design Automation job should sync changes back to Central.",
                    "default": True,
                },
                "download_result": {
                    "type": "boolean",
                    "description": "Whether the triggered job should save `result.rvt`.",
                    "default": False,
                },
                "extra_files": {
                    "description": "Optional extra input files for the triggered job.",
                },
                "dependencies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pip packages for the triggered job.",
                },
                "only_on_complete": {
                    "type": "boolean",
                    "description": "Trigger only when `@.state == 'PUBLISH_COMPLETE'` (default True).",
                    "default": True,
                },
            },
            "required": ["model_url", "script"],
        },
    },
    {
        "name": "add_file_version_webhook",
        "fn": add_file_version_webhook,
        "description": (
            "Register or update a webhook (`data` / `dm.version.added`) that triggers when a file "
            "(matching an optional extension like '.ifc', '.xlsx', '.rvt' or a specific file) is "
            "uploaded or versioned in an ACC folder."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_or_file_url": {
                    "type": "string",
                    "description": "Full ACC browser URL of the folder or file.",
                },
                "script": {
                    "type": "string",
                    "description": "Raw inline Python code written on the fly, local `.py` path, or GitHub URL.",
                },
                "file_extension": {
                    "type": "string",
                    "description": "Optional file extension filter (e.g. '.ifc', '.xlsx', '.rvt').",
                },
                "specific_file_only": {
                    "type": "boolean",
                    "description": "If True, triggers only for the specific file in `folder_or_file_url`.",
                    "default": False,
                },
                "model": {
                    "type": "string",
                    "description": "Optional target Revit Cloud Model URL when the triggered file is an extra input.",
                },
                "use_triggered_file_as": {
                    "type": "string",
                    "enum": ["extra_file", "model", "ignore"],
                    "description": "Use the triggered file as 'extra_file' (in `files` dict), 'model' (as input.rvt), or 'ignore'.",
                    "default": "extra_file",
                },
                "sync_with_central": {
                    "type": "boolean",
                    "description": "Whether to sync modifications back to Central.",
                    "default": False,
                },
                "download_result": {
                    "type": "boolean",
                    "description": "Whether to save `result.rvt`.",
                    "default": False,
                },
                "extra_files": {
                    "description": "Optional additional input files.",
                },
                "dependencies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pip packages.",
                },
            },
            "required": ["folder_or_file_url", "script"],
        },
    },
    {
        "name": "remove_webhook",
        "fn": remove_webhook,
        "description": "Delete a specific APS / ACC webhook by its `hook_id` UUID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hook_id": {
                    "type": "string",
                    "description": "The `hookId` UUID of the webhook to delete.",
                },
                "region": {
                    "type": "string",
                    "description": "Optional region hint ('US' or 'EMEA').",
                },
            },
            "required": ["hook_id"],
        },
    },
    {
        "name": "remove_all_webhooks",
        "fn": remove_all_webhooks,
        "description": "Bulk-remove active APS / ACC webhooks, optionally filtered by folder/model URL, event, or region.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_or_file_url": {
                    "type": "string",
                    "description": "Optional ACC model or folder browser URL to remove webhooks only from that folder.",
                },
                "event": {
                    "type": "string",
                    "description": "Optional event filter ('model.sync', 'model.publish', 'dm.version.added').",
                },
                "region": {
                    "type": "string",
                    "description": "Optional region filter ('US' or 'EMEA').",
                },
            },
        },
    },
    {
        "name": "check_auth_status",
        "fn": check_auth_status,
        "description": "Check the current user's authentication and eligibility status against `/api/whoami`.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def handle_stdio_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Process a single MCP JSON-RPC message dict and return the response dict (or None for notifications)."""
    tool_map = {t["name"]: t["fn"] for t in _TOOLS_SPEC}
    msg_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    if method == "initialize":
        protocol_version = params.get("protocolVersion", "2024-11-05")
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "revilay", "version": "0.1.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        tools_list = [
            {
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["inputSchema"],
            }
            for t in _TOOLS_SPEC
        ]
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools_list}}
    if method == "tools/call":
        tool_name = params.get("name")
        tool_args = params.get("arguments") or {}
        fn = tool_map.get(tool_name)
        if not fn:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }
        try:
            result_obj = fn(**tool_args)
            text_out = json.dumps(result_obj, indent=2)
            is_err = isinstance(result_obj, dict) and result_obj.get("status") == "error"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "isError": is_err,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "status": "error",
                                    "error_type": type(exc).__name__,
                                    "error": str(exc),
                                },
                                indent=2,
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _run_fallback_stdio_mcp_server() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = handle_stdio_jsonrpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> None:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0].lower() in ("--whoami", "whoami", "--login"):
        pick = "--pick-account" in raw_argv or "--login" in raw_argv
        print(json.dumps(check_auth_status(pick_account=pick), indent=2))
        return

    if "--stdio-fallback" in raw_argv:
        _run_fallback_stdio_mcp_server()
        return

    try:
        from mcp.server.fastmcp import FastMCP

        mcp = FastMCP("revilay")
        for t in _TOOLS_SPEC:
            mcp.tool(name=t["name"], description=t["description"])(t["fn"])
        mcp.run()
    except ImportError:
        _run_fallback_stdio_mcp_server()


if __name__ == "__main__":
    main()
