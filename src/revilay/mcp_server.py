"""
revilay Standalone Thin MCP Server (`revilay-mcp` / `.agents/plugins/revilay/mcp_server.py`).

100% self-contained (Python 3 standard library only — zero external dependencies or local
`APS_CLIENT_ID` / `APS_CLIENT_SECRET` required; upgrades to `FastMCP` automatically if `mcp` is installed).

Authenticates callers natively with their **Autodesk Account** via `revilay`'s stateless OAuth relay
(`/api/auth/login` -> `/api/auth/refresh`), enforcing ACC Project Administrator permissions per project.
"""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import re
import secrets
import socket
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
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.getcwd()
HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".revilay_aps_token_cache.json")
_APS_TOKEN_CACHE: Dict[str, Any] = {"token": None, "expires_at": 0.0}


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


def _derive_api_base_url(service_url: Optional[str] = None) -> str:
    _load_dotenv()
    raw = service_url or _first_env("REVILAY_BASE_URL", "AZURE_FUNCTION_URL") or DEFAULT_REVILAY_URL
    parsed = urllib.parse.urlparse(raw)
    base_path = re.sub(r"/api/(run|webhooks|webhook|whoami|health|status.*|tasks.*|auth.*)/?$", "/api", parsed.path)
    if not base_path.endswith("/api"):
        prefix = base_path.rstrip("/")
        base_path = f"{prefix}/api" if prefix else "/api"
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


def _load_local_token_cache() -> Optional[dict]:
    if not os.path.isfile(HOME_TOKEN_CACHE_PATH):
        return None
    try:
        with open(HOME_TOKEN_CACHE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _save_local_token_cache(token_data: dict) -> None:
    try:
        with open(HOME_TOKEN_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(token_data, f, indent=2)
        try:
            os.chmod(HOME_TOKEN_CACHE_PATH, 0o600)
        except OSError:
            pass
    except OSError:
        pass


def _refresh_token_via_server(api_base: str, refresh_token: str) -> dict:
    req = urllib.request.Request(
        f"{api_base}/auth/refresh",
        data=json.dumps({"refresh_token": refresh_token}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "expires_at" not in data:
        data["expires_at"] = time.time() + float(data.get("expires_in", 3600))
    _save_local_token_cache(data)
    return data


def _autodesk_browser_login(api_base: str) -> dict:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    cli_state = secrets.token_urlsafe(24)
    result_holder: Dict[str, Any] = {"token_data": None, "error": None}

    class _LoopbackHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _reply_html(self, status_code: int, message: str) -> None:
            body = (
                f"<html><body style='font-family:sans-serif;padding:2rem;'><h3>{message}</h3></body></html>"
            ).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self._reply_html(404, "Not found.")
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(raw)
            if form.get("cli_state", [""])[0] != cli_state:
                result_holder["error"] = "State mismatch in local OAuth callback."
                self._reply_html(400, "Authentication error: state mismatch.")
                return
            access_token = form.get("access_token", [""])[0]
            if not access_token:
                result_holder["error"] = "Missing access_token in callback."
                self._reply_html(400, "Authentication failed.")
                return
            expires_in = float(form.get("expires_in", ["3600"])[0] or 3600)
            result_holder["token_data"] = {
                "access_token": access_token,
                "refresh_token": form.get("refresh_token", [""])[0],
                "expires_in": expires_in,
                "expires_at": time.time() + expires_in,
            }
            self._reply_html(200, "Signed in to revilay with Autodesk! You may close this browser tab.")

    login_url = f"{api_base}/auth/login?{urllib.parse.urlencode({'port': port, 'cli_state': cli_state})}"
    server = HTTPServer(("127.0.0.1", port), _LoopbackHandler)
    server.timeout = 180

    print("   Opening browser for Autodesk sign-in...", file=sys.stderr)
    webbrowser.open(login_url)
    try:
        server.handle_request()
    finally:
        server.server_close()

    if result_holder["error"]:
        raise RuntimeError(f"Autodesk login failed: {result_holder['error']}")
    if not result_holder["token_data"]:
        raise RuntimeError("Autodesk login timed out or was cancelled.")

    token_data = result_holder["token_data"]
    _save_local_token_cache(token_data)
    return token_data


def get_autodesk_bearer_token(
    interactive_fallback: bool = True,
    force_login: bool = False,
) -> Optional[str]:
    _load_dotenv()
    api_base = _derive_api_base_url()

    if force_login:
        token_data = _autodesk_browser_login(api_base)
        tok = token_data["access_token"]
        _APS_TOKEN_CACHE["token"] = tok
        _APS_TOKEN_CACHE["expires_at"] = float(token_data.get("expires_at", time.time() + 3600))
        return tok

    explicit_tok = _first_env("REVILAY_BEARER_TOKEN", "APS_CALLER_TOKEN")
    if explicit_tok:
        return explicit_tok

    now = time.time()
    if _APS_TOKEN_CACHE["token"] and now < float(_APS_TOKEN_CACHE["expires_at"]) - 60:
        return _APS_TOKEN_CACHE["token"]

    disk_cache = _load_local_token_cache()
    if isinstance(disk_cache, dict):
        cached_tok = disk_cache.get("access_token")
        exp_at = float(disk_cache.get("expires_at") or 0)
        if cached_tok and now < exp_at - 60:
            _APS_TOKEN_CACHE["token"] = cached_tok
            _APS_TOKEN_CACHE["expires_at"] = exp_at
            return cached_tok
        refresh_tok = disk_cache.get("refresh_token")
        if refresh_tok:
            try:
                refreshed = _refresh_token_via_server(api_base, str(refresh_tok))
                tok = refreshed["access_token"]
                _APS_TOKEN_CACHE["token"] = tok
                _APS_TOKEN_CACHE["expires_at"] = float(refreshed.get("expires_at", now + 3600))
                return tok
            except Exception:
                pass

    if interactive_fallback:
        token_data = _autodesk_browser_login(api_base)
        tok = token_data["access_token"]
        _APS_TOKEN_CACHE["token"] = tok
        _APS_TOKEN_CACHE["expires_at"] = float(token_data.get("expires_at", now + 3600))
        return tok

    return None


def _build_auth_headers(bearer_token: Optional[str] = None) -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}
    tok = bearer_token or get_autodesk_bearer_token(interactive_fallback=True)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def _resolve_script_string(script: str) -> str:
    if not script or not isinstance(script, str):
        raise ValueError("`script` must be a non-empty Python code string, local .py file path, or HTTPS GitHub URL.")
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

    headers = _build_auth_headers()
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
    """Execute a Python script inside Autodesk Revit 2026 via `revilay` (requires Project Admin on target ACC project)."""
    with _capture_logs_to_stderr() as log_buf:
        try:
            _load_dotenv()
            api_base = _derive_api_base_url()
            run_endpoint = f"{api_base}/run"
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

            headers = _build_auth_headers()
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
                poll_headers = _build_auth_headers()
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
    """List active APS / ACC webhooks on projects where you are a Project Administrator."""
    with _capture_logs_to_stderr():
        query = {"region": region} if region else None
        return _call_remote_webhooks_api(method="GET", query_params=query)


def add_revit_sync_webhook(
    model_url: str,
    script: str,
    pin_commit: bool = False,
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
            "pin_commit": bool(pin_commit),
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
    pin_commit: bool = False,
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
            "pin_commit": bool(pin_commit),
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
    pin_commit: bool = False,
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
            "pin_commit": bool(pin_commit),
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
    """Bulk-remove active APS / ACC webhooks on projects where you are a Project Administrator."""
    with _capture_logs_to_stderr():
        payload = {
            "all": True,
            "folder_or_url": folder_or_file_url,
            "event": event,
            "region": region,
        }
        return _call_remote_webhooks_api(method="DELETE", payload=payload)


def check_auth_status(force_login: bool = False) -> Dict[str, Any]:
    """Verify caller Autodesk authentication status against `GET /api/whoami` on `revilay`."""
    with _capture_logs_to_stderr():
        _load_dotenv()
        api_base = _derive_api_base_url()
        whoami_url = f"{api_base}/whoami"
        tok = get_autodesk_bearer_token(interactive_fallback=True, force_login=force_login)
        headers = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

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

_PIN_COMMIT_PROP = {
    "type": "boolean",
    "description": (
        "GitHub script update mode: False (default) automatically pulls the latest branch version on every trigger; "
        "True resolves and locks the exact 40-char Git commit SHA at webhook creation time."
    ),
    "default": False,
}

_TOOLS_SPEC = [
    {
        "name": "run_revit_script",
        "fn": run_revit_script,
        "description": (
            "Execute a Python script (inline Python code, local .py path, or HTTPS GitHub URL) inside "
            "Autodesk Revit 2026 via revilay against an ACC Cloud Model URL (requires Project Admin on that project)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "script": {"type": "string", "description": "Inline Python code, local `.py` path, or HTTPS GitHub URL."},
                "model": {"type": "string", "description": "Target Revit model: full ACC Cloud Model browser URL."},
                "extra_files": {"description": "Optional list of HTTPS URLs or dict {filename: url}."},
                "dependencies": {"type": "array", "items": {"type": "string"}, "description": "Optional pip packages."},
                "sync_with_central": {"type": "boolean", "default": False},
                "download_result": {"type": "boolean", "default": True},
                "output_path": {"type": "string"},
                "cli_args": {"type": "array", "items": {"type": "string"}},
                "force_cache": {"type": "boolean", "default": False},
            },
            "required": ["script", "model"],
        },
    },
    {
        "name": "list_webhooks",
        "fn": list_webhooks,
        "description": "List active APS / ACC webhooks across US and EMEA on projects where you are a Project Administrator.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "region": {"type": "string", "description": "Optional region filter ('US' or 'EMEA')."},
            },
        },
    },
    {
        "name": "add_revit_sync_webhook",
        "fn": add_revit_sync_webhook,
        "description": (
            "Register or update a webhook (`adsk.c4r` / `model.sync`) on Revit Cloud Model sync "
            "(requires Project Admin on that ACC project)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_url": {"type": "string", "description": "Full ACC browser URL of the Revit Cloud Model."},
                "script": {"type": "string", "description": "Inline Python code, local `.py` path, or HTTPS GitHub URL."},
                "pin_commit": _PIN_COMMIT_PROP,
                "sync_with_central": {"type": "boolean", "default": False},
                "download_result": {"type": "boolean", "default": False},
                "extra_files": {"description": "Optional extra input files."},
                "dependencies": {"type": "array", "items": {"type": "string"}},
                "only_on_complete": {"type": "boolean", "default": True},
            },
            "required": ["model_url", "script"],
        },
    },
    {
        "name": "add_revit_publish_webhook",
        "fn": add_revit_publish_webhook,
        "description": (
            "Register or update a webhook (`adsk.c4r` / `model.publish`) on Revit Cloud Model publish "
            "(requires Project Admin on that ACC project)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "model_url": {"type": "string", "description": "Full ACC browser URL of the Revit Cloud Model."},
                "script": {"type": "string", "description": "Inline Python code, local `.py` path, or HTTPS GitHub URL."},
                "pin_commit": _PIN_COMMIT_PROP,
                "sync_with_central": {"type": "boolean", "default": True},
                "download_result": {"type": "boolean", "default": False},
                "extra_files": {"description": "Optional extra input files."},
                "dependencies": {"type": "array", "items": {"type": "string"}},
                "only_on_complete": {"type": "boolean", "default": True},
            },
            "required": ["model_url", "script"],
        },
    },
    {
        "name": "add_file_version_webhook",
        "fn": add_file_version_webhook,
        "description": (
            "Register or update a webhook (`data` / `dm.version.added`) on ACC folder file upload/version "
            "(requires Project Admin on that ACC project)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_or_file_url": {"type": "string", "description": "Full ACC browser URL of the folder or file."},
                "script": {"type": "string", "description": "Inline Python code, local `.py` path, or HTTPS GitHub URL."},
                "pin_commit": _PIN_COMMIT_PROP,
                "file_extension": {"type": "string", "description": "Optional extension filter (e.g. '.ifc', '.xlsx')."},
                "specific_file_only": {"type": "boolean", "default": False},
                "model": {"type": "string", "description": "Optional target Revit Cloud Model URL."},
                "use_triggered_file_as": {"type": "string", "enum": ["extra_file", "model", "ignore"], "default": "extra_file"},
                "sync_with_central": {"type": "boolean", "default": False},
                "download_result": {"type": "boolean", "default": False},
                "extra_files": {"description": "Optional additional input files."},
                "dependencies": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["folder_or_file_url", "script"],
        },
    },
    {
        "name": "remove_webhook",
        "fn": remove_webhook,
        "description": "Delete a specific APS / ACC webhook by `hook_id` UUID (requires Project Admin on its project).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hook_id": {"type": "string"},
                "region": {"type": "string"},
            },
            "required": ["hook_id"],
        },
    },
    {
        "name": "remove_all_webhooks",
        "fn": remove_all_webhooks,
        "description": "Bulk-remove active APS / ACC webhooks on projects where you are a Project Administrator.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder_or_file_url": {"type": "string"},
                "event": {"type": "string"},
                "region": {"type": "string"},
            },
        },
    },
    {
        "name": "check_auth_status",
        "fn": check_auth_status,
        "description": "Check the current user's Autodesk authentication status against `/api/whoami`.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_stdio_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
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
                "serverInfo": {"name": "revilay", "version": "1.0.0"},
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
                                {"status": "error", "error_type": type(exc).__name__, "error": str(exc)},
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
    if raw_argv and raw_argv[0].lower() in ("--whoami", "whoami", "--login", "login"):
        force_login = "--login" in raw_argv or raw_argv[0].lower() == "login"
        print(json.dumps(check_auth_status(force_login=force_login), indent=2))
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
