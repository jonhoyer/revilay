"""
Remote client SDK and CLI (`revilay-client`) to invoke a hosted `revilay` endpoint
(`/api/run`, `/api/status`, `/api/webhooks`, `/api/whoami`) using Autodesk 3-Legged OAuth
via the server's stateless OAuth relay (`/api/auth/login` -> `/api/auth/refresh`).

Project Admins using this client never need `APS_CLIENT_ID` or `APS_CLIENT_SECRET` locally.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import secrets
import socket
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
HOME_TOKEN_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".revilay_aps_token_cache.json")
_APS_CALLER_TOKEN_CACHE: dict[str, Any] = {"token": None, "expires_at": 0.0}


def derive_api_base_url(service_url: Optional[str] = None) -> str:
    """Derive the base `/api` URL (e.g. `https://revilay.example.com/api`) from `REVILAY_BASE_URL`."""
    config.load_env()
    raw = (service_url or "").strip() or config.get_base_url() or DEFAULT_REVILAY_URL
    parsed = urllib.parse.urlparse(raw)
    base_path = re.sub(r"/api/(run|webhooks|webhook|whoami|health|status.*|tasks.*|auth.*)/?$", "/api", parsed.path)
    if not base_path.endswith("/api"):
        prefix = base_path.rstrip("/")
        base_path = f"{prefix}/api" if prefix else "/api"
    return f"{parsed.scheme}://{parsed.netloc}{base_path}"


def _load_caller_token_cache() -> Optional[dict[str, Any]]:
    if not os.path.isfile(HOME_TOKEN_CACHE_PATH):
        return None
    try:
        with open(HOME_TOKEN_CACHE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _save_caller_token_cache(token_data: dict[str, Any]) -> None:
    try:
        with open(HOME_TOKEN_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(token_data, f, indent=2)
        try:
            os.chmod(HOME_TOKEN_CACHE_PATH, 0o600)
        except OSError:
            pass
    except OSError:
        pass


def _refresh_caller_token_via_server(api_base: str, refresh_token: str) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{api_base}/auth/refresh",
        data=json.dumps({"refresh_token": refresh_token}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    data["api_base"] = api_base
    if "expires_at" not in data:
        data["expires_at"] = time.time() + float(data.get("expires_in", 3600))
    _save_caller_token_cache(data)
    return data


def autodesk_browser_login(service_url: Optional[str] = None) -> dict[str, Any]:
    """Perform Autodesk 3-Legged OAuth sign-in via `GET {api_base}/auth/login` with loopback handoff."""
    api_base = derive_api_base_url(service_url)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    cli_state = secrets.token_urlsafe(24)
    result_holder: dict[str, Any] = {"token_data": None, "error": None}

    class _LoopbackCallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _finish_html(self, status_code: int, message: str) -> None:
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
                self._finish_html(404, "Not found.")
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(raw)
            if form.get("cli_state", [""])[0] != cli_state:
                result_holder["error"] = "State mismatch in local OAuth callback."
                self._finish_html(400, "Authentication error: state mismatch.")
                return
            access_token = form.get("access_token", [""])[0]
            if not access_token:
                result_holder["error"] = "Missing access_token in callback."
                self._finish_html(400, "Authentication failed: missing access token.")
                return
            expires_in = float(form.get("expires_in", ["3600"])[0] or 3600)
            result_holder["token_data"] = {
                "access_token": access_token,
                "refresh_token": form.get("refresh_token", [""])[0],
                "expires_in": expires_in,
                "expires_at": time.time() + expires_in,
                "api_base": api_base,
            }
            self._finish_html(200, "Signed in to revilay with Autodesk! You may close this browser tab.")

    login_url = f"{api_base}/auth/login?{urllib.parse.urlencode({'port': port, 'cli_state': cli_state})}"
    server = HTTPServer(("127.0.0.1", port), _LoopbackCallbackHandler)
    server.timeout = 180

    print(f"   Opening browser for Autodesk sign-in via {api_base}/auth/login ...")
    webbrowser.open(login_url)
    try:
        server.handle_request()
    finally:
        server.server_close()

    if result_holder["error"]:
        raise RuntimeError(f"Autodesk sign-in failed: {result_holder['error']}")
    if not result_holder["token_data"]:
        raise RuntimeError("Autodesk sign-in timed out or was cancelled.")

    token_data = result_holder["token_data"]
    _save_caller_token_cache(token_data)
    _APS_CALLER_TOKEN_CACHE["token"] = token_data["access_token"]
    _APS_CALLER_TOKEN_CACHE["expires_at"] = float(token_data["expires_at"])
    return token_data


def get_autodesk_bearer_token(
    service_url: Optional[str] = None,
    *,
    interactive_fallback: bool = True,
    force_login: bool = False,
) -> Optional[str]:
    """Acquire a caller Autodesk 3-Legged OAuth Bearer token for `revilay`."""
    config.load_env()
    api_base = derive_api_base_url(service_url)

    if force_login:
        token_data = autodesk_browser_login(service_url=service_url)
        return str(token_data["access_token"])

    explicit_tok = (
        os.environ.get("REVILAY_BEARER_TOKEN", "").strip()
        or os.environ.get("APS_CALLER_TOKEN", "").strip()
    )
    if explicit_tok:
        return explicit_tok

    now = time.time()
    if _APS_CALLER_TOKEN_CACHE["token"] and now < float(_APS_CALLER_TOKEN_CACHE["expires_at"]) - 60:
        return str(_APS_CALLER_TOKEN_CACHE["token"])

    disk_cache = _load_caller_token_cache()
    if isinstance(disk_cache, dict):
        cached_tok = disk_cache.get("access_token")
        exp_at = float(disk_cache.get("expires_at") or 0)
        if cached_tok and now < exp_at - 60:
            _APS_CALLER_TOKEN_CACHE["token"] = cached_tok
            _APS_CALLER_TOKEN_CACHE["expires_at"] = exp_at
            return str(cached_tok)

        refresh_tok = disk_cache.get("refresh_token")
        if refresh_tok:
            try:
                refreshed = _refresh_caller_token_via_server(api_base, str(refresh_tok))
                tok = str(refreshed["access_token"])
                _APS_CALLER_TOKEN_CACHE["token"] = tok
                _APS_CALLER_TOKEN_CACHE["expires_at"] = float(refreshed.get("expires_at", now + 3600))
                return tok
            except Exception:
                pass

    if interactive_fallback:
        token_data = autodesk_browser_login(service_url=service_url)
        return str(token_data["access_token"])

    return None


def _build_auth_headers(
    endpoint_url: str,
    *,
    service_url: Optional[str] = None,
    api_key: Optional[str] = None,
    bearer_token: Optional[str] = None,
    use_bearer: bool = True,
) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    tok = bearer_token
    if not tok and use_bearer:
        tok = get_autodesk_bearer_token(service_url=service_url or endpoint_url, interactive_fallback=True)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    key = (api_key or "").strip()
    if key:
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
    bearer_token: Optional[str] = None,
    github_token: Optional[str] = None,
    cli_args: Optional[list[str]] = None,
    force_cache: bool = False,
    timeout_seconds: int = 900,
    return_full_response: bool = False,
) -> Any:
    """Invoke `POST /api/run` on `revilay` asynchronously and poll `/api/status/{id}`."""
    config.load_env()
    if not model:
        raise ValueError("A target 'model' (ACC Cloud Model URL or GUID dict) is required.")

    api_base = derive_api_base_url(service_url)
    run_endpoint = f"{api_base}/run"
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
    print(f"   Sending {script_label} ({len(script_bytes)} bytes)...")

    headers = _build_auth_headers(run_endpoint, service_url=service_url, bearer_token=bearer_token)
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
            poll_headers = _build_auth_headers(status_endpoint, service_url=service_url, bearer_token=bearer_token)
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
                    _, report_bytes = api_request("GET", report_url)
                    if report_bytes:
                        report_text = (
                            report_bytes.decode("utf-8", errors="replace")
                            if isinstance(report_bytes, bytes)
                            else json.dumps(report_bytes, indent=2)
                        )
                        with open(report_output_path, "w", encoding="utf-8") as rf:
                            rf.write(report_text)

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
        _, model_bytes = api_request("GET", download_url)
        if isinstance(model_bytes, (bytes, bytearray)):
            with open(resolved_output_path, "wb") as mf:
                mf.write(model_bytes)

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
    bearer_token: Optional[str] = None,
) -> dict[str, Any]:
    """Invoke `/api/webhooks` on `revilay` using the caller's Autodesk 3LO Bearer token."""
    config.load_env()
    api_base = derive_api_base_url(service_url)
    url = f"{api_base}/webhooks/{hook_id}" if hook_id else f"{api_base}/webhooks"
    if query_params:
        clean_params = {k: v for k, v in query_params.items() if v is not None}
        if clean_params:
            url = f"{url}?{urllib.parse.urlencode(clean_params)}"

    headers = _build_auth_headers(url, service_url=service_url, bearer_token=bearer_token)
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
    bearer_token: Optional[str] = None,
    force_login: bool = False,
    send_no_token: bool = False,
) -> bool:
    """Test Door 1 Autodesk authentication against `GET /api/whoami`."""
    config.load_env()
    api_base = derive_api_base_url(service_url)
    whoami_url = f"{api_base}/whoami"

    print("=== Testing revilay Autodesk Authentication ===")
    print(f"Target Endpoint : {whoami_url}")

    if send_no_token:
        headers = {"Content-Type": "application/json", "Authorization": "Bearer invalid_test_token"}
    else:
        tok = bearer_token or get_autodesk_bearer_token(
            service_url=service_url, interactive_fallback=True, force_login=force_login
        )
        headers = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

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


call_azure_function = call_revilay
call_azure_webhooks_api = call_revilay_webhooks


def cli_main(argv: Optional[list[str]] = None) -> None:
    """Entrypoint for `revilay-client` (and `revilay run` / `revilay login`)."""
    config.load_env()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    script_cli_args: list[str] = []
    if "--" in raw_argv:
        sep_idx = raw_argv.index("--")
        script_cli_args = raw_argv[sep_idx + 1 :]
        raw_argv = raw_argv[:sep_idx]

    if raw_argv and raw_argv[0].lower() in ("whoami", "test-auth"):
        raw_argv[0] = "--whoami"
    elif raw_argv and raw_argv[0].lower() == "login":
        raw_argv[0] = "--login"

    parser = argparse.ArgumentParser(
        prog="revilay-client",
        description="Invoke a hosted revilay endpoint (/api/run, /api/whoami) via Autodesk 3-Legged OAuth.",
    )
    parser.add_argument("-s", "--script", help="Path to local .py file/folder, HTTPS GitHub URL, or inline Python code.")
    parser.add_argument("-m", "--model", help="Target ACC Cloud Model URL or GUID dict.")
    parser.add_argument("-e", "--extra-files", nargs="+", help="Optional extra input files.")
    parser.add_argument("-d", "--deps", "--dependencies", dest="dependencies", nargs="+", help="Optional pip packages.")
    parser.add_argument("--sync", "--sync-with-central", dest="sync_with_central", action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument("--download", "--download-result", dest="download_result", action=argparse.BooleanOptionalAction, default=None)
    parser.add_argument("-o", "--output", default=None, help="Local destination path for downloaded .rvt model.")
    parser.add_argument("-u", "--url", "--service-url", dest="service_url", default=config.get_base_url() or DEFAULT_REVILAY_URL)
    parser.add_argument("--no-cache", "--force-deps", dest="force_cache", action="store_true")
    parser.add_argument("--whoami", "--test-auth", dest="whoami", action="store_true", help="Test GET /api/whoami.")
    parser.add_argument("--login", dest="login", action="store_true", help="Sign in with Autodesk via browser.")
    parser.add_argument("--no-token", "--fail", dest="no_token", action="store_true")

    args = parser.parse_args(raw_argv)

    if args.login and not args.whoami and not args.script:
        autodesk_browser_login(service_url=args.service_url)
        test_connection(service_url=args.service_url)
        sys.exit(0)

    if args.whoami:
        ok = test_connection(
            service_url=args.service_url,
            force_login=args.login,
            send_no_token=args.no_token,
        )
        sys.exit(0 if ok else 1)

    if not args.script or not args.model:
        parser.error("Both --script (-s) and --model (-m) are required (or pass --login / --whoami).")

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
    tok = (
        get_autodesk_bearer_token(service_url=args.service_url, force_login=True)
        if args.login
        else None
    )

    call_revilay(
        script=args.script,
        model=args.model,
        extra_files=parsed_extra,
        dependencies=args.dependencies,
        sync_with_central=args.sync_with_central,
        download_result=download_flag,
        output_path=args.output,
        service_url=args.service_url,
        bearer_token=tok,
        cli_args=script_cli_args or None,
        force_cache=args.force_cache,
    )


if __name__ == "__main__":
    cli_main()
