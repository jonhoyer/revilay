"""
FastAPI ASGI application for `revilay` — cloud-agnostic HTTP API and APS/ACC webhook orchestrator
secured by Autodesk 3-Legged OAuth, single-rule ACC Project Admin RBAC, fail-closed HMAC + replay
deduplication, SSRF & payload size guards, sanitized errors, and structured JSON audit logging.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import logging
import os
import traceback
from typing import Any, Optional

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
import revit_da_runner as runner
from revit_da_runner import auth as runner_auth

from . import (
    __version__,
    acc_authz,
    audit,
    bootstrap,
    config,
    oauth_relay,
    security,
    sync_guard,
    webhooks,
)
from .auth import (
    authenticate_caller,
    get_client_ip,
    get_raw_body,
    json_error,
    verify_webhook_request_or_reject,
)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    config.load_env()
    if config.is_auto_bootstrap_enabled() and config.has_aps_credentials():
        try:
            logging.info("Running startup APS self-bootstrap (REVILAY_AUTO_BOOTSTRAP=true)...")
            bootstrap.bootstrap_aps(ensure_da=True, ensure_webhook_secret=True)
        except Exception as exc:
            logging.warning("Startup APS self-bootstrap skipped/failed: %s", exc)
    yield


app = FastAPI(
    title="revilay",
    description="Stateless, cloud-agnostic APS Design Automation & ACC Webhooks orchestrator powered by revire.",
    version=__version__,
    lifespan=_lifespan,
)

# Inner -> Outer ASGI middleware wrapping (`SecurityHeadersMiddleware` outermost so even 413/429 responses get headers)
app.add_middleware(security.MaxBodySizeMiddleware)
app.add_middleware(security.RateLimitMiddleware)
app.add_middleware(security.SecurityHeadersMiddleware)


def _is_missing_headless_3lo_error(exc: Exception) -> bool:
    if not isinstance(exc, RuntimeError):
        return False
    msg = str(exc)
    return (
        "No valid 3-legged OAuth token found in cloud storage" in msg
        or "Headless 3-legged OAuth token refresh failed" in msg
    )


def _missing_headless_3lo_response() -> JSONResponse:
    return json_error(
        "Server does not have a valid 3-legged OAuth write token in OSS required for "
        "`sync_with_central=True`. An administrator must seed it once via `revilay sync-token` "
        "(or `revit-da-runner --sync-token`).",
        status_code=503,
    )


def _sanitized_500_response(exc: Exception, *, context_label: str) -> JSONResponse:
    cid = audit.get_correlation_id()
    logging.error("%s failed [correlationId=%s]: %s", context_label, cid, exc, exc_info=True)
    payload: dict[str, Any] = {
        "status": "error",
        "error": str(exc) if config.expose_error_details() else "Internal server error.",
        "correlationId": cid,
    }
    if config.expose_error_details():
        payload["error_type"] = type(exc).__name__
        payload["traceback"] = traceback.format_exc()
    return JSONResponse(content=payload, status_code=500)


def _derive_self_webhook_callback_url(
    request: Request,
    explicit_callback_url: Optional[str] = None,
) -> Optional[str]:
    """Derive the public `/api/webhook` callback URL from reverse-proxy headers (`X-Forwarded-*`)
    or `request.url` when neither `explicit_callback_url` nor `REVILAY_WEBHOOK_URL`/`REVILAY_BASE_URL` is set.
    """
    if explicit_callback_url:
        return explicit_callback_url
    if config.get_webhook_url() or config.get_base_url():
        return None

    fwd_host_raw = request.headers.get("x-forwarded-host") or ""
    fwd_proto_raw = request.headers.get("x-forwarded-proto") or ""

    fwd_host = fwd_host_raw.split(",")[0].strip() if fwd_host_raw else ""
    fwd_proto = fwd_proto_raw.split(",")[0].strip().lower() if fwd_proto_raw else ""

    netloc = fwd_host or request.url.netloc or ""
    hostname = netloc.split(":")[0].strip("[]").lower()
    if not netloc or hostname in ("localhost", "127.0.0.1", "::1", "testserver"):
        return None

    scheme = fwd_proto or (request.url.scheme if not fwd_host else "https") or "https"
    if fwd_host and not fwd_proto and scheme == "http":
        scheme = "https"

    return f"{scheme}://{netloc}/api/webhook"


def _health_payload() -> dict[str, Any]:
    aps_configured = config.has_aps_credentials()
    auth_configured = config.is_auth_configured()
    webhook_hmac_configured = bool(config.get_webhook_secret())
    return {
        "status": "ok",
        "service": "revilay",
        "version": __version__,
        "apsCredentialsConfigured": aps_configured,
        "authConfigured": auth_configured,
        "webhookHmacConfigured": webhook_hmac_configured,
        "webhookSignatureRequired": config.require_webhook_signature(),
    }


@app.get("/health")
@app.get("/healthz")
@app.get("/api/health")
def health() -> JSONResponse:
    return JSONResponse(content=_health_payload(), status_code=200)


@app.get("/api/auth/login", response_model=None)
def auth_login_http(request: Request) -> RedirectResponse | JSONResponse:
    return oauth_relay.handle_auth_login(request)


@app.get("/api/auth/callback", response_model=None)
def auth_callback_http(request: Request) -> HTMLResponse | JSONResponse:
    return oauth_relay.handle_auth_callback(request)


@app.post("/api/auth/refresh")
def auth_refresh_http(raw_body: bytes = Depends(get_raw_body)) -> JSONResponse:
    return oauth_relay.handle_auth_refresh(raw_body)


@app.get("/api/whoami")
def whoami(request: Request) -> JSONResponse:
    """Verify caller's Autodesk 3-Legged OAuth token."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    return JSONResponse(
        content={
            "status": "ok",
            "eligible": True,
            "caller": caller.email,
            "sub": caller.sub,
            "name": caller.name,
            "authType": caller.auth_type,
            "apsHubId": config.get_aps_hub_id() or "(custom-integration-bound)",
            "message": (
                f"Authenticated via Autodesk as '{caller.email}'. "
                "Project Administrator permissions are verified per ACC project on /api/webhooks and /api/run."
            ),
        },
        status_code=200,
    )


def _handle_webhook_callback(request: Request, raw_body: bytes) -> JSONResponse:
    """Shared Door 2 implementation for `POST /api/webhook`."""
    client_ip = get_client_ip(request)

    sig_ok, sig_err_resp = verify_webhook_request_or_reject(request, raw_body)
    if not sig_ok:
        return sig_err_resp  # type: ignore[return-value]

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Webhook body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("Webhook payload must be a JSON object.", status_code=400)

    cid, csecret = config.get_aps_credentials()
    tok_2lo_for_replay = None
    if cid and csecret:
        try:
            tok_2lo_for_replay = runner.get_access_token(cid, csecret)
        except Exception:
            tok_2lo_for_replay = None

    fresh_ok, replay_reason, replay_status = security.check_and_record_webhook_delivery(
        raw_body,
        body,
        token_2legged=tok_2lo_for_replay,
        client_id=cid or None,
    )
    if not fresh_ok:
        if replay_reason == "duplicate_ignored":
            audit.emit_audit_event("webhook_callback", "duplicate_ignored", client_ip=client_ip)
            return JSONResponse(
                content={
                    "status": "duplicate_ignored",
                    "message": "Duplicate or replayed webhook delivery ignored.",
                },
                status_code=200,
            )
        audit.emit_audit_event("webhook_callback", "rejected", client_ip=client_ip, detail=replay_reason)
        return json_error(replay_reason or "Rejected webhook replay.", status_code=replay_status)

    hook_info = body.get("hook") or {}
    event_payload = body.get("payload") or {}
    hook_attr = hook_info.get("hookAttribute") or {}
    resource_urn = body.get("resourceUrn")
    system = hook_info.get("system")
    event = hook_info.get("event")
    hook_id = hook_info.get("hookId")

    script = (
        hook_attr.get("script")
        or request.query_params.get("script")
        or config.get_default_webhook_script()
    )

    if not script:
        return JSONResponse(
            content={
                "status": "acknowledged",
                "message": "Webhook received successfully (no script configured to execute).",
                "hookId": hook_id,
                "system": system,
                "event": event,
                "resourceUrn": resource_urn,
                "payload": event_payload,
            },
            status_code=200,
        )

    sync_with_central = bool(hook_attr.get("sync_with_central", False))
    download_result = bool(hook_attr.get("download_result", False))
    dependencies = hook_attr.get("dependencies")
    extra_files = hook_attr.get("extra_files")
    model = hook_attr.get("model") or config.get_default_target_model()
    use_triggered_as = hook_attr.get("use_triggered_file_as")
    cli_args = hook_attr.get("cli_args")
    force_cache = bool(hook_attr.get("force_cache", False))

    try:
        security.validate_pipeline_urls(script=script, extra_files=extra_files)
    except security.SSRFValidationError as exc:
        audit.emit_audit_event("webhook_callback", "rejected", client_ip=client_ip, detail=str(exc))
        return json_error(str(exc), status_code=400)

    region = (
        hook_attr.get("region")
        or ("EMEA" if "wipemea" in str(resource_urn or hook_info.get("tenant") or "").lower() else "US")
    )

    model_guid = None
    if system == "adsk.c4r":
        model_guid = event_payload.get("modelGuid") or hook_attr.get("modelGuid")
        project_guid = event_payload.get("projectGuid") or hook_attr.get("projectGuid")

        if event == "model.sync" and sync_with_central and model_guid and cid and csecret:
            tok_2lo = tok_2lo_for_replay or runner.get_access_token(cid, csecret)
            should_skip, skip_reason = sync_guard.check_and_consume_sync_guard(tok_2lo, cid, model_guid)
            if should_skip:
                return JSONResponse(
                    content={
                        "status": "skipped_sync_loop_guard",
                        "modelGuid": model_guid,
                        "reason": skip_reason,
                    },
                    status_code=200,
                )

        if not model and model_guid and project_guid:
            model = {
                "region": region,
                "projectGuid": project_guid,
                "modelGuid": model_guid,
            }

    elif system == "data":
        storage_urn = event_payload.get("storageUrn")
        file_name = event_payload.get("name")
        file_ext = (event_payload.get("ext") or "").lower()

        if use_triggered_as == "model" or (not model and file_ext == "rvt" and storage_urn):
            if not model or not sync_with_central:
                model = storage_urn or model
        elif use_triggered_as != "ignore" and storage_urn:
            if extra_files is None:
                extra_files = {}
            if isinstance(extra_files, dict):
                extra_files = dict(extra_files)
                extra_files[file_name or "triggered_input"] = storage_urn
            elif isinstance(extra_files, list):
                extra_files = list(extra_files)
                if file_name:
                    extra_files.append({file_name: storage_urn})
                else:
                    extra_files.append(storage_urn)

    if not model:
        return json_error(
            "No target Revit model could be resolved from the webhook payload or hookAttribute.",
            status_code=400,
        )

    github_token = config.get_github_token()

    try:
        summary = runner.execute_pipeline(
            script=script,
            model=model,
            extra_files=extra_files,
            dependencies=dependencies,
            sync_with_central=sync_with_central,
            download_result=download_result,
            output_path=None,
            update_bundle=False,
            wait=False,
            save_local_artifacts=False,
            github_token=github_token,
            cli_args=cli_args,
            force_cache=force_cache,
        )
        if (
            system == "adsk.c4r"
            and event == "model.sync"
            and sync_with_central
            and model_guid
            and summary.get("workitemId")
            and cid
            and csecret
        ):
            tok_2lo = tok_2lo_for_replay or runner.get_access_token(cid, csecret)
            sync_guard.record_sync_workitem(tok_2lo, cid, model_guid, summary["workitemId"])

        summary["webhookEvent"] = f"{system}/{event}"
        summary["hookId"] = hook_id
        summary["resourceUrn"] = resource_urn
        audit.emit_audit_event(
            "webhook_dispatched",
            "allowed",
            project_id=acc_authz.normalize_project_id(hook_attr.get("projectId") or hook_attr.get("projectGuid")),
            resource=hook_id,
            script_update_mode=hook_attr.get("scriptUpdateMode"),
            extra={"workitemId": summary.get("workitemId")},
        )
        return JSONResponse(content=summary, status_code=202)
    except Exception as exc:
        if _is_missing_headless_3lo_error(exc):
            return _missing_headless_3lo_response()
        return _sanitized_500_response(exc, context_label="Webhook pipeline submission")


@app.post("/api/webhook")
def aps_webhook_callback(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    return _handle_webhook_callback(request, raw_body)


@app.post("/api/run")
def run_pipeline_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Execute a Python script/package/GitHub URL against an ACC Revit model (Project Admin required)."""
    client_ip = get_client_ip(request)

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Request body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("JSON payload must be an object.", status_code=400)

    if "hook" in body and "payload" in body and "script" not in body:
        return _handle_webhook_callback(request, raw_body)

    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    script = body.get("script")
    if not script or not isinstance(script, str):
        return json_error(
            "Missing required string field 'script' (provide raw Python code or an HTTPS GitHub URL).",
            status_code=400,
        )

    model = body.get("model") or config.get_default_target_model()
    if not model:
        return json_error(
            "Missing required field 'model' (provide an ACC Cloud Model URL or GUID dict).",
            status_code=400,
        )

    cli_args = body.get("cli_args")
    if cli_args is not None:
        if not isinstance(cli_args, list) or not all(isinstance(a, str) for a in cli_args):
            return json_error("Optional field 'cli_args' must be a list of strings.", status_code=400)

    extra_files = body.get("extra_files")
    on_complete_url = body.get("on_complete_url")

    try:
        security.validate_pipeline_urls(
            script=script,
            extra_files=extra_files,
            on_complete_url=on_complete_url,
        )
    except security.SSRFValidationError as exc:
        audit.emit_audit_event(
            "run_pipeline",
            "rejected",
            caller_sub=caller.sub,
            caller_email=caller.email,
            client_ip=client_ip,
            detail=str(exc),
        )
        return json_error(str(exc), status_code=400)

    try:
        clean_pid, region = acc_authz.extract_project_context(
            model,
            explicit_project_id=body.get("project_id") or body.get("projectId"),
            explicit_region=body.get("region"),
        )
    except ValueError as exc:
        return json_error(str(exc), status_code=400)

    try:
        admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=region)
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="ACC Project Admin verification")

    if not admin_ok:
        audit.emit_audit_event(
            "run_pipeline",
            "denied",
            caller_sub=caller.sub,
            caller_email=caller.email,
            project_id=clean_pid,
            client_ip=client_ip,
            detail=admin_err,
        )
        return json_error(admin_err or "Project Administrator permission required.", status_code=403)

    dependencies = body.get("dependencies")
    github_token = config.get_github_token(body.get("github_token"))
    sync_with_central = bool(body.get("sync_with_central", False))
    download_result = bool(body.get("download_result", True))
    wait = bool(body.get("wait", True))
    update_bundle = bool(body.get("update_bundle", False))
    force_cache = bool(body.get("force_cache", False))

    try:
        summary = runner.execute_pipeline(
            script=script,
            model=model,
            extra_files=extra_files,
            dependencies=dependencies,
            sync_with_central=sync_with_central,
            download_result=download_result,
            output_path=None,
            update_bundle=update_bundle,
            wait=wait,
            on_complete_url=on_complete_url,
            save_local_artifacts=False,
            github_token=github_token,
            cli_args=cli_args,
            force_cache=force_cache,
        )
        summary["caller"] = caller.email

        wid = summary.get("workitemId")
        if wid:
            acc_authz.record_workitem_owner(wid, caller.sub, clean_pid, region=region)

        audit.emit_audit_event(
            "run_pipeline",
            "allowed",
            caller_sub=caller.sub,
            caller_email=caller.email,
            project_id=clean_pid,
            resource=wid,
            client_ip=client_ip,
            extra={"syncWithCentral": sync_with_central, "wait": wait},
        )

        if not wait:
            return JSONResponse(content=summary, status_code=202)

        http_status = 200 if summary.get("status") == "success" else 422
        return JSONResponse(content=summary, status_code=http_status)

    except Exception as exc:
        if _is_missing_headless_3lo_error(exc):
            return _missing_headless_3lo_response()
        return _sanitized_500_response(exc, context_label="POST /api/run")


@app.get("/api/status/{workitem_id}")
def get_workitem_status(workitem_id: str, request: Request) -> JSONResponse:
    """Poll the status of a Design Automation WorkItem (restricted to WorkItem owner or Project Admin)."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    if not workitem_id:
        return json_error("Missing workitem_id.", status_code=400)

    access_ok, access_err = acc_authz.verify_workitem_access(
        workitem_id,
        caller,
        fallback_project_id=request.query_params.get("project_id"),
        fallback_region=request.query_params.get("region", "US"),
    )
    if not access_ok:
        audit.emit_audit_event(
            "status_poll",
            "denied",
            caller_sub=caller.sub,
            caller_email=caller.email,
            resource=workitem_id,
            detail=access_err,
        )
        return json_error(access_err or "Forbidden.", status_code=403)

    run_id = request.query_params.get("run_id")
    want_download = request.query_params.get("download_result", "true").lower() in ("1", "true", "yes")

    try:
        cid, csecret = config.get_aps_credentials()
        if not cid or not csecret:
            return json_error("Server is missing APS_CLIENT_ID / APS_CLIENT_SECRET configuration.", status_code=500)
        token_2legged = runner.get_access_token(cid, csecret)

        status_code, poll_resp = runner.api_request(
            "GET",
            f"{runner.DA_BASE_URL}/workitems/{workitem_id}",
            token=token_2legged,
        )
        if status_code != 200 or not isinstance(poll_resp, dict):
            return JSONResponse(
                content={"status": "error", "error": f"Failed to query WorkItem ({status_code})."},
                status_code=status_code if isinstance(status_code, int) else 500,
            )

        wi_status = poll_resp.get("status")
        response_data: dict[str, Any] = {
            "workitemId": workitem_id,
            "workitemStatus": wi_status,
            "approximateQueuePosition": poll_resp.get("approximateQueuePosition"),
            "reportUrl": poll_resp.get("reportUrl"),
            "caller": caller.email,
        }

        if wi_status == "success" and run_id:
            bucket_key = runner.ensure_bucket(token_2legged, cid)
            results_key = f"runs/{run_id}/results.json"
            output_key = f"runs/{run_id}/result.rvt"

            try:
                raw_results = runner.download_bytes_from_oss(token_2legged, bucket_key, results_key)
                results = json.loads(raw_results.decode("utf-8"))
                response_data.update(
                    {
                        "status": results.get("status", "success"),
                        "result": results.get("result"),
                        "stdout": results.get("stdout", ""),
                        "stderr": results.get("stderr", ""),
                        "warning": results.get("warning"),
                        "error": results.get("error"),
                        "error_type": results.get("error_type"),
                        "traceback": results.get("traceback"),
                    }
                )
            except Exception as e:
                response_data["resultsWarning"] = f"Could not fetch {results_key}: {e}"

            if want_download and response_data.get("status") != "error":
                try:
                    response_data["resultDownloadUrl"] = runner.get_signed_s3_download_url(
                        token_2legged, bucket_key, output_key
                    )
                except Exception:
                    pass

        return JSONResponse(content=response_data, status_code=200)

    except Exception as exc:
        return _sanitized_500_response(exc, context_label="GET /api/status")


@app.get("/api/webhooks")
def list_webhooks_http(request: Request) -> JSONResponse:
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    try:
        all_hooks = webhooks.list_webhooks(
            region=request.query_params.get("region"),
            system=request.query_params.get("system"),
            event=request.query_params.get("event"),
            status_filter=request.query_params.get("status"),
            print_summary=False,
        )
        visible_hooks = acc_authz.filter_webhooks_for_caller(all_hooks, caller.email)
        return JSONResponse(
            content={
                "status": "ok",
                "caller": caller.email,
                "count": len(visible_hooks),
                "webhooks": visible_hooks,
            },
            status_code=200,
        )
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="GET /api/webhooks")


@app.post("/api/webhooks")
def create_webhook_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    client_ip = get_client_ip(request)
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Request body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("JSON payload must be an object.", status_code=400)

    explicit_cb = body.get("callback_url")
    try:
        security.validate_pipeline_urls(
            script=body.get("script"),
            extra_files=body.get("extra_files"),
            callback_url=explicit_cb,
        )
    except security.SSRFValidationError as exc:
        audit.emit_audit_event(
            "create_webhook",
            "rejected",
            caller_sub=caller.sub,
            caller_email=caller.email,
            client_ip=client_ip,
            detail=str(exc),
        )
        return json_error(str(exc), status_code=400)

    hook_type = (body.get("type") or body.get("webhook_type") or body.get("event") or "").strip().lower()
    cb_url = _derive_self_webhook_callback_url(request, explicit_cb)
    file_type = body.get("file_type") or body.get("file_extension")
    pin_commit = bool(body.get("pin_commit", False))

    if not hook_type:
        if file_type or body.get("specific_file_only") or body.get("folder_or_file_url"):
            hook_type = "file_version"
        elif body.get("model_url") or body.get("model"):
            hook_type = "sync"
        elif body.get("system") and (body.get("folder_urn") or body.get("folderUrn")):
            hook_type = "custom"

    # Determine target ACC project BEFORE registering any webhook
    target_for_ctx: Any = None
    if hook_type in ("sync", "revit_sync", "model.sync", "publish", "revit_publish", "model.publish"):
        target_for_ctx = body.get("model_url") or body.get("model_url_or_dict") or body.get("model") or body.get("url")
        if not target_for_ctx:
            return json_error(f"Missing 'model_url' (or 'model') for Revit {hook_type} webhook.", status_code=400)
    elif hook_type in ("file_version", "version", "dm.version.added"):
        target_for_ctx = (
            body.get("folder_or_file_url")
            or body.get("url")
            or body.get("folder_url")
            or body.get("file_url")
            or body.get("model_url")
        )
        if not target_for_ctx:
            return json_error("Missing 'folder_or_file_url' (or 'url') for file version webhook.", status_code=400)
    elif hook_type in ("custom", "raw") or (body.get("system") and body.get("event")):
        target_for_ctx = body.get("folder_urn") or body.get("folderUrn")
    else:
        return json_error(
            "Unrecognized webhook request. Specify `type` as 'sync', 'publish', 'file_version', or 'custom'.",
            status_code=400,
        )

    try:
        clean_pid, region = acc_authz.extract_project_context(
            target_for_ctx,
            explicit_project_id=body.get("project_id") or body.get("projectId"),
            explicit_region=body.get("region"),
        )
    except ValueError as exc:
        return json_error(str(exc), status_code=400)

    try:
        admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=region)
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="ACC Project Admin verification")

    if not admin_ok:
        audit.emit_audit_event(
            "create_webhook",
            "denied",
            caller_sub=caller.sub,
            caller_email=caller.email,
            project_id=clean_pid,
            client_ip=client_ip,
            detail=admin_err,
        )
        return json_error(admin_err or "Project Administrator permission required.", status_code=403)

    base_attr = dict(body.get("hook_attribute") or {})
    base_attr.update(
        {
            "projectId": f"b.{clean_pid}",
            "createdBySub": caller.sub,
            "createdByEmail": caller.email,
        }
    )

    try:
        if hook_type in ("sync", "revit_sync", "model.sync"):
            created = webhooks.add_revit_sync_webhook(
                model_url_or_dict=target_for_ctx,
                callback_url=cb_url,
                only_on_complete=bool(body.get("only_on_complete", True)),
                script=body.get("script"),
                pin_commit=pin_commit,
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=base_attr,
            )
        elif hook_type in ("publish", "revit_publish", "model.publish"):
            created = webhooks.add_revit_publish_webhook(
                model_url_or_dict=target_for_ctx,
                callback_url=cb_url,
                only_on_complete=bool(body.get("only_on_complete", True)),
                script=body.get("script"),
                pin_commit=pin_commit,
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=base_attr,
            )
        elif hook_type in ("file_version", "version", "dm.version.added"):
            created = webhooks.add_file_version_webhook(
                folder_or_file_url=target_for_ctx,
                file_type=file_type,
                callback_url=cb_url,
                specific_file_only=bool(body.get("specific_file_only", False)),
                file_name=body.get("file_name"),
                script=body.get("script"),
                pin_commit=pin_commit,
                target_model=body.get("target_model") or body.get("model"),
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                use_triggered_file_as=body.get("use_triggered_file_as", "extra_file"),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=base_attr,
            )
        else:
            system = body.get("system")
            event = body.get("event")
            folder_urn = body.get("folder_urn") or body.get("folderUrn")
            if not (system and event and folder_urn):
                return json_error("Custom webhook requires 'system', 'event', 'folder_urn', and 'project_id'.", status_code=400)
            created = webhooks.add_webhook(
                system=system,
                event=event,
                folder_urn=folder_urn,
                callback_url=cb_url,
                filter_expr=body.get("filter") or body.get("filter_expr"),
                hook_attribute=base_attr,
                region=region,
            )

        script_mode = created.get("scriptUpdateMode") or (created.get("hookAttribute") or {}).get("scriptUpdateMode")
        audit.emit_audit_event(
            "create_webhook",
            "allowed",
            caller_sub=caller.sub,
            caller_email=caller.email,
            project_id=clean_pid,
            resource=created.get("hookId"),
            script_update_mode=script_mode,
            client_ip=client_ip,
        )
        return JSONResponse(
            content={
                "status": "ok",
                "caller": caller.email,
                "scriptUpdateMode": script_mode,
                "webhook": created,
            },
            status_code=201,
        )
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="POST /api/webhooks")


def _authorize_and_delete_single_hook(
    hook_id: str,
    caller: Any,
    *,
    explicit_project_id: Optional[str] = None,
    system: Optional[str] = None,
    event: Optional[str] = None,
    region: Optional[str] = None,
    client_ip: Optional[str] = None,
) -> JSONResponse:
    all_hooks = webhooks.list_webhooks(region=region, system=system, event=event, print_summary=False)
    matched = next((h for h in all_hooks if h.get("hookId") == hook_id), None)
    if not matched:
        return JSONResponse(
            content={
                "status": "not_found",
                "caller": caller.email,
                "hookId": hook_id,
                "removed": False,
            },
            status_code=404,
        )

    hook_ctx = acc_authz.extract_hook_project_context(matched)
    if hook_ctx is not None:
        clean_pid, hook_reg = hook_ctx
    elif explicit_project_id:
        clean_pid = acc_authz.normalize_project_id(explicit_project_id) or ""
        hook_reg = (region or matched.get("region") or "US").upper()
    else:
        return json_error(
            f"Cannot verify project ownership for webhook '{hook_id}' (pass `?project_id=<acc_project_id>`).",
            status_code=403,
        )

    admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=hook_reg)
    if not admin_ok:
        audit.emit_audit_event(
            "delete_webhook",
            "denied",
            caller_sub=caller.sub,
            caller_email=caller.email,
            project_id=clean_pid,
            resource=hook_id,
            client_ip=client_ip,
            detail=admin_err,
        )
        return json_error(admin_err or "Project Administrator permission required.", status_code=403)

    removed = webhooks.remove_webhook(matched)
    audit.emit_audit_event(
        "delete_webhook",
        "allowed",
        caller_sub=caller.sub,
        caller_email=caller.email,
        project_id=clean_pid,
        resource=hook_id,
        client_ip=client_ip,
    )
    return JSONResponse(
        content={
            "status": "ok" if removed else "not_found",
            "caller": caller.email,
            "hookId": hook_id,
            "removed": bool(removed),
        },
        status_code=200 if removed else 404,
    )


@app.delete("/api/webhooks")
def delete_webhooks_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    client_ip = get_client_ip(request)
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    body: dict[str, Any] = {}
    if raw_body:
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            body = {}

    qp = request.query_params
    hook_id = qp.get("hook_id") or qp.get("hookId") or body.get("hook_id") or body.get("hookId")
    delete_all = qp.get("all", "").lower() in ("1", "true", "yes") or bool(body.get("all", False))
    folder_or_url = (
        qp.get("folder_or_url")
        or qp.get("folder_or_file_url")
        or body.get("folder_or_url")
        or body.get("folder_or_file_url")
    )
    explicit_pid = qp.get("project_id") or body.get("project_id") or body.get("projectId")

    try:
        if hook_id:
            return _authorize_and_delete_single_hook(
                hook_id=hook_id,
                caller=caller,
                explicit_project_id=explicit_pid,
                system=qp.get("system") or body.get("system"),
                event=qp.get("event") or body.get("event"),
                region=qp.get("region") or body.get("region"),
                client_ip=client_ip,
            )

        if delete_all or folder_or_url or body.get("event") or body.get("system") or body.get("region"):
            target_folder = None
            target_region = qp.get("region") or body.get("region")
            if folder_or_url:
                clean_pid, folder_reg = acc_authz.extract_project_context(
                    folder_or_url,
                    explicit_project_id=explicit_pid,
                    explicit_region=target_region,
                )
                admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=folder_reg)
                if not admin_ok:
                    audit.emit_audit_event(
                        "bulk_delete_webhooks",
                        "denied",
                        caller_sub=caller.sub,
                        caller_email=caller.email,
                        project_id=clean_pid,
                        client_ip=client_ip,
                        detail=admin_err,
                    )
                    return json_error(admin_err or "Project Administrator permission required.", status_code=403)
                ctx = webhooks.resolve_acc_context(folder_or_url, require_model_guid=False)
                target_folder = ctx["folderUrn"]
                target_region = target_region or ctx["region"]

            candidates = webhooks.list_webhooks(
                region=target_region,
                system=qp.get("system") or body.get("system"),
                event=qp.get("event") or body.get("event"),
                print_summary=False,
            )
            authorized_hooks = acc_authz.filter_webhooks_for_caller(candidates, caller.email)

            removed_count = 0
            for h in authorized_hooks:
                if target_folder:
                    h_folder = (h.get("scope") or {}).get("folder") or h.get("tenant")
                    if h_folder != target_folder:
                        continue
                if webhooks.remove_webhook(h):
                    removed_count += 1

            audit.emit_audit_event(
                "bulk_delete_webhooks",
                "allowed",
                caller_sub=caller.sub,
                caller_email=caller.email,
                client_ip=client_ip,
                extra={"removedCount": removed_count},
            )
            return JSONResponse(
                content={
                    "status": "ok",
                    "caller": caller.email,
                    "removedCount": removed_count,
                },
                status_code=200,
            )

        return json_error(
            "Provide `hook_id` (to delete one webhook) or `all=true` / `folder_or_url` (to bulk-delete).",
            status_code=400,
        )
    except ValueError as exc:
        return json_error(str(exc), status_code=400)
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="DELETE /api/webhooks")


@app.delete("/api/webhooks/{hook_id}")
def delete_webhook_by_id_http(hook_id: str, request: Request) -> JSONResponse:
    client_ip = get_client_ip(request)
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    try:
        return _authorize_and_delete_single_hook(
            hook_id=hook_id,
            caller=caller,
            explicit_project_id=request.query_params.get("project_id"),
            system=request.query_params.get("system"),
            event=request.query_params.get("event"),
            region=request.query_params.get("region"),
            client_ip=client_ip,
        )
    except Exception as exc:
        return _sanitized_500_response(exc, context_label=f"DELETE /api/webhooks/{hook_id}")


@app.post("/api/tasks/refresh-token")
def refresh_3lo_token_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Autodesk 3LO + Project Admin protected route (`POST /api/tasks/refresh-token`)."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    body: dict[str, Any] = {}
    if raw_body:
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            body = {}

    try:
        clean_pid, region = acc_authz.extract_project_context(
            body.get("model") or body.get("url"),
            explicit_project_id=request.query_params.get("project_id") or body.get("project_id") or body.get("projectId"),
            explicit_region=request.query_params.get("region") or body.get("region"),
        )
    except ValueError as exc:
        return json_error(str(exc), status_code=400)

    admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=region)
    if not admin_ok:
        audit.emit_audit_event("task_refresh_token", "denied", caller_sub=caller.sub, caller_email=caller.email, project_id=clean_pid)
        return json_error(admin_err or "Project Administrator permission required.", status_code=403)

    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        return json_error("APS_CLIENT_ID / APS_CLIENT_SECRET are not configured.", status_code=500)

    try:
        token_2legged = runner.get_access_token(cid, csecret)
        cloud_cache = runner_auth._load_cloud_token_cache(token_2legged, cid)
        refresh_tok = (cloud_cache or {}).get("refresh_token") or os.environ.get("APS_REFRESH_TOKEN", "").strip()
        if not refresh_tok:
            return json_error(
                "No 3-legged refresh_token found in OSS state bucket or APS_REFRESH_TOKEN.",
                status_code=404,
            )

        refreshed = runner.refresh_3legged_token(
            cid,
            csecret,
            refresh_tok,
            token_2legged=token_2legged,
            sync_to_cloud=True,
            save_local=False,
        )
        audit.emit_audit_event("task_refresh_token", "allowed", caller_sub=caller.sub, caller_email=caller.email, project_id=clean_pid)
        return JSONResponse(
            content={
                "status": "ok",
                "caller": caller.email,
                "expiresAt": refreshed.get("expires_at"),
                "message": "Successfully refreshed and persisted 3-legged OAuth token in OSS.",
            },
            status_code=200,
        )
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="POST /api/tasks/refresh-token")


@app.post("/api/tasks/bootstrap")
def bootstrap_aps_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Autodesk 3LO + Project Admin protected route (`POST /api/tasks/bootstrap`) to bootstrap APS buckets, AppBundle & HMAC token."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok or caller is None:
        return auth_err_resp  # type: ignore[return-value]

    body: dict[str, Any] = {}
    if raw_body:
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, dict):
                body = parsed
        except Exception:
            body = {}

    try:
        clean_pid, region = acc_authz.extract_project_context(
            body.get("model") or body.get("url"),
            explicit_project_id=request.query_params.get("project_id") or body.get("project_id") or body.get("projectId"),
            explicit_region=request.query_params.get("region") or body.get("region"),
        )
    except ValueError as exc:
        return json_error(str(exc), status_code=400)

    admin_ok, admin_err = acc_authz.verify_project_admin(clean_pid, caller.email, region=region)
    if not admin_ok:
        audit.emit_audit_event("task_bootstrap", "denied", caller_sub=caller.sub, caller_email=caller.email, project_id=clean_pid)
        return json_error(admin_err or "Project Administrator permission required.", status_code=403)

    try:
        result = bootstrap.bootstrap_aps(
            ensure_da=bool(body.get("ensure_da", True)),
            ensure_webhook_secret=bool(body.get("ensure_webhook_secret", True)),
            update_bundle=bool(body.get("update_bundle", False)),
            force=bool(body.get("force", False)),
        )
        result["caller"] = caller.email
        audit.emit_audit_event("task_bootstrap", "allowed", caller_sub=caller.sub, caller_email=caller.email, project_id=clean_pid)
        return JSONResponse(content=result, status_code=200)
    except Exception as exc:
        return _sanitized_500_response(exc, context_label="POST /api/tasks/bootstrap")
