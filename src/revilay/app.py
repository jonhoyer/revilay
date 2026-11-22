"""
FastAPI ASGI application for `revilay` — cloud-agnostic HTTP API and APS/ACC webhook orchestrator
running unmodified on Google Cloud Run, Azure Container Apps, and AWS Lambda.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import logging
import os
import traceback
from typing import Any, Optional
import urllib.parse

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
import revit_da_runner as runner
from revit_da_runner import auth as runner_auth

from . import __version__, bootstrap, config, sync_guard, webhooks
from .auth import authenticate_caller, get_raw_body, json_error, verify_webhook_request_or_reject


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
    entra_configured = bool(config.get_entra_tenant_id() or config.is_website_auth_enabled())
    webhook_hmac_configured = bool(config.get_webhook_secret())
    return {
        "status": "ok",
        "service": "revilay",
        "version": __version__,
        "apsCredentialsConfigured": aps_configured,
        "authConfigured": auth_configured,
        "entraAuthConfigured": entra_configured,
        "webhookHmacConfigured": webhook_hmac_configured,
    }


@app.get("/health")
@app.get("/healthz")
@app.get("/api/health")
def health() -> JSONResponse:
    return JSONResponse(content=_health_payload(), status_code=200)


@app.get("/api/whoami")
def whoami(request: Request) -> JSONResponse:
    """Lightweight Door 1 authentication & eligibility check endpoint (`GET /api/whoami`)."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

    return JSONResponse(
        content={
            "status": "ok",
            "eligible": True,
            "caller": caller,
            "requiredTenantId": config.get_entra_tenant_id() or "(any)",
            "message": f"Authenticated and eligible as '{caller}'.",
        },
        status_code=200,
    )


def _handle_webhook_callback(request: Request, raw_body: bytes) -> JSONResponse:
    """Shared implementation for `POST /api/webhook` (and webhook payloads mistakenly sent to `/api/run`)."""
    logging.info("Received APS webhook callback.")

    sig_ok, sig_err_resp = verify_webhook_request_or_reject(request, raw_body)
    if not sig_ok:
        return sig_err_resp  # type: ignore[return-value]

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Webhook body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("Webhook payload must be a JSON object.", status_code=400)

    hook_info = body.get("hook") or {}
    event_payload = body.get("payload") or {}
    hook_attr = hook_info.get("hookAttribute") or {}
    resource_urn = body.get("resourceUrn")
    system = hook_info.get("system")
    event = hook_info.get("event")
    hook_id = hook_info.get("hookId")

    logging.info(
        "APS Webhook triggered: hookId=%s, system=%s, event=%s, resourceUrn=%s",
        hook_id,
        system,
        event,
        resource_urn,
    )

    script = (
        hook_attr.get("script")
        or request.query_params.get("script")
        or config.get_default_webhook_script()
    )

    if not script:
        logging.info("No 'script' configured in hookAttribute or DEFAULT_WEBHOOK_SCRIPT; acknowledging event only.")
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

    region = (
        hook_attr.get("region")
        or ("EMEA" if "wipemea" in str(resource_urn or hook_info.get("tenant") or "").lower() else "US")
    )

    model_guid = None
    if system == "adsk.c4r":
        model_guid = event_payload.get("modelGuid") or hook_attr.get("modelGuid")
        project_guid = event_payload.get("projectGuid") or hook_attr.get("projectGuid")

        if event == "model.sync" and sync_with_central and model_guid:
            cid, csecret = config.get_aps_credentials()
            if cid and csecret:
                tok_2lo = runner.get_access_token(cid, csecret)
                should_skip, skip_reason = sync_guard.check_and_consume_sync_guard(tok_2lo, cid, model_guid)
                if should_skip:
                    logging.warning("Skipping `model.sync` webhook for modelGuid=%s: %s", model_guid, skip_reason)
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
            wait=False,  # Always submit asynchronously so APS Webhooks does not time out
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
        ):
            cid, csecret = config.get_aps_credentials()
            if cid and csecret:
                tok_2lo = runner.get_access_token(cid, csecret)
                sync_guard.record_sync_workitem(tok_2lo, cid, model_guid, summary["workitemId"])

        summary["webhookEvent"] = f"{system}/{event}"
        summary["hookId"] = hook_id
        summary["resourceUrn"] = resource_urn
        return JSONResponse(content=summary, status_code=202)
    except Exception as exc:
        logging.error("Webhook pipeline submission failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "status": "error",
                "error": str(exc),
                "error_type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            },
            status_code=500,
        )


@app.post("/api/webhook")
def aps_webhook_callback(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Receive APS / ACC Webhook notifications (`x-adsk-signature` HMAC verified over raw bytes)."""
    return _handle_webhook_callback(request, raw_body)


@app.post("/api/run")
def run_pipeline_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Execute a Python script/package/GitHub URL against a Revit model via `revit_da_runner`."""
    logging.info("Received POST /api/run request.")

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Request body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("JSON payload must be an object.", status_code=400)

    # If an APS Webhook notification was posted to /api/run instead of /api/webhook, route through Door 2
    if "hook" in body and "payload" in body and "script" not in body:
        return _handle_webhook_callback(request, raw_body)

    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]
    logging.info("POST /api/run authenticated caller: %s", caller)

    script = body.get("script")
    if not script or not isinstance(script, str):
        return json_error(
            "Missing required string field 'script' (provide raw Python code or a GitHub/HTTP/OSS URL).",
            status_code=400,
        )

    model = body.get("model") or config.get_default_target_model()
    if not model:
        return json_error(
            "Missing required field 'model' (provide an ACC Cloud Model URL, GUID dict, OSS URN, or local .rvt path).",
            status_code=400,
        )

    cli_args = body.get("cli_args")
    if cli_args is not None:
        if not isinstance(cli_args, list) or not all(isinstance(a, str) for a in cli_args):
            return json_error("Optional field 'cli_args' must be a list of strings.", status_code=400)

    extra_files = body.get("extra_files")
    dependencies = body.get("dependencies")
    github_token = config.get_github_token(body.get("github_token"))
    sync_with_central = bool(body.get("sync_with_central", False))
    download_result = bool(body.get("download_result", True))
    wait = bool(body.get("wait", True))
    update_bundle = bool(body.get("update_bundle", False))
    force_cache = bool(body.get("force_cache", False))
    on_complete_url = body.get("on_complete_url")

    try:
        summary = runner.execute_pipeline(
            script=script,
            model=model,
            extra_files=extra_files,
            dependencies=dependencies,
            sync_with_central=sync_with_central,
            download_result=download_result,
            output_path=None,  # Return signed S3 download URL rather than writing to container disk
            update_bundle=update_bundle,
            wait=wait,
            on_complete_url=on_complete_url,
            save_local_artifacts=False,
            github_token=github_token,
            cli_args=cli_args,
            force_cache=force_cache,
        )
        summary["caller"] = caller

        if not wait:
            return JSONResponse(content=summary, status_code=202)

        http_status = 200 if summary.get("status") == "success" else 422
        return JSONResponse(content=summary, status_code=http_status)

    except Exception as exc:
        logging.error("Pipeline execution failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "status": "error",
                "error": str(exc),
                "error_type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            },
            status_code=500,
        )


@app.get("/api/status/{workitem_id}")
def get_workitem_status(workitem_id: str, request: Request) -> JSONResponse:
    """Poll the status of a Design Automation WorkItem (`?run_id=<runId>&download_result=true`)."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

    run_id = request.query_params.get("run_id")
    want_download = request.query_params.get("download_result", "true").lower() in ("1", "true", "yes")

    if not workitem_id:
        return json_error("Missing workitem_id.", status_code=400)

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
                content={"status": "error", "error": f"Failed to query WorkItem ({status_code}): {poll_resp}"},
                status_code=status_code if isinstance(status_code, int) else 500,
            )

        wi_status = poll_resp.get("status")
        response_data: dict[str, Any] = {
            "workitemId": workitem_id,
            "workitemStatus": wi_status,
            "approximateQueuePosition": poll_resp.get("approximateQueuePosition"),
            "reportUrl": poll_resp.get("reportUrl"),
            "caller": caller,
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
        return JSONResponse(
            content={"status": "error", "error": str(exc), "error_type": type(exc).__name__},
            status_code=500,
        )


@app.get("/api/webhooks")
def list_webhooks_http(request: Request) -> JSONResponse:
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

    try:
        hooks = webhooks.list_webhooks(
            region=request.query_params.get("region"),
            system=request.query_params.get("system"),
            event=request.query_params.get("event"),
            status_filter=request.query_params.get("status"),
            print_summary=False,
        )
        return JSONResponse(
            content={
                "status": "ok",
                "caller": caller,
                "count": len(hooks),
                "webhooks": hooks,
            },
            status_code=200,
        )
    except Exception as exc:
        logging.error("GET /api/webhooks failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "status": "error",
                "error": str(exc),
                "error_type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            },
            status_code=500,
        )


@app.post("/api/webhooks")
def create_webhook_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

    try:
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception:
        return json_error("Request body must be valid JSON.", status_code=400)

    if not isinstance(body, dict):
        return json_error("JSON payload must be an object.", status_code=400)

    try:
        hook_type = (body.get("type") or body.get("webhook_type") or body.get("event") or "").strip().lower()
        cb_url = _derive_self_webhook_callback_url(request, body.get("callback_url"))
        file_type = body.get("file_type") or body.get("file_extension")

        if not hook_type:
            if file_type or body.get("specific_file_only") or body.get("folder_or_file_url"):
                hook_type = "file_version"
            elif body.get("model_url") or body.get("model"):
                hook_type = "sync"
            elif body.get("system") and (body.get("folder_urn") or body.get("folderUrn")):
                hook_type = "custom"

        if hook_type in ("sync", "revit_sync", "model.sync"):
            target = body.get("model_url") or body.get("model_url_or_dict") or body.get("model") or body.get("url")
            if not target:
                return json_error("Missing 'model_url' (or 'model') for Revit sync webhook.", status_code=400)
            created = webhooks.add_revit_sync_webhook(
                model_url_or_dict=target,
                callback_url=cb_url,
                only_on_complete=bool(body.get("only_on_complete", True)),
                script=body.get("script"),
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=body.get("hook_attribute"),
            )
        elif hook_type in ("publish", "revit_publish", "model.publish"):
            target = body.get("model_url") or body.get("model_url_or_dict") or body.get("model") or body.get("url")
            if not target:
                return json_error("Missing 'model_url' (or 'model') for Revit publish webhook.", status_code=400)
            created = webhooks.add_revit_publish_webhook(
                model_url_or_dict=target,
                callback_url=cb_url,
                only_on_complete=bool(body.get("only_on_complete", True)),
                script=body.get("script"),
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=body.get("hook_attribute"),
            )
        elif hook_type in ("file_version", "version", "dm.version.added"):
            target = (
                body.get("folder_or_file_url")
                or body.get("url")
                or body.get("folder_url")
                or body.get("file_url")
                or body.get("model_url")
            )
            if not target:
                return json_error("Missing 'folder_or_file_url' (or 'url') for file version webhook.", status_code=400)
            created = webhooks.add_file_version_webhook(
                folder_or_file_url=target,
                file_type=file_type,
                callback_url=cb_url,
                specific_file_only=bool(body.get("specific_file_only", False)),
                file_name=body.get("file_name"),
                script=body.get("script"),
                target_model=body.get("target_model") or body.get("model"),
                extra_files=body.get("extra_files"),
                dependencies=body.get("dependencies"),
                sync_with_central=bool(body.get("sync_with_central", False)),
                download_result=bool(body.get("download_result", False)),
                use_triggered_file_as=body.get("use_triggered_file_as", "extra_file"),
                cli_args=body.get("cli_args"),
                force_cache=body.get("force_cache"),
                hook_attribute=body.get("hook_attribute"),
            )
        elif hook_type in ("custom", "raw") or (body.get("system") and body.get("event")):
            system = body.get("system")
            event = body.get("event")
            folder_urn = body.get("folder_urn") or body.get("folderUrn")
            if not (system and event and folder_urn):
                return json_error("Custom webhook requires 'system', 'event', and 'folder_urn'.", status_code=400)
            created = webhooks.add_webhook(
                system=system,
                event=event,
                folder_urn=folder_urn,
                callback_url=cb_url,
                filter_expr=body.get("filter") or body.get("filter_expr"),
                hook_attribute=body.get("hook_attribute"),
                region=body.get("region"),
            )
        else:
            return json_error(
                "Unrecognized webhook request. Specify `type` as 'sync', 'publish', 'file_version', or 'custom'.",
                status_code=400,
            )

        return JSONResponse(content={"status": "ok", "caller": caller, "webhook": created}, status_code=201)

    except Exception as exc:
        logging.error("POST /api/webhooks failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "status": "error",
                "error": str(exc),
                "error_type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            },
            status_code=500,
        )


@app.delete("/api/webhooks")
def delete_webhooks_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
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

    try:
        if hook_id:
            removed = webhooks.remove_webhook(
                hook_id=hook_id,
                system=qp.get("system") or body.get("system"),
                event=qp.get("event") or body.get("event"),
                region=qp.get("region") or body.get("region"),
            )
            return JSONResponse(
                content={
                    "status": "ok" if removed else "not_found",
                    "caller": caller,
                    "hookId": hook_id,
                    "removed": bool(removed),
                },
                status_code=200 if removed else 404,
            )

        if delete_all or folder_or_url or body.get("event") or body.get("system") or body.get("region"):
            removed_count = webhooks.remove_all_webhooks(
                folder_or_url=folder_or_url,
                system=qp.get("system") or body.get("system"),
                event=qp.get("event") or body.get("event"),
                callback_url=qp.get("callback_url") or body.get("callback_url"),
                region=qp.get("region") or body.get("region"),
            )
            return JSONResponse(
                content={
                    "status": "ok",
                    "caller": caller,
                    "removedCount": removed_count,
                },
                status_code=200,
            )

        return json_error(
            "Provide `hook_id` (to delete one webhook) or `all=true` / `folder_or_url` (to bulk-delete).",
            status_code=400,
        )
    except Exception as exc:
        logging.error("DELETE /api/webhooks failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "status": "error",
                "error": str(exc),
                "error_type": type(exc).__name__,
                "traceback": traceback.format_exc(),
            },
            status_code=500,
        )


@app.delete("/api/webhooks/{hook_id}")
def delete_webhook_by_id_http(hook_id: str, request: Request) -> JSONResponse:
    """Delete a single webhook by path parameter `hook_id`."""
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

    try:
        removed = webhooks.remove_webhook(
            hook_id=hook_id,
            system=request.query_params.get("system"),
            event=request.query_params.get("event"),
            region=request.query_params.get("region"),
        )
        return JSONResponse(
            content={
                "status": "ok" if removed else "not_found",
                "caller": caller,
                "hookId": hook_id,
                "removed": bool(removed),
            },
            status_code=200 if removed else 404,
        )
    except Exception as exc:
        logging.error("DELETE /api/webhooks/%s failed: %s", hook_id, exc, exc_info=True)
        return JSONResponse(
            content={"status": "error", "error": str(exc), "error_type": type(exc).__name__},
            status_code=500,
        )


@app.post("/api/tasks/refresh-token")
def refresh_3lo_token_http(request: Request) -> JSONResponse:
    """Protected HTTP route (`POST /api/tasks/refresh-token`) for external schedulers/crons
    to refresh the 3-legged OAuth token in persistent OSS storage before APS SSA arrives.
    """
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
        return auth_err_resp  # type: ignore[return-value]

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

        refreshed = runner.refresh_3legged_token(cid, csecret, refresh_tok, token_2legged=token_2legged)
        return JSONResponse(
            content={
                "status": "ok",
                "caller": caller,
                "expiresAt": refreshed.get("expires_at"),
                "message": "Successfully refreshed and persisted 3-legged OAuth token in OSS.",
            },
            status_code=200,
        )
    except Exception as exc:
        logging.error("POST /api/tasks/refresh-token failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={"status": "error", "error": str(exc), "error_type": type(exc).__name__},
            status_code=500,
        )


@app.post("/api/tasks/bootstrap")
def bootstrap_aps_http(
    request: Request,
    raw_body: bytes = Depends(get_raw_body),
) -> JSONResponse:
    """Protected HTTP route (`POST /api/tasks/bootstrap`) to idempotently bootstrap APS OSS buckets,
    OmniScript AppBundle/Activity, and Webhook HMAC secret registration.
    """
    auth_ok, caller, auth_err_resp = authenticate_caller(request)
    if not auth_ok:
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
        result = bootstrap.bootstrap_aps(
            ensure_da=bool(body.get("ensure_da", True)),
            ensure_webhook_secret=bool(body.get("ensure_webhook_secret", True)),
            update_bundle=bool(body.get("update_bundle", False)),
            force=bool(body.get("force", False)),
        )
        result["caller"] = caller
        return JSONResponse(content=result, status_code=200)
    except Exception as exc:
        logging.error("POST /api/tasks/bootstrap failed: %s", exc, exc_info=True)
        return JSONResponse(
            content={"status": "error", "error": str(exc), "error_type": type(exc).__name__},
            status_code=500,
        )
