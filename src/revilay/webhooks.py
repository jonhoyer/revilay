"""
APS / ACC Webhooks Manager for `revilay`.

Provides functions and the `revilay-webhooks` CLI to query, register, and remove webhooks in
Autodesk Construction Cloud (ACC) and BIM 360 projects, connecting them to `revilay` (`/api/webhook`):

1. `add_revit_sync_webhook`    : Trigger when a Revit Cloud Model synchronizes with Central (`adsk.c4r` / `model.sync`).
2. `add_revit_publish_webhook` : Trigger when a Revit Cloud Model is published to ACC Docs (`adsk.c4r` / `model.publish`).
3. `add_file_version_webhook`  : Trigger when a new file version is added to an ACC folder (`data` / `dm.version.added`).
4. `add_webhook`               : General-purpose helper for any APS Webhook system & event.
5. `list_webhooks`             : Query active webhooks across US & EMEA regions (2-legged + 3-legged).
6. `remove_webhook`            : Delete a webhook by `hookId` (auto-resolving system, event, and region).
7. `remove_all_webhooks`       : Bulk-delete webhooks matching optional folder, event, callback, or region filters.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request

from revit_da_runner import (
    APS_BASE_URL,
    DATA_V1_URL,
    api_request,
    ensure_state_bucket,
    get_3legged_token,
    get_access_token,
    upload_bytes_to_oss,
)

from . import config

WEBHOOKS_V1_URL = f"{APS_BASE_URL}/webhooks/v1"
SUPPORTED_REGIONS = ("US", "EMEA")


def _get_tokens(prefer_3legged: bool = True) -> tuple[str, str, Optional[str]]:
    """Load APS credentials and return `(primary_token, token_2legged, token_3legged)`."""
    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        raise RuntimeError(
            "APS_CLIENT_ID and APS_CLIENT_SECRET must be set in environment variables or in a .env file."
        )

    token_2lo = get_access_token(cid, csecret)
    token_3lo = None
    if prefer_3legged:
        try:
            token_3lo = get_3legged_token(cid, csecret, token_2legged=token_2lo)
        except Exception as e:
            print(f"   [Note: Could not load 3-legged token ({e}); falling back to 2-legged token]", file=sys.stderr)

    primary = token_3lo or token_2lo
    return primary, token_2lo, token_3lo


def resolve_default_callback_url(
    callback_url: Optional[str] = None,
    function_key: Optional[str] = None,
) -> str:
    """Resolve the public webhook callback URL pointing to `revilay` (`/api/webhook`).

    Checks in order:
    1. Explicit `callback_url` argument
    2. `REVILAY_WEBHOOK_URL` (or legacy `AZURE_WEBHOOK_URL`)
    3. Derives `https://<host>/api/webhook` from `REVILAY_BASE_URL` (or legacy `AZURE_FUNCTION_URL`)
    """
    config.load_env()
    url = (callback_url or "").strip() or config.get_webhook_url()

    if not url:
        base_url = config.get_base_url()
        if base_url:
            parsed = urllib.parse.urlparse(base_url)
            new_path = re.sub(r"/api/(run|webhooks|whoami|health|status.*)/?$", "/api/webhook", parsed.path)
            if new_path == parsed.path and not new_path.endswith("/webhook"):
                prefix = parsed.path.rstrip("/")
                if prefix.endswith("/api"):
                    new_path = f"{prefix}/webhook"
                else:
                    new_path = f"{prefix}/api/webhook" if prefix else "/api/webhook"
            qs_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            clean_query = urllib.parse.urlencode([(k, v) for k, v in qs_pairs if k.lower() != "code"])
            url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, new_path, "", clean_query, ""))

    if not url:
        raise ValueError(
            "No `callback_url` provided and neither `REVILAY_WEBHOOK_URL` nor `REVILAY_BASE_URL` "
            "(or legacy `AZURE_WEBHOOK_URL` / `AZURE_FUNCTION_URL`) is set.\n"
            "Note: APS Webhooks requires a publicly reachable HTTPS URL (e.g. Cloud Run, Azure Container Apps, "
            "AWS Lambda Function URL, or a cloudflared/ngrok tunnel; 'localhost' is rejected by Autodesk)."
        )

    if function_key and "code=" not in url and "azurewebsites.net" in url:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}code={urllib.parse.quote(function_key, safe='')}"

    return url


def configure_webhook_secret(
    secret_token: Optional[str] = None,
    regions: tuple[str, ...] | list[str] = SUPPORTED_REGIONS,
) -> dict[str, str]:
    """Register or update the HMAC secret token with Autodesk APS Webhooks (`POST /webhooks/v1/tokens`)
    across the specified regions so Autodesk signs deliveries with `x-adsk-signature`.
    """
    secret = (secret_token or config.get_webhook_secret()).strip()
    if not secret:
        raise ValueError(
            "No `secret_token` provided and `APS_WEBHOOK_SECRET` is not set.\n"
            "Set `APS_WEBHOOK_SECRET=<alphanumeric-secret>` in `.env` or environment variables, "
            "then run `revilay-webhooks set-secret`."
        )
    if not secret.isalnum():
        raise ValueError(
            "`APS_WEBHOOK_SECRET` must contain only alphanumeric characters ([a-z][A-Z][0-9]); "
            "hyphens and symbols are rejected by Autodesk."
        )

    _, tok_2lo, _ = _get_tokens(prefer_3legged=False)
    endpoint = f"{WEBHOOKS_V1_URL}/tokens"
    results: dict[str, str] = {}

    for reg in regions:
        reg_upper = reg.upper()
        status, _, body = _webhook_api_request(
            "POST", endpoint, token=tok_2lo, region=reg_upper, json_body={"token": secret}
        )
        if status in (200, 201, 204):
            print(f"   [APS Webhooks] Registered HMAC secret token for region '{reg_upper}'.")
            results[reg_upper] = "created"
            continue

        _webhook_api_request("DELETE", endpoint, token=tok_2lo, region=reg_upper)
        repost_status, _, repost_body = _webhook_api_request(
            "POST", endpoint, token=tok_2lo, region=reg_upper, json_body={"token": secret}
        )
        if repost_status in (200, 201, 204):
            print(f"   [APS Webhooks] Updated HMAC secret token for region '{reg_upper}'.")
            results[reg_upper] = "updated"
        else:
            raise RuntimeError(
                f"Failed to set APS Webhook secret token in region '{reg_upper}' "
                f"(initial POST={status}: {body}, retry POST={repost_status}: {repost_body})"
            )

    return results


def verify_webhook_signature(
    raw_body: bytes | str,
    signature_header: str,
    secret_token: Optional[str] = None,
) -> bool:
    """Verify the `x-adsk-signature` header sent by Autodesk APS Webhooks against exact `raw_body` bytes
    using HMAC-SHA1 (or HMAC-SHA256) and constant-time comparison.
    """
    if not signature_header or not isinstance(signature_header, str):
        return False

    secret = (secret_token or config.get_webhook_secret()).strip()
    if not secret:
        return False

    if isinstance(raw_body, str):
        raw_body = raw_body.encode("utf-8")

    sig = signature_header.strip()
    key_bytes = secret.encode("utf-8")

    if sig.lower().startswith("sha256hash=") or sig.lower().startswith("sha256="):
        provided_hex = sig.split("=", 1)[1].strip().lower()
        expected_hex = hmac.new(key_bytes, raw_body, hashlib.sha256).hexdigest().lower()
        return hmac.compare_digest(expected_hex, provided_hex)

    if "=" in sig:
        provided_hex = sig.split("=", 1)[1].strip().lower()
    else:
        provided_hex = sig.lower()

    expected_hex = hmac.new(key_bytes, raw_body, hashlib.sha1).hexdigest().lower()
    return hmac.compare_digest(expected_hex, provided_hex)


def detect_region_from_input(input_str_or_dict: Any, default: str = "US") -> str:
    """Detect the APS region ('EMEA', 'US', or 'AUS') from an ACC browser URL, URN, or dict."""
    if isinstance(input_str_or_dict, dict):
        if input_str_or_dict.get("region"):
            return str(input_str_or_dict["region"]).upper()
        combined = " ".join(str(v) for v in input_str_or_dict.values())
    else:
        combined = str(input_str_or_dict or "")

    lower = combined.lower()
    if "wipemea" in lower or ".autodesk.eu" in lower or "region=emea" in lower:
        return "EMEA"
    if "wipaus" in lower or "region=aus" in lower:
        return "AUS"
    return default


def resolve_acc_context(
    target_input: str | dict,
    token: Optional[str] = None,
    require_model_guid: bool = False,
) -> dict[str, Any]:
    """Parse an ACC / BIM 360 browser URL, raw folder URN, or metadata dict into normalized context."""
    if isinstance(target_input, dict):
        region = detect_region_from_input(target_input)
        folder_urn = target_input.get("folderUrn") or target_input.get("folder_urn") or target_input.get("folder")
        model_guid = target_input.get("modelGuid") or target_input.get("model_guid")
        project_guid = target_input.get("projectGuid") or target_input.get("project_guid")
        lineage_urn = target_input.get("lineageUrn") or target_input.get("lineage_urn") or target_input.get("entityId")
        project_id = target_input.get("projectId") or target_input.get("project_id")
        if require_model_guid and not model_guid:
            raise ValueError("Target dict must include 'modelGuid' (or pass an ACC model browser URL).")
        if not folder_urn:
            raise ValueError("Target dict must include 'folderUrn' (or pass an ACC browser URL).")
        return {
            "region": region,
            "projectId": project_id,
            "folderUrn": folder_urn,
            "lineageUrn": lineage_urn,
            "modelGuid": model_guid,
            "projectGuid": project_guid,
            "fileName": target_input.get("fileName") or target_input.get("name"),
            "fileExt": target_input.get("fileExt") or target_input.get("ext"),
        }

    if not isinstance(target_input, str) or not target_input.strip():
        raise ValueError("Target must be a non-empty ACC browser URL, folder URN, or dict.")

    raw = target_input.strip()
    region = detect_region_from_input(raw)

    if raw.startswith("urn:") and ":fs.folder:" in raw:
        if require_model_guid:
            raise ValueError(
                f"A folder URN ('{raw}') was provided, but a specific Revit file URL is required to resolve 'modelGuid'."
            )
        return {
            "region": region,
            "projectId": None,
            "folderUrn": raw,
            "lineageUrn": None,
            "modelGuid": None,
            "projectGuid": None,
            "fileName": None,
            "fileExt": None,
        }

    parsed = urllib.parse.urlparse(raw)
    qs = urllib.parse.parse_qs(parsed.query)

    proj_match = re.search(r"/projects/([0-9a-fA-F\-]{36}|b\.[0-9a-fA-F\-]{36})", parsed.path)
    b_project_id = None
    if proj_match:
        raw_pid = proj_match.group(1)
        b_project_id = raw_pid if raw_pid.startswith("b.") else f"b.{raw_pid}"

    folder_urn = urllib.parse.unquote(qs["folderUrn"][0]) if "folderUrn" in qs else None
    if not folder_urn:
        folder_match = re.search(r"/folders/(urn:[^/?#]+)", urllib.parse.unquote(parsed.path))
        if folder_match:
            folder_urn = folder_match.group(1)

    entity_urn = urllib.parse.unquote(qs["entityId"][0]) if "entityId" in qs else None
    if not entity_urn:
        item_match = re.search(r"/items/(urn:[^/?#]+)", urllib.parse.unquote(parsed.path))
        if item_match:
            entity_urn = item_match.group(1)

    lineage_urn = None
    model_guid = qs["modelGuid"][0] if "modelGuid" in qs else None
    project_guid = qs["projectGuid"][0] if "projectGuid" in qs else None
    file_name = None
    file_ext = None

    if entity_urn and b_project_id and (
        require_model_guid or not folder_urn or ":dm.lineage:" in entity_urn or ":fs.file:" in entity_urn
    ):
        if not token:
            token, _, _ = _get_tokens(prefer_3legged=True)

        print(f"   Resolving ACC item metadata via Data Management API (Project={b_project_id}, Entity={entity_urn})...")
        if ":fs.file:" in entity_urn:
            encoded_urn = urllib.parse.quote(entity_urn, safe="")
            status, dm_resp = api_request(
                "GET",
                f"{DATA_V1_URL}/projects/{b_project_id}/versions/{encoded_urn}",
                token=token,
            )
            if status != 200:
                raise RuntimeError(f"Failed to query version metadata ({status}): {dm_resp}")
            version_data = dm_resp.get("data", {})
            lineage_urn = (
                version_data.get("relationships", {})
                .get("item", {})
                .get("data", {})
                .get("id")
            )
            if not folder_urn and lineage_urn:
                enc_lin = urllib.parse.quote(lineage_urn, safe="")
                st_item, item_resp = api_request(
                    "GET",
                    f"{DATA_V1_URL}/projects/{b_project_id}/items/{enc_lin}",
                    token=token,
                )
                if st_item == 200 and isinstance(item_resp, dict):
                    folder_urn = (
                        item_resp.get("data", {})
                        .get("relationships", {})
                        .get("parent", {})
                        .get("data", {})
                        .get("id")
                    )
        else:
            lineage_urn = entity_urn.split("?")[0]
            encoded_lineage = urllib.parse.quote(lineage_urn, safe="")
            status, dm_resp = api_request(
                "GET",
                f"{DATA_V1_URL}/projects/{b_project_id}/items/{encoded_lineage}",
                token=token,
            )
            if status != 200:
                raise RuntimeError(f"Failed to query item metadata ({status}): {dm_resp}")
            item_data = dm_resp.get("data", {})
            if not folder_urn:
                folder_urn = (
                    item_data.get("relationships", {})
                    .get("parent", {})
                    .get("data", {})
                    .get("id")
                )
            included = dm_resp.get("included", [])
            version_data = included[0] if included else item_data

        attrs = version_data.get("attributes", {})
        file_name = attrs.get("displayName") or attrs.get("name")
        if file_name and "." in file_name:
            file_ext = file_name.rsplit(".", 1)[-1].lower()

        ext_data = attrs.get("extension", {}).get("data", {})
        model_guid = model_guid or ext_data.get("modelGuid")
        project_guid = project_guid or ext_data.get("projectGuid")

    region = detect_region_from_input(folder_urn or entity_urn or raw, default=region)

    if not folder_urn:
        raise ValueError(
            f"Could not determine 'folderUrn' from '{raw}'. "
            "Make sure the ACC URL includes 'folderUrn=urn:...' or points to a valid item in Autodesk Docs."
        )

    if require_model_guid and not model_guid:
        raise RuntimeError(
            f"Could not resolve Revit Cloud Worksharing 'modelGuid' for '{file_name or raw}'. "
            "Ensure the file is an initiated Revit Cloud Model (RCW) rather than a plain .rvt uploaded via browser."
        )

    return {
        "region": region,
        "projectId": b_project_id,
        "folderUrn": folder_urn,
        "lineageUrn": lineage_urn,
        "modelGuid": model_guid,
        "projectGuid": project_guid,
        "fileName": file_name,
        "fileExt": file_ext,
    }


def _webhook_api_request(
    method: str,
    url: str,
    token: str,
    region: Optional[str] = None,
    json_body: Optional[dict] = None,
) -> tuple[int, dict[str, str], Any]:
    """Execute an HTTP request against the APS Webhooks v1 API, capturing headers and body."""
    headers = {"Authorization": f"Bearer {token}"}
    if region:
        headers["x-ads-region"] = region.upper()

    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
            resp_headers = dict(resp.headers.items())
            body: Any = None
            if raw:
                text = raw.decode("utf-8", errors="replace")
                try:
                    body = json.loads(text)
                except Exception:
                    body = text
            return resp.status, resp_headers, body
    except urllib.error.HTTPError as e:
        err_text = e.read().decode("utf-8", errors="replace")
        try:
            err_body: Any = json.loads(err_text)
        except Exception:
            err_body = err_text
        return e.code, dict(e.headers.items()) if e.headers else {}, err_body


def add_webhook(
    system: str,
    event: str,
    folder_urn: str,
    callback_url: Optional[str] = None,
    filter_expr: Optional[str] = None,
    hook_attribute: Optional[dict] = None,
    region: Optional[str] = None,
    auto_reactivate: bool = True,
    update_if_exists: bool = True,
) -> dict[str, Any]:
    """Register or update an APS Webhook subscription for `(system, event, folder_urn)`."""
    resolved_cb = resolve_default_callback_url(callback_url)
    resolved_region = (region or detect_region_from_input(folder_urn)).upper()
    primary_tok, tok_2lo, tok_3lo = _get_tokens(prefer_3legged=True)

    payload: dict[str, Any] = {
        "callbackUrl": resolved_cb,
        "scope": {
            "folder": folder_urn,
        },
        "autoReactivateHook": bool(auto_reactivate),
    }
    if filter_expr:
        payload["filter"] = filter_expr
    if hook_attribute:
        payload["hookAttribute"] = hook_attribute

    endpoint = f"{WEBHOOKS_V1_URL}/systems/{system}/events/{event}/hooks"
    print(f"Registering webhook [{system} / {event}] in region '{resolved_region}'...")
    print(f"   Folder Scope : {folder_urn}")
    if filter_expr:
        print(f"   Filter       : {filter_expr}")
    print(f"   Callback URL : {resolved_cb.split('?')[0]}")

    if system == "adsk.c4r" and tok_2lo:
        active_tok = tok_2lo
        status, headers, body = _webhook_api_request(
            "POST", endpoint, token=active_tok, region=resolved_region, json_body=payload
        )
    else:
        active_tok = primary_tok
        status, headers, body = _webhook_api_request(
            "POST", endpoint, token=active_tok, region=resolved_region, json_body=payload
        )
        if status in (401, 403) and tok_3lo and tok_2lo and active_tok == tok_3lo:
            print("   [Retrying webhook registration with 2-legged token...]")
            active_tok = tok_2lo
            status, headers, body = _webhook_api_request(
                "POST", endpoint, token=active_tok, region=resolved_region, json_body=payload
            )

    if status == 201:
        location = headers.get("Location") or headers.get("location") or ""
        hook_id = location.rstrip("/").split("/")[-1] if location else None

        hook_data: dict[str, Any] = {
            "hookId": hook_id,
            "system": system,
            "event": event,
            "region": resolved_region,
            "status": "active",
            "callbackUrl": resolved_cb,
            "scope": {"folder": folder_urn},
            "filter": filter_expr,
            "hookAttribute": hook_attribute,
        }
        if hook_id:
            get_st, _, get_body = _webhook_api_request(
                "GET", f"{endpoint}/{hook_id}", token=active_tok, region=resolved_region
            )
            if get_st == 200 and isinstance(get_body, dict):
                hook_data.update(get_body)
                hook_data["region"] = resolved_region

        print(f"   Webhook created successfully! hookId: {hook_id}")
        return hook_data

    if status == 409 and update_if_exists:
        print("   Webhook already exists for this folder & callback URL (HTTP 409); updating filter & attributes...")
        existing_hooks = list_webhooks(
            region=resolved_region,
            system=system,
            event=event,
            print_summary=False,
        )
        matched = None
        cb_base = resolved_cb.split("?")[0].rstrip("/")
        for h in existing_hooks:
            h_folder = (h.get("scope") or {}).get("folder") or h.get("tenant")
            h_cb = (h.get("callbackUrl") or "").split("?")[0].rstrip("/")
            if h_folder == folder_urn and (h.get("callbackUrl") == resolved_cb or h_cb == cb_base):
                matched = h
                break

        if matched and matched.get("hookId"):
            hook_id = matched["hookId"]
            patch_payload: dict[str, Any] = {
                "status": "active",
                "filter": filter_expr,
                "autoReactivateHook": bool(auto_reactivate),
            }
            if hook_attribute is not None:
                patch_payload["hookAttribute"] = hook_attribute

            patch_st, _, patch_body = _webhook_api_request(
                "PATCH",
                f"{endpoint}/{hook_id}",
                token=active_tok,
                region=resolved_region,
                json_body=patch_payload,
            )
            if patch_st in (200, 204):
                matched.update(patch_payload)
                matched["region"] = resolved_region
                print(f"   Existing webhook updated! hookId: {hook_id}")
                return matched
            raise RuntimeError(f"Failed to PATCH existing webhook {hook_id} ({patch_st}): {patch_body}")

    if status == 403 and system == "adsk.c4r":
        cid, _ = config.get_aps_credentials()
        client_label = cid or "<your-client-id>"
        raise RuntimeError(
            f"Failed to register `{system}/{event}` webhook (HTTP 403 Access Denied on folder {folder_urn}).\n"
            f"Why this happens:\n"
            f"  1. Autodesk's `adsk.c4r` (`model.sync` / `model.publish`) webhook system only accepts 2-legged Application tokens.\n"
            f"  2. For a 2-legged token to access your ACC folder, your APS Client ID ('{client_label}') must be authorized in\n"
            f"     ACC Account Admin -> Settings -> Custom Integrations.\n"
            f"Workaround without ACC Account Admin:\n"
            f"  Use `add_file_version_webhook(..., specific_file_only=True, use_triggered_file_as='model')` instead."
        )

    raise RuntimeError(f"Failed to register webhook [{system}/{event}] (HTTP {status}): {body}")


def _build_pipeline_hook_attribute(
    base_attribute: Optional[dict] = None,
    script: Optional[str] = None,
    model: Any = None,
    extra_files: Any = None,
    dependencies: Any = None,
    sync_with_central: Optional[bool] = None,
    download_result: Optional[bool] = None,
    use_triggered_file_as: Optional[str] = None,
    cli_args: Optional[list[str]] = None,
    force_cache: Optional[bool] = None,
    metadata: Optional[dict] = None,
) -> Optional[dict[str, Any]]:
    """Construct the `hookAttribute` dictionary attached to the webhook for `/api/webhook`."""
    attr: dict[str, Any] = dict(base_attribute) if isinstance(base_attribute, dict) else {}
    if metadata and isinstance(metadata, dict):
        for k, v in metadata.items():
            if v is not None:
                attr[k] = v

    if script is not None:
        resolved_script = script
        if isinstance(script, str):
            s_strip = script.strip()
            if (
                "\n" not in s_strip
                and "\r" not in s_strip
                and not s_strip.startswith(("http://", "https://", "urn:"))
            ):
                for candidate in (s_strip, os.path.join(os.getcwd(), s_strip)):
                    try:
                        if os.path.isfile(candidate):
                            with open(candidate, "r", encoding="utf-8") as sf:
                                resolved_script = sf.read()
                            break
                    except OSError:
                        pass

            # Stage inline scripts > 1,500 chars in OSS state bucket so hookAttribute stays tiny
            if (
                isinstance(resolved_script, str)
                and len(resolved_script) > 1500
                and not resolved_script.strip().startswith(("http://", "https://", "urn:"))
            ):
                cid, csec = config.get_aps_credentials()
                if cid and csec:
                    tok_2lo = get_access_token(cid, csec)
                    state_bucket = ensure_state_bucket(tok_2lo, cid)
                    code_bytes = resolved_script.encode("utf-8")
                    short_sha = hashlib.sha256(code_bytes).hexdigest()[:16]
                    obj_key = f"webhook_scripts/script-{short_sha}.py"
                    resolved_script = upload_bytes_to_oss(
                        tok_2lo, state_bucket, obj_key, code_bytes, label="webhook inline Python script"
                    )
        attr["script"] = resolved_script

    if model is not None:
        attr["model"] = model
    if extra_files is not None:
        attr["extra_files"] = extra_files
    if dependencies is not None:
        attr["dependencies"] = dependencies
    if sync_with_central is not None:
        attr["sync_with_central"] = bool(sync_with_central)
    if download_result is not None:
        attr["download_result"] = bool(download_result)
    if use_triggered_file_as is not None:
        attr["use_triggered_file_as"] = use_triggered_file_as
    if cli_args is not None:
        attr["cli_args"] = list(cli_args)
    if force_cache is not None:
        attr["force_cache"] = bool(force_cache)

    return attr if attr else None


def add_revit_sync_webhook(
    model_url_or_dict: str | dict,
    callback_url: Optional[str] = None,
    only_on_complete: bool = True,
    script: Optional[str] = None,
    extra_files: Any = None,
    dependencies: Any = None,
    sync_with_central: bool = False,
    download_result: bool = False,
    cli_args: Optional[list[str]] = None,
    force_cache: Optional[bool] = None,
    hook_attribute: Optional[dict] = None,
) -> dict[str, Any]:
    """Add a webhook (`adsk.c4r` / `model.sync`) triggered when a Revit Cloud Model syncs with Central."""
    primary_tok, _, _ = _get_tokens(prefer_3legged=True)
    ctx = resolve_acc_context(model_url_or_dict, token=primary_tok, require_model_guid=True)

    folder_urn = ctx["folderUrn"]
    model_guid = ctx["modelGuid"]
    region = ctx["region"]
    file_name = ctx.get("fileName")

    if file_name:
        print(f"   Target Revit Cloud Model: '{file_name}' (modelGuid={model_guid}, region={region})")
    else:
        print(f"   Target Revit Cloud Model: modelGuid={model_guid}, region={region}")

    if sync_with_central:
        print(
            "   WARNING: `sync_with_central=True` on a `model.sync` webhook relies on `/api/webhook` sync-loop guard.",
            file=sys.stderr,
        )

    if only_on_complete:
        filter_expr = f"$[?(@.modelGuid == '{model_guid}' && @.state == 'SYNC_COMPLETE')]"
    else:
        filter_expr = f"$[?(@.modelGuid == '{model_guid}')]"

    attr = _build_pipeline_hook_attribute(
        base_attribute=hook_attribute,
        script=script,
        model=model_url_or_dict if isinstance(model_url_or_dict, str) else {
            "region": region,
            "projectGuid": ctx.get("projectGuid"),
            "modelGuid": model_guid,
        },
        extra_files=extra_files,
        dependencies=dependencies,
        sync_with_central=sync_with_central,
        download_result=download_result,
        use_triggered_file_as="model",
        cli_args=cli_args,
        force_cache=force_cache,
        metadata={
            "targetFileName": file_name,
            "modelGuid": model_guid,
            "projectGuid": ctx.get("projectGuid"),
            "lineageUrn": ctx.get("lineageUrn"),
            "region": region,
        },
    )

    return add_webhook(
        system="adsk.c4r",
        event="model.sync",
        folder_urn=folder_urn,
        callback_url=callback_url,
        filter_expr=filter_expr,
        hook_attribute=attr,
        region=region,
    )


def add_revit_publish_webhook(
    model_url_or_dict: str | dict,
    callback_url: Optional[str] = None,
    only_on_complete: bool = True,
    script: Optional[str] = None,
    extra_files: Any = None,
    dependencies: Any = None,
    sync_with_central: bool = False,
    download_result: bool = False,
    cli_args: Optional[list[str]] = None,
    force_cache: Optional[bool] = None,
    hook_attribute: Optional[dict] = None,
) -> dict[str, Any]:
    """Add a webhook (`adsk.c4r` / `model.publish`) triggered when a Revit Cloud Model is published."""
    primary_tok, _, _ = _get_tokens(prefer_3legged=True)
    ctx = resolve_acc_context(model_url_or_dict, token=primary_tok, require_model_guid=True)

    folder_urn = ctx["folderUrn"]
    model_guid = ctx["modelGuid"]
    region = ctx["region"]
    file_name = ctx.get("fileName")

    if file_name:
        print(f"   Target Revit Cloud Model (Publish): '{file_name}' (modelGuid={model_guid}, region={region})")

    if only_on_complete:
        filter_expr = f"$[?(@.modelGuid == '{model_guid}' && @.state == 'PUBLISH_COMPLETE')]"
    else:
        filter_expr = f"$[?(@.modelGuid == '{model_guid}')]"

    attr = _build_pipeline_hook_attribute(
        base_attribute=hook_attribute,
        script=script,
        model=model_url_or_dict if isinstance(model_url_or_dict, str) else {
            "region": region,
            "projectGuid": ctx.get("projectGuid"),
            "modelGuid": model_guid,
        },
        extra_files=extra_files,
        dependencies=dependencies,
        sync_with_central=sync_with_central,
        download_result=download_result,
        use_triggered_file_as="model",
        cli_args=cli_args,
        force_cache=force_cache,
        metadata={
            "targetFileName": file_name,
            "modelGuid": model_guid,
            "projectGuid": ctx.get("projectGuid"),
            "lineageUrn": ctx.get("lineageUrn"),
            "region": region,
        },
    )

    return add_webhook(
        system="adsk.c4r",
        event="model.publish",
        folder_urn=folder_urn,
        callback_url=callback_url,
        filter_expr=filter_expr,
        hook_attribute=attr,
        region=region,
    )


def add_file_version_webhook(
    folder_or_file_url: str | dict,
    file_type: Optional[str | list[str]] = None,
    callback_url: Optional[str] = None,
    specific_file_only: bool = False,
    file_name: Optional[str] = None,
    script: Optional[str] = None,
    target_model: Any = None,
    extra_files: Any = None,
    dependencies: Any = None,
    sync_with_central: bool = False,
    download_result: bool = False,
    use_triggered_file_as: str = "extra_file",
    cli_args: Optional[list[str]] = None,
    force_cache: Optional[bool] = None,
    hook_attribute: Optional[dict] = None,
) -> dict[str, Any]:
    """Add a webhook (`data` / `dm.version.added`) triggered when a file version is added to an ACC folder."""
    primary_tok, _, _ = _get_tokens(prefer_3legged=True)
    ctx = resolve_acc_context(folder_or_file_url, token=primary_tok, require_model_guid=False)

    folder_urn = ctx["folderUrn"]
    region = ctx["region"]
    lineage_urn = ctx.get("lineageUrn")
    resolved_file_name = file_name or (ctx.get("fileName") if specific_file_only else None)

    conditions: list[str] = []

    if specific_file_only:
        if lineage_urn:
            conditions.append(f"@.lineageUrn == '{lineage_urn}'")
            print(f"   Filtering to specific ACC file: '{ctx.get('fileName') or lineage_urn}' (lineageUrn={lineage_urn})")
        elif resolved_file_name:
            conditions.append(f"@.name == '{resolved_file_name}'")
        else:
            raise ValueError(
                "`specific_file_only=True` requires an ACC file URL containing `entityId=urn:...` (or passing `file_name=...`)."
            )
    elif file_name:
        conditions.append(f"@.name == '{file_name}'")

    if file_type:
        if isinstance(file_type, str):
            raw_exts = [e.strip() for e in file_type.split(",") if e.strip()]
        elif isinstance(file_type, (list, tuple, set)):
            raw_exts = [str(e).strip() for e in file_type if str(e).strip()]
        else:
            raise ValueError("`file_type` must be a string (e.g. 'ifc' or '.ifc') or a list of strings.")

        exts: list[str] = []
        for ext in raw_exts:
            cleaned = ext.lstrip("*.").lower()
            if cleaned and cleaned not in exts:
                exts.append(cleaned)

        if len(exts) == 1:
            conditions.append(f"@.ext == '{exts[0]}'")
        elif len(exts) > 1:
            or_clause = " || ".join(f"@.ext == '{e}'" for e in exts)
            conditions.append(f"({or_clause})")

    filter_expr = None
    if conditions:
        joined = " && ".join(conditions)
        if len(conditions) == 1 and joined.startswith("(") and joined.endswith(")"):
            joined = joined[1:-1]
        filter_expr = f"$[?({joined})]"

    resolved_target_model = target_model
    if (
        not resolved_target_model
        and use_triggered_file_as == "model"
        and isinstance(folder_or_file_url, str)
        and "entityId=" in folder_or_file_url
    ):
        resolved_target_model = folder_or_file_url

    attr = _build_pipeline_hook_attribute(
        base_attribute=hook_attribute,
        script=script,
        model=resolved_target_model,
        extra_files=extra_files,
        dependencies=dependencies,
        sync_with_central=sync_with_central,
        download_result=download_result,
        use_triggered_file_as=use_triggered_file_as,
        cli_args=cli_args,
        force_cache=force_cache,
        metadata={
            "watchedFileType": file_type,
            "watchedFileName": resolved_file_name,
            "watchedLineageUrn": lineage_urn if specific_file_only else None,
            "projectId": ctx.get("projectId"),
            "region": region,
        },
    )

    return add_webhook(
        system="data",
        event="dm.version.added",
        folder_urn=folder_urn,
        callback_url=callback_url,
        filter_expr=filter_expr,
        hook_attribute=attr,
        region=region,
    )


def _fetch_hooks_for_token_and_region(
    token: str,
    region: str,
    system: Optional[str] = None,
    event: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Fetch all paginated webhooks for a single `(token, region)` pair."""
    if system and event:
        url: Optional[str] = f"{WEBHOOKS_V1_URL}/systems/{system}/events/{event}/hooks"
    elif system:
        url = f"{WEBHOOKS_V1_URL}/systems/{system}/hooks"
    else:
        url = f"{WEBHOOKS_V1_URL}/hooks"

    hooks: list[dict[str, Any]] = []
    while url:
        status, _, body = _webhook_api_request("GET", url, token=token, region=region)
        if status != 200 or not isinstance(body, dict):
            break
        page_items = body.get("data", [])
        for item in page_items:
            if isinstance(item, dict):
                copy_item = dict(item)
                copy_item["region"] = region
                hooks.append(copy_item)
        next_link = (body.get("links") or {}).get("next")
        url = next_link if next_link else None
    return hooks


def list_webhooks(
    region: Optional[str] = None,
    system: Optional[str] = None,
    event: Optional[str] = None,
    status_filter: Optional[str] = None,
    include_2legged: bool = True,
    print_summary: bool = True,
) -> list[dict[str, Any]]:
    """Query and return registered webhooks across US & EMEA and 3-legged + 2-legged contexts."""
    _, tok_2lo, tok_3lo = _get_tokens(prefer_3legged=True)
    regions_to_query = [region.upper()] if region else list(SUPPORTED_REGIONS)

    tokens_to_query: list[tuple[str, str]] = []
    if tok_3lo:
        tokens_to_query.append(("3-legged", tok_3lo))
    if include_2legged and tok_2lo:
        tokens_to_query.append(("2-legged", tok_2lo))

    seen_ids: set[tuple[str, str]] = set()
    all_hooks: list[dict[str, Any]] = []

    for reg in regions_to_query:
        for tok_label, tok in tokens_to_query:
            fetched = _fetch_hooks_for_token_and_region(tok, reg, system=system, event=event)
            for h in fetched:
                hid = h.get("hookId")
                key = (hid, reg)
                if hid and key in seen_ids:
                    continue
                if hid:
                    seen_ids.add(key)
                h.setdefault("_tokenContext", tok_label)
                if status_filter and str(h.get("status", "")).lower() != status_filter.lower():
                    continue
                if event and h.get("event") != event:
                    continue
                if system and h.get("system") != system:
                    continue
                all_hooks.append(h)

    if print_summary:
        print(f"\n=== Active APS Webhooks Overview ({len(all_hooks)} found) ===")
        if not all_hooks:
            print("   (No webhooks found)")
        else:
            for idx, h in enumerate(all_hooks, 1):
                hid = h.get("hookId", "?")
                sys_name = h.get("system", "?")
                evt_name = h.get("event", "?")
                st = h.get("status", "?")
                reg = h.get("region", "?")
                folder = (h.get("scope") or {}).get("folder") or h.get("tenant") or "?"
                flt = h.get("filter") or "(none)"
                cb = (h.get("callbackUrl") or "?").split("?")[0]
                attr = h.get("hookAttribute")
                print(f"  [{idx}] hookId      : {hid}")
                print(f"      Event       : {sys_name} / {evt_name}  (status={st}, region={reg})")
                print(f"      Folder URN  : {folder}")
                print(f"      Filter      : {flt}")
                print(f"      Callback    : {cb}")
                if attr:
                    script_info = attr.get("script")
                    target_name = attr.get("targetFileName") or attr.get("watchedFileName")
                    extra_summary = []
                    if target_name:
                        extra_summary.append(f"file='{target_name}'")
                    if script_info:
                        s_preview = script_info if len(str(script_info)) < 50 else str(script_info)[:47] + "..."
                        extra_summary.append(f"script='{s_preview}'")
                    if extra_summary:
                        print(f"      Attributes  : {', '.join(extra_summary)}")
                    else:
                        print(f"      Attributes  : {json.dumps(attr)}")
                print()

    return all_hooks


def remove_webhook(
    hook_id: str | dict,
    system: Optional[str] = None,
    event: Optional[str] = None,
    region: Optional[str] = None,
) -> bool:
    """Remove a webhook by `hook_id` (auto-resolving system, event, and region when omitted)."""
    if isinstance(hook_id, dict):
        system = system or hook_id.get("system")
        event = event or hook_id.get("event")
        region = region or hook_id.get("region")
        hook_id = hook_id.get("hookId")

    if not hook_id or not isinstance(hook_id, str):
        raise ValueError("`hook_id` must be a non-empty string UUID or a webhook dict.")

    hook_id = hook_id.strip()
    _, tok_2lo, tok_3lo = _get_tokens(prefer_3legged=True)

    if not (system and event and region):
        all_hooks = list_webhooks(region=region, system=system, event=event, print_summary=False)
        matched = next((h for h in all_hooks if h.get("hookId") == hook_id), None)
        if not matched:
            print(f"   Webhook '{hook_id}' not found in active webhooks.")
            return False
        system = matched.get("system")
        event = matched.get("event")
        region = matched.get("region", "US")

    endpoint = f"{WEBHOOKS_V1_URL}/systems/{system}/events/{event}/hooks/{hook_id}"
    tokens_to_try = [t for t in (tok_3lo, tok_2lo) if t]

    status = 0
    body: Any = None
    for tok in tokens_to_try:
        status, _, body = _webhook_api_request("DELETE", endpoint, token=tok, region=region)
        if status in (200, 204):
            print(f"   Removed webhook '{hook_id}' ({system} / {event}, region={region}).")
            return True

    raise RuntimeError(
        f"Failed to delete webhook '{hook_id}' ({system} / {event}, region={region}): HTTP {status} {body}"
    )


def remove_all_webhooks(
    folder_or_url: Optional[str] = None,
    system: Optional[str] = None,
    event: Optional[str] = None,
    callback_url: Optional[str] = None,
    region: Optional[str] = None,
) -> int:
    """Remove all registered webhooks matching the optional filter criteria."""
    target_folder = None
    if folder_or_url:
        ctx = resolve_acc_context(folder_or_url, require_model_guid=False)
        target_folder = ctx["folderUrn"]
        region = region or ctx["region"]

    hooks = list_webhooks(region=region, system=system, event=event, print_summary=False)
    cb_base = callback_url.split("?")[0].rstrip("/") if callback_url else None

    to_delete = []
    for h in hooks:
        if target_folder:
            h_folder = (h.get("scope") or {}).get("folder") or h.get("tenant")
            if h_folder != target_folder:
                continue
        if cb_base:
            h_cb = (h.get("callbackUrl") or "").split("?")[0].rstrip("/")
            if h_cb != cb_base:
                continue
        to_delete.append(h)

    if not to_delete:
        print("   No matching webhooks found to remove.")
        return 0

    removed_count = 0
    for h in to_delete:
        if remove_webhook(h):
            removed_count += 1

    print(f"   Removed {removed_count} webhook(s).")
    return removed_count


def _parse_cli_extra_files(extra_list: Optional[list[str]]) -> Optional[list[Any]]:
    if not extra_list:
        return None
    parsed: list[Any] = []
    for item in extra_list:
        if "=" in item and not item.startswith(("http://", "https://", "urn:")):
            k, v = item.split("=", 1)
            parsed.append({k.strip(): v.strip()})
        else:
            parsed.append(item)
    return parsed


def cli_main(argv: Optional[list[str]] = None) -> None:
    """Entrypoint for the `revilay-webhooks` CLI."""
    config.load_env()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    if raw_argv:
        first_lower = raw_argv[0].lower()
        flag_map = {
            "--list": "list",
            "ls": "list",
            "--remove": "remove",
            "delete": "remove",
            "rm": "remove",
            "--clear": "clear",
            "remove-all": "clear",
            "--set-secret": "set-secret",
            "--add-sync": "add-sync",
            "sync": "add-sync",
            "--add-publish": "add-publish",
            "publish": "add-publish",
            "--add-version": "add-version",
            "version": "add-version",
            "file-version": "add-version",
        }
        if first_lower in flag_map:
            raw_argv[0] = flag_map[first_lower]

    parser = argparse.ArgumentParser(
        prog="revilay-webhooks",
        description="Manage APS / ACC Webhooks for revilay.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  revilay-webhooks list
  revilay-webhooks add-sync -m "https://acc.autodesk.eu/docs/files/projects/..." -s "https://github.com/owner/repo" --sync
  revilay-webhooks add-publish -m "https://acc.autodesk.eu/docs/files/projects/..." -s my_script.py --sync
  revilay-webhooks add-version -u "https://acc.autodesk.eu/docs/files/projects/..." --file-type ifc -s my_script.py -m "https://acc.autodesk.eu/..." --sync
  revilay-webhooks remove <hook_id>
  revilay-webhooks clear
  revilay-webhooks set-secret [secret_token]""",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_list = subparsers.add_parser("list", help="List active webhooks across US & EMEA regions.")
    p_list.add_argument("--region", choices=["US", "EMEA", "us", "emea"], help="Filter by region.")
    p_list.add_argument("--system", help="Filter by system (e.g. adsk.c4r or data).")
    p_list.add_argument("--event", help="Filter by event (e.g. model.sync, model.publish, dm.version.added).")
    p_list.add_argument("--status", help="Filter by hook status (e.g. active, inactive).")

    p_sync = subparsers.add_parser("add-sync", help="Register a Revit Cloud Model sync webhook (adsk.c4r / model.sync).")
    p_sync.add_argument("-m", "--model", required=True, help="ACC browser URL of the Revit Cloud Model.")
    p_sync.add_argument("-s", "--script", required=True, help="Script to run (GitHub URL, local .py path, or inline code).")
    p_sync.add_argument("-e", "--extra-files", nargs="+", help="Optional extra input files.")
    p_sync.add_argument("-d", "--deps", "--dependencies", dest="dependencies", nargs="+", help="Optional pip packages.")
    p_sync.add_argument(
        "--sync",
        "--sync-with-central",
        dest="sync_with_central",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Synchronize changes back to Central (default: False).",
    )
    p_sync.add_argument(
        "--download",
        "--download-result",
        dest="download_result",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Save result.rvt when triggered (default: False).",
    )
    p_sync.add_argument("--callback-url", help="Override webhook callback URL.")

    p_pub = subparsers.add_parser("add-publish", help="Register a Revit Cloud Model publish webhook (adsk.c4r / model.publish).")
    p_pub.add_argument("-m", "--model", required=True, help="ACC browser URL of the Revit Cloud Model.")
    p_pub.add_argument("-s", "--script", required=True, help="Script to run (GitHub URL, local .py path, or inline code).")
    p_pub.add_argument("-e", "--extra-files", nargs="+", help="Optional extra input files.")
    p_pub.add_argument("-d", "--deps", "--dependencies", dest="dependencies", nargs="+", help="Optional pip packages.")
    p_pub.add_argument(
        "--sync",
        "--sync-with-central",
        dest="sync_with_central",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Synchronize changes back to Central (default: False).",
    )
    p_pub.add_argument(
        "--download",
        "--download-result",
        dest="download_result",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Save result.rvt when triggered (default: False).",
    )
    p_pub.add_argument("--callback-url", help="Override webhook callback URL.")

    p_ver = subparsers.add_parser("add-version", help="Register a file version webhook (data / dm.version.added).")
    p_ver.add_argument("-u", "--url", "--folder", dest="url", required=True, help="ACC folder or file browser URL (or folder URN).")
    p_ver.add_argument("-s", "--script", required=True, help="Script to run (GitHub URL, local .py path, or inline code).")
    p_ver.add_argument("--file-type", "--ext", dest="file_type", help="File extension filter (e.g. ifc, xlsx, rvt).")
    p_ver.add_argument("--specific-file", action="store_true", help="Filter to the exact file in --url only.")
    p_ver.add_argument("--file-name", help="Filter to an exact filename in the folder.")
    p_ver.add_argument("-m", "--model", "--target-model", dest="target_model", help="Target Revit Cloud Model URL.")
    p_ver.add_argument(
        "--use-as",
        choices=["extra_file", "model", "ignore"],
        default="extra_file",
        help="How to use the triggered file (default: extra_file).",
    )
    p_ver.add_argument("-e", "--extra-files", nargs="+", help="Optional extra input files.")
    p_ver.add_argument("-d", "--deps", "--dependencies", dest="dependencies", nargs="+", help="Optional pip packages.")
    p_ver.add_argument(
        "--sync",
        "--sync-with-central",
        dest="sync_with_central",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Synchronize changes back to Central (default: False).",
    )
    p_ver.add_argument(
        "--download",
        "--download-result",
        dest="download_result",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Save result.rvt when triggered (default: False).",
    )
    p_ver.add_argument("--callback-url", help="Override webhook callback URL.")

    p_rm = subparsers.add_parser("remove", help="Remove one or more webhooks by hookId.")
    p_rm.add_argument("hook_ids", nargs="+", help="One or more webhook UUIDs (hookId) to delete.")
    p_rm.add_argument("--region", choices=["US", "EMEA", "us", "emea"], help="Optional region hint.")

    p_clear = subparsers.add_parser("clear", help="Bulk-remove active webhooks.")
    p_clear.add_argument("-u", "--url", "--folder", dest="folder_or_url", help="Restrict deletion to a specific ACC folder/file URL.")
    p_clear.add_argument("--system", help="Filter by system (e.g. adsk.c4r or data).")
    p_clear.add_argument("--event", help="Filter by event (e.g. model.sync, model.publish, dm.version.added).")
    p_clear.add_argument("--callback-url", help="Filter by callback URL.")
    p_clear.add_argument("--region", choices=["US", "EMEA", "us", "emea"], help="Filter by region.")

    p_sec = subparsers.add_parser("set-secret", help="Register or update the APS Webhooks HMAC secret token.")
    p_sec.add_argument("secret_token", nargs="?", default=None, help="Alphanumeric secret (defaults to APS_WEBHOOK_SECRET).")

    args = parser.parse_args(raw_argv)

    if args.command == "list":
        list_webhooks(
            region=args.region.upper() if args.region else None,
            system=args.system,
            event=args.event,
            status_filter=args.status,
            print_summary=True,
        )
    elif args.command == "add-sync":
        add_revit_sync_webhook(
            model_url_or_dict=args.model,
            callback_url=args.callback_url,
            script=args.script,
            extra_files=_parse_cli_extra_files(args.extra_files),
            dependencies=args.dependencies,
            sync_with_central=args.sync_with_central,
            download_result=args.download_result,
        )
    elif args.command == "add-publish":
        add_revit_publish_webhook(
            model_url_or_dict=args.model,
            callback_url=args.callback_url,
            script=args.script,
            extra_files=_parse_cli_extra_files(args.extra_files),
            dependencies=args.dependencies,
            sync_with_central=args.sync_with_central,
            download_result=args.download_result,
        )
    elif args.command == "add-version":
        add_file_version_webhook(
            folder_or_file_url=args.url,
            file_type=args.file_type,
            callback_url=args.callback_url,
            specific_file_only=args.specific_file,
            file_name=args.file_name,
            script=args.script,
            target_model=args.target_model,
            extra_files=_parse_cli_extra_files(args.extra_files),
            dependencies=args.dependencies,
            sync_with_central=args.sync_with_central,
            download_result=args.download_result,
            use_triggered_file_as=args.use_as,
        )
    elif args.command == "remove":
        for hid in args.hook_ids:
            remove_webhook(hid, region=args.region.upper() if args.region else None)
    elif args.command == "clear":
        remove_all_webhooks(
            folder_or_url=args.folder_or_url,
            system=args.system,
            event=args.event,
            callback_url=args.callback_url,
            region=args.region.upper() if args.region else None,
        )
    elif args.command == "set-secret":
        configure_webhook_secret(secret_token=args.secret_token)


if __name__ == "__main__":
    cli_main()
