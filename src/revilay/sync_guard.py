"""
OSS-backed WorkItem-aware sync-loop guard for `adsk.c4r` / `model.sync` webhooks.

Prevents infinite re-trigger loops when a `model.sync` webhook launches a Design Automation
WorkItem that itself runs with `sync_with_central=True`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
import time
from typing import Any, Optional

from revit_da_runner import (
    DA_BASE_URL,
    api_request,
    ensure_state_bucket,
    get_signed_s3_download_url,
    upload_bytes_to_oss,
)

from . import config

WEBHOOK_SYNC_STATE_KEY = "webhook_sync_state.json"

# In-memory cache of modelGuid -> {workitemId, submittedAt, syncConsumed, ...}, backed by OSS
_RECENT_SYNC_TRIGGERS: dict[str, dict[str, Any]] = {}


def reset_sync_state_cache() -> None:
    """Clear the in-memory sync-loop state cache (primarily for tests)."""
    _RECENT_SYNC_TRIGGERS.clear()


def parse_iso_timestamp(iso_str: Optional[str]) -> Optional[float]:
    if not iso_str or not isinstance(iso_str, str):
        return None
    try:
        # Normalize .NET 7-digit fractional seconds (e.g. .1234567Z -> .123456+00:00)
        cleaned = re.sub(r"\.(\d{6})\d+Z$", r".\1+00:00", iso_str.strip())
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def load_sync_state(token_2legged: str, client_id: str) -> dict[str, dict[str, Any]]:
    if _RECENT_SYNC_TRIGGERS:
        return _RECENT_SYNC_TRIGGERS
    try:
        bucket_key = ensure_state_bucket(token_2legged, client_id)
        signed_url = get_signed_s3_download_url(
            token_2legged, bucket_key, WEBHOOK_SYNC_STATE_KEY, allow_404=True
        )
        if signed_url:
            st, body = api_request("GET", signed_url)
            if st == 200 and body:
                loaded = (
                    body
                    if isinstance(body, dict)
                    else json.loads(body.decode("utf-8") if isinstance(body, bytes) else body)
                )
                if isinstance(loaded, dict):
                    _RECENT_SYNC_TRIGGERS.update(loaded)
    except Exception as e:
        logging.warning("Could not load webhook sync state from OSS: %s", e)
    return _RECENT_SYNC_TRIGGERS


def save_sync_state(token_2legged: str, client_id: str) -> None:
    try:
        bucket_key = ensure_state_bucket(token_2legged, client_id)
        data_bytes = json.dumps(_RECENT_SYNC_TRIGGERS, indent=2).encode("utf-8")
        upload_bytes_to_oss(
            token_2legged,
            bucket_key,
            WEBHOOK_SYNC_STATE_KEY,
            data_bytes,
            label="webhook sync loop state",
        )
    except Exception as e:
        logging.warning("Could not save webhook sync state to OSS: %s", e)


def check_and_consume_sync_guard(
    token_2legged: str,
    client_id: str,
    model_guid: str,
) -> tuple[bool, Optional[str]]:
    """Check whether an incoming `model.sync` webhook for `model_guid` was caused by our own
    previously triggered Design Automation WorkItem (`sync_with_central=True`).

    Returns `(should_skip: bool, reason: str | None)`.
    """
    state = load_sync_state(token_2legged, client_id)
    entry = state.get(model_guid)
    if not entry or not isinstance(entry, dict):
        return False, None

    if entry.get("syncConsumed", False):
        return False, None

    workitem_id = entry.get("workitemId")
    if not workitem_id:
        return False, None

    st, poll_resp = api_request(
        "GET",
        f"{DA_BASE_URL}/workitems/{workitem_id}",
        token=token_2legged,
    )
    if st != 200 or not isinstance(poll_resp, dict):
        return False, None

    wi_status = poll_resp.get("status", "")

    # 1. WorkItem is still queued (`pending`): skip duplicate trigger, keep `syncConsumed=False`
    if wi_status == "pending":
        return (
            True,
            f"WorkItem {workitem_id} for modelGuid {model_guid} is still queued ('pending'); skipping duplicate trigger.",
        )

    # 2. WorkItem is `inprogress`: `SynchronizeWithCentral()` happens inside Revit right before exit.
    #    Consume the guard now so this DA-generated sync is ignored and the next human sync is allowed.
    if wi_status == "inprogress":
        entry["syncConsumed"] = True
        entry["consumedAt"] = time.time()
        save_sync_state(token_2legged, client_id)
        return (
            True,
            f"Ignored model.sync produced by in-progress Design Automation WorkItem {workitem_id} (syncConsumed=True).",
        )

    # 3. WorkItem finished (`success`): compare completion timestamp against post-finish window.
    if wi_status == "success":
        window_seconds = config.get_sync_post_finish_window_seconds()
        finished_iso = (poll_resp.get("stats") or {}).get("timeFinished")
        finished_ts = parse_iso_timestamp(finished_iso)
        now_ts = time.time()
        elapsed_since_finish = (
            (now_ts - finished_ts)
            if finished_ts is not None
            else (now_ts - float(entry.get("submittedAt", 0)))
        )

        entry["syncConsumed"] = True
        entry["consumedAt"] = now_ts
        save_sync_state(token_2legged, client_id)

        if elapsed_since_finish <= window_seconds:
            return (
                True,
                f"Ignored model.sync produced by Design Automation WorkItem {workitem_id} "
                f"({int(max(0, elapsed_since_finish))}s after completion <= {window_seconds}s window).",
            )
        return False, None

    # 4. WorkItem failed or was cancelled: it never synced back to central, so clear guard & allow human sync.
    entry["syncConsumed"] = True
    save_sync_state(token_2legged, client_id)
    return False, None


def record_sync_workitem(
    token_2legged: str,
    client_id: str,
    model_guid: str,
    workitem_id: str,
) -> None:
    _RECENT_SYNC_TRIGGERS[model_guid] = {
        "workitemId": workitem_id,
        "submittedAt": time.time(),
        "syncConsumed": False,
    }
    save_sync_state(token_2legged, client_id)
