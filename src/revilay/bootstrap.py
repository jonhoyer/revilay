"""
Zero-touch APS self-bootstrapping for `revilay`.

Idempotently ensures:
  1. Persistent OSS state bucket (`omniscript-state-<hash>`)
  2. Design Automation `OmniScript` AppBundle (`+prod`), `OmniScriptActivity` (`+prod`),
     and transient run bucket (`omniscript-test-<hash>`)
  3. APS Webhooks HMAC secret token (`POST /webhooks/v1/tokens` across US & EMEA)
"""

from __future__ import annotations

import logging
from typing import Any

from revit_da_runner import (
    ensure_da_infrastructure,
    ensure_state_bucket,
    get_access_token,
)

from . import config, webhooks

_BOOTSTRAPPED_KEYS: set[tuple[str, str, bool, bool]] = set()


def reset_bootstrap_cache() -> None:
    _BOOTSTRAPPED_KEYS.clear()


def bootstrap_aps(
    ensure_da: bool = True,
    ensure_webhook_secret: bool = True,
    update_bundle: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Ensure APS buckets, Design Automation AppBundle/Activity, and Webhook HMAC token are ready."""
    cid, csecret = config.get_aps_credentials()
    if not cid or not csecret:
        raise RuntimeError("APS_CLIENT_ID and APS_CLIENT_SECRET are not configured.")

    webhook_secret = config.get_webhook_secret()
    cache_key = (cid, webhook_secret if ensure_webhook_secret else "", ensure_da, update_bundle)
    if not force and not update_bundle and cache_key in _BOOTSTRAPPED_KEYS:
        return {"status": "cached", "clientIdPrefix": cid[:6]}

    tok_2lo = get_access_token(cid, csecret)
    state_bucket = ensure_state_bucket(tok_2lo, cid)

    summary: dict[str, Any] = {
        "status": "ok",
        "stateBucket": state_bucket,
    }

    if ensure_da:
        nickname, bundle_id, activity_id, run_bucket = ensure_da_infrastructure(
            tok_2lo, cid, update_bundle=update_bundle
        )
        summary.update(
            {
                "nickname": nickname,
                "appBundleId": bundle_id,
                "activityId": activity_id,
                "runBucket": run_bucket,
            }
        )

    if ensure_webhook_secret and webhook_secret:
        if webhook_secret.isalnum():
            secret_status = webhooks.configure_webhook_secret(secret_token=webhook_secret)
            summary["webhookSecret"] = secret_status
        else:
            logging.warning(
                "Skipping automatic APS_WEBHOOK_SECRET registration because it contains non-alphanumeric characters."
            )
            summary["webhookSecret"] = "skipped_invalid_format"

    _BOOTSTRAPPED_KEYS.add(cache_key)
    return summary
