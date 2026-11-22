"""
Cloud-agnostic configuration helpers for `revilay` with fail-closed security defaults
and transparent fallbacks for legacy URL/key environment variable names.
"""

from __future__ import annotations

import os
from typing import Optional

from revit_da_runner import load_dotenv

PLACEHOLDER_CLIENT_ID = "your_aps_client_id_here"
DEFAULT_BAKED_BUNDLE_PATH = "/app/data/OmniScript.bundle.zip"
DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MB
DEFAULT_WEBHOOK_MAX_AGE_SECONDS = 600       # 10 minutes
DEFAULT_RATE_LIMIT_PER_MINUTE = 120         # Per-IP requests/min (0 disables)


def load_env(dotenv_path: Optional[str] = None) -> None:
    """Load `.env` from the working directory (if present) without overwriting set env vars,
    and auto-detect baked-in `/app/data/OmniScript.bundle.zip` in container builds.
    """
    load_dotenv(dotenv_path)
    if not os.environ.get("OMNISCRIPT_BUNDLE_PATH") and os.path.isfile(DEFAULT_BAKED_BUNDLE_PATH):
        os.environ["OMNISCRIPT_BUNDLE_PATH"] = DEFAULT_BAKED_BUNDLE_PATH


def _first_non_empty(*env_names: str) -> str:
    for name in env_names:
        val = os.environ.get(name, "").strip()
        if val:
            return val
    return ""


def _parse_bool(raw: str, default: bool = False) -> bool:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return default
    if cleaned in ("0", "false", "no", "off"):
        return False
    return cleaned in ("1", "true", "yes", "on")


def get_aps_credentials() -> tuple[str, str]:
    """Return `(client_id, client_secret)` from environment, ignoring placeholder values."""
    load_env()
    cid = os.environ.get("APS_CLIENT_ID", "").strip()
    csecret = os.environ.get("APS_CLIENT_SECRET", "").strip()
    if cid == PLACEHOLDER_CLIENT_ID:
        cid = ""
    return cid, csecret


def has_aps_credentials() -> bool:
    cid, csecret = get_aps_credentials()
    return bool(cid and csecret)


def get_aps_public_client_id() -> Optional[str]:
    """Optional secondary public APS Client ID accepted in Bearer JWT `client_id` pinning."""
    load_env()
    return os.environ.get("APS_PUBLIC_CLIENT_ID", "").strip() or None


def get_aps_hub_id() -> Optional[str]:
    """Optional pinned ACC Hub / Account UUID (`APS_HUB_ID`), normalized without `b.` prefix."""
    load_env()
    raw = os.environ.get("APS_HUB_ID", "").strip()
    if not raw:
        return None
    return raw[2:] if raw.lower().startswith("b.") else raw


def get_webhook_secret() -> str:
    load_env()
    return os.environ.get("APS_WEBHOOK_SECRET", "").strip()


def require_webhook_signature() -> bool:
    """Fail-closed (`True`) by default. Only disabled if `REVILAY_ALLOW_UNSIGNED_WEBHOOKS=true`
    or `REQUIRE_WEBHOOK_SIGNATURE=false` is explicitly set for local development.
    """
    load_env()
    if _parse_bool(os.environ.get("REVILAY_ALLOW_UNSIGNED_WEBHOOKS", ""), default=False):
        return False
    return _parse_bool(os.environ.get("REQUIRE_WEBHOOK_SIGNATURE", ""), default=True)


def get_webhook_max_age_seconds() -> int:
    load_env()
    try:
        return max(30, int(os.environ.get("WEBHOOK_MAX_AGE_SECONDS", str(DEFAULT_WEBHOOK_MAX_AGE_SECONDS))))
    except ValueError:
        return DEFAULT_WEBHOOK_MAX_AGE_SECONDS


def get_max_request_body_bytes() -> int:
    load_env()
    try:
        return max(1024, int(os.environ.get("MAX_REQUEST_BODY_BYTES", str(DEFAULT_MAX_REQUEST_BODY_BYTES))))
    except ValueError:
        return DEFAULT_MAX_REQUEST_BODY_BYTES


def get_rate_limit_per_minute() -> int:
    """Per-IP token-bucket rate limit per minute (`0` disables in-process rate limiting)."""
    load_env()
    try:
        return max(0, int(os.environ.get("RATE_LIMIT_PER_MINUTE", str(DEFAULT_RATE_LIMIT_PER_MINUTE))))
    except ValueError:
        return DEFAULT_RATE_LIMIT_PER_MINUTE


def expose_error_details() -> bool:
    """False by default in production so server stack traces are never leaked to HTTP clients."""
    load_env()
    return _parse_bool(os.environ.get("EXPOSE_ERROR_DETAILS", ""), default=False)


def get_base_url() -> str:
    """Primary public base URL (`REVILAY_BASE_URL` -> legacy `AZURE_FUNCTION_URL`)."""
    load_env()
    return _first_non_empty("REVILAY_BASE_URL", "AZURE_FUNCTION_URL")


def get_webhook_url() -> str:
    """Explicit webhook callback URL (`REVILAY_WEBHOOK_URL` -> legacy `AZURE_WEBHOOK_URL`)."""
    load_env()
    return _first_non_empty("REVILAY_WEBHOOK_URL", "AZURE_WEBHOOK_URL")


def get_api_key() -> str:
    """Static machine-to-machine API key for `/api/tasks/*` (`REVILAY_API_KEY` -> legacy `AZURE_FUNCTION_KEY`)."""
    load_env()
    return _first_non_empty("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")


def get_default_target_model() -> Optional[str]:
    load_env()
    return os.environ.get("DEFAULT_TARGET_MODEL", "").strip() or None


def get_default_webhook_script() -> Optional[str]:
    load_env()
    return os.environ.get("DEFAULT_WEBHOOK_SCRIPT", "").strip() or None


def get_github_token(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and explicit.strip():
        return explicit.strip()
    load_env()
    return _first_non_empty("GITHUB_TOKEN", "GH_TOKEN") or None


def is_auth_configured() -> bool:
    """True when Autodesk APS OAuth credentials (or static task API key) are configured."""
    return bool(has_aps_credentials() or get_api_key())


def is_auto_bootstrap_enabled() -> bool:
    load_env()
    return _parse_bool(os.environ.get("REVILAY_AUTO_BOOTSTRAP", ""), default=False)


def get_sync_post_finish_window_seconds() -> int:
    try:
        return int(os.environ.get("WEBHOOK_SYNC_POST_FINISH_SECONDS", "60"))
    except ValueError:
        return 60
