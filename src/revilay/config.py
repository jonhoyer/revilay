"""
Cloud-agnostic configuration helpers for `revilay` with transparent fallbacks
to legacy `aps-accelerator` (`AZURE_*`) environment variable names.
"""

from __future__ import annotations

import os
from typing import Optional

from revit_da_runner import load_dotenv

PLACEHOLDER_CLIENT_ID = "your_aps_client_id_here"
DEFAULT_BAKED_BUNDLE_PATH = "/app/data/OmniScript.bundle.zip"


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


def get_webhook_secret() -> str:
    load_env()
    return os.environ.get("APS_WEBHOOK_SECRET", "").strip()


def require_webhook_signature() -> bool:
    load_env()
    return _parse_bool(os.environ.get("REQUIRE_WEBHOOK_SIGNATURE", ""), default=False)


def get_base_url() -> str:
    """Primary public base URL (`REVILAY_BASE_URL` -> legacy `AZURE_FUNCTION_URL`)."""
    load_env()
    return _first_non_empty("REVILAY_BASE_URL", "AZURE_FUNCTION_URL")


def get_webhook_url() -> str:
    """Explicit webhook callback URL (`REVILAY_WEBHOOK_URL` -> legacy `AZURE_WEBHOOK_URL`)."""
    load_env()
    return _first_non_empty("REVILAY_WEBHOOK_URL", "AZURE_WEBHOOK_URL")


def get_entra_tenant_id() -> Optional[str]:
    """OIDC / Microsoft Entra Tenant ID (`ENTRA_TENANT_ID` -> legacy `AZURE_TENANT_ID`)."""
    load_env()
    return _first_non_empty("ENTRA_TENANT_ID", "AZURE_TENANT_ID") or None


def get_entra_client_id() -> Optional[str]:
    """Optional Microsoft Entra Client ID (`ENTRA_CLIENT_ID` -> legacy `AZURE_CLIENT_ID`)."""
    load_env()
    return _first_non_empty("ENTRA_CLIENT_ID", "AZURE_CLIENT_ID") or None


def get_api_key() -> str:
    """Static machine-to-machine API key (`REVILAY_API_KEY` -> legacy `AZURE_FUNCTION_KEY`)."""
    load_env()
    return _first_non_empty("REVILAY_API_KEY", "AZURE_FUNCTION_KEY")


def get_allowed_users() -> str:
    load_env()
    return os.environ.get("ALLOWED_USERS", "").strip()


def get_allowed_email_domain() -> str:
    load_env()
    return os.environ.get("ALLOWED_EMAIL_DOMAIN", "").strip().lstrip("@").lower()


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


def is_website_auth_enabled() -> bool:
    """True only when Azure App Service / Container Apps Easy Auth explicitly sets `WEBSITE_AUTH_ENABLED=true`."""
    return os.environ.get("WEBSITE_AUTH_ENABLED", "").strip().lower() == "true"


def is_auth_configured() -> bool:
    """True when any Door 1 authentication restriction (Entra tenant, API key, user allowlist, or Easy Auth) is active."""
    return bool(
        get_entra_tenant_id()
        or get_api_key()
        or get_allowed_users()
        or get_allowed_email_domain()
        or is_website_auth_enabled()
    )


def is_auto_bootstrap_enabled() -> bool:
    load_env()
    return _parse_bool(os.environ.get("REVILAY_AUTO_BOOTSTRAP", ""), default=False)


def get_sync_post_finish_window_seconds() -> int:
    try:
        return int(os.environ.get("WEBHOOK_SYNC_POST_FINISH_SECONDS", "60"))
    except ValueError:
        return 60
