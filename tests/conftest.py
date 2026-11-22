from __future__ import annotations

import pytest

from revilay import auth, bootstrap, config, sync_guard

_ENV_VARS_TO_ISOLATE = (
    "APS_CLIENT_ID",
    "APS_CLIENT_SECRET",
    "APS_WEBHOOK_SECRET",
    "APS_REFRESH_TOKEN",
    "APS_THREE_LEGGED_TOKEN",
    "REQUIRE_WEBHOOK_SIGNATURE",
    "REVILAY_BASE_URL",
    "AZURE_FUNCTION_URL",
    "REVILAY_WEBHOOK_URL",
    "AZURE_WEBHOOK_URL",
    "ENTRA_TENANT_ID",
    "AZURE_TENANT_ID",
    "ENTRA_CLIENT_ID",
    "AZURE_CLIENT_ID",
    "REVILAY_API_KEY",
    "AZURE_FUNCTION_KEY",
    "ALLOWED_USERS",
    "ALLOWED_EMAIL_DOMAIN",
    "WEBSITE_AUTH_ENABLED",
    "DEFAULT_TARGET_MODEL",
    "DEFAULT_WEBHOOK_SCRIPT",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "REVILAY_AUTO_BOOTSTRAP",
    "WEBHOOK_SYNC_POST_FINISH_SECONDS",
    "ENTRA_BEARER_TOKEN",
)


@pytest.fixture(autouse=True)
def isolate_env_and_caches(monkeypatch: pytest.MonkeyPatch):
    """Ensure every test runs with a clean environment and empty in-memory caches."""
    monkeypatch.setattr(config, "load_dotenv", lambda *_a, **_kw: None)
    for var in _ENV_VARS_TO_ISOLATE:
        monkeypatch.delenv(var, raising=False)
    auth.clear_auth_cache()
    sync_guard.reset_sync_state_cache()
    bootstrap.reset_bootstrap_cache()
    yield
    auth.clear_auth_cache()
    sync_guard.reset_sync_state_cache()
    bootstrap.reset_bootstrap_cache()
