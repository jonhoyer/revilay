"""
Single-Rule ACC Project Administrator RBAC & WorkItem Ownership Isolation for `revilay`.

Authorization Rule:
  - Both `/api/webhooks` and `/api/run` require the caller to be an **active Project Administrator
    (`accessLevels.projectAdmin == true`) on that specific ACC project**, verified directly via
    Autodesk's Construction Admin API (`GET /construction/admin/v1/projects/{projectId}/users`).
  - No artificial Hub Admin override: in ACC, Hub Admins who join a project automatically become
    Project Administrators, preserving Autodesk's native project-visibility and audit rules.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import re
import time
from typing import Any, Optional
import urllib.parse

from revit_da_runner import APS_BASE_URL, api_request

from . import config
from .auth import CallerPrincipal

CONSTRUCTION_ADMIN_V1_URL = f"{APS_BASE_URL}/construction/admin/v1"
ADMIN_CACHE_TTL_SECONDS = 300      # 5 minutes
WORKITEM_OWNER_TTL_SECONDS = 7200  # 2 hours
WORKITEM_OWNER_MAX_ENTRIES = 2048

_ADMIN_2LO_TOKEN_CACHE: dict[str, tuple[str, float]] = {}
_PROJECT_HUB_CACHE: dict[str, tuple[str, float]] = {}
_PROJECT_ADMIN_CACHE: dict[tuple[str, str, str], tuple[bool, float]] = {}
_WORKITEM_OWNERS: OrderedDict[str, tuple[str, str, str, float]] = OrderedDict()


def reset_acc_authz_caches() -> None:
    """Clear all in-memory ACC RBAC and WorkItem ownership caches (used in tests)."""
    _ADMIN_2LO_TOKEN_CACHE.clear()
    _PROJECT_HUB_CACHE.clear()
    _PROJECT_ADMIN_CACHE.clear()
    _WORKITEM_OWNERS.clear()


def normalize_project_id(raw_project_id: Optional[str]) -> Optional[str]:
    """Strip any Data Management `b.` prefix to return the bare ACC project UUID."""
    if not raw_project_id or not isinstance(raw_project_id, str):
        return None
    cleaned = raw_project_id.strip()
    if cleaned.lower().startswith("b."):
        cleaned = cleaned[2:]
    return cleaned or None


def detect_region(value: Any, default: str = "US") -> str:
    if isinstance(value, dict):
        if value.get("region"):
            return str(value["region"]).upper()
        combined = " ".join(str(v) for v in value.values() if v is not None)
    else:
        combined = str(value or "")
    lower = combined.lower()
    if "wipemea" in lower or ".autodesk.eu" in lower or "region=emea" in lower:
        return "EMEA"
    if "wipaus" in lower or "region=aus" in lower:
        return "AUS"
    return default


def extract_project_context(
    target: Any,
    *,
    explicit_project_id: Optional[str] = None,
    explicit_region: Optional[str] = None,
) -> tuple[str, str]:
    """Extract `(clean_project_id, region)` from an ACC browser URL, model dict, or explicit `project_id`.
    Raises `ValueError` if no ACC project ID is present so RBAC checks can never be skipped.
    """
    region = (explicit_region or detect_region(target)).upper()

    if explicit_project_id:
        norm_explicit = normalize_project_id(explicit_project_id)
        if norm_explicit:
            return norm_explicit, region

    if isinstance(target, dict):
        pid = normalize_project_id(
            target.get("projectId")
            or target.get("project_id")
            or target.get("projectGuid")
            or target.get("project_guid")
        )
        if pid:
            return pid, region

    if isinstance(target, str):
        raw = target.strip()
        parsed = urllib.parse.urlparse(raw)
        proj_match = re.search(r"/projects/([0-9a-fA-F\-]{36}|b\.[0-9a-fA-F\-]{36})", parsed.path)
        if proj_match:
            norm = normalize_project_id(proj_match.group(1))
            if norm:
                return norm, region
        qs = urllib.parse.parse_qs(parsed.query)
        for qk in ("projectGuid", "projectId", "project_id"):
            if qk in qs and qs[qk]:
                norm = normalize_project_id(qs[qk][0])
                if norm:
                    return norm, region

    raise ValueError(
        "Target must include an ACC Project ID (pass a full ACC browser URL containing `/projects/<projectId>` "
        "or supply `project_id` explicitly) to verify Project Administrator permissions."
    )


def get_admin_2legged_token(
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
) -> str:
    """Obtain and cache a 2-legged APS OAuth token with `account:read data:read` scope."""
    cid, csecret = (
        (client_id, client_secret)
        if (client_id and client_secret)
        else config.get_aps_credentials()
    )
    if not cid or not csecret:
        raise RuntimeError("Server is missing APS_CLIENT_ID / APS_CLIENT_SECRET configuration.")

    now = time.time()
    cached = _ADMIN_2LO_TOKEN_CACHE.get(cid)
    if cached and now < cached[1]:
        return cached[0]

    b64_auth = base64.b64encode(f"{cid}:{csecret}".encode("utf-8")).decode("ascii")
    form_data = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "scope": "account:read data:read",
        }
    ).encode("utf-8")

    status, resp = api_request(
        "POST",
        f"{APS_BASE_URL}/authentication/v2/token",
        data=form_data,
        headers={
            "Authorization": f"Basic {b64_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    if status != 200 or not isinstance(resp, dict) or "access_token" not in resp:
        raise RuntimeError(f"Failed to obtain 2-legged account:read token ({status}): {resp}")

    tok = str(resp["access_token"])
    expires_in = int(resp.get("expires_in", 3599))
    _ADMIN_2LO_TOKEN_CACHE[cid] = (tok, now + max(60, expires_in - 60))
    return tok


def _verify_optional_hub_pinning(
    clean_project_id: str,
    region: str,
    token_2lo: str,
) -> tuple[bool, Optional[str]]:
    expected_hub_id = config.get_aps_hub_id()
    if not expected_hub_id:
        return True, None

    now = time.time()
    cached_hub = _PROJECT_HUB_CACHE.get(clean_project_id.lower())
    if cached_hub and now < cached_hub[1]:
        actual_hub = cached_hub[0]
    else:
        st, proj_resp = api_request(
            "GET",
            f"{CONSTRUCTION_ADMIN_V1_URL}/projects/{urllib.parse.quote(clean_project_id, safe='')}",
            token=token_2lo,
            headers={"Region": region.upper()},
        )
        if st != 200 or not isinstance(proj_resp, dict):
            return (
                False,
                f"Could not verify ACC Hub ownership for project '{clean_project_id}' (HTTP {st}).",
            )
        raw_acc_id = str(proj_resp.get("accountId") or "").strip()
        actual_hub = normalize_project_id(raw_acc_id) or ""
        if actual_hub:
            _PROJECT_HUB_CACHE[clean_project_id.lower()] = (actual_hub, now + ADMIN_CACHE_TTL_SECONDS)

    if not actual_hub or actual_hub.lower() != expected_hub_id.lower():
        return (
            False,
            f"ACC project '{clean_project_id}' does not belong to the authorized APS_HUB_ID '{expected_hub_id}'.",
        )
    return True, None


def verify_project_admin(
    project_id: str,
    caller_email: str,
    region: str = "US",
) -> tuple[bool, Optional[str]]:
    """Verify that `caller_email` is an active Project Administrator (`accessLevels.projectAdmin == true`)
    on ACC project `project_id` via `GET /construction/admin/v1/projects/{projectId}/users`.
    """
    clean_pid = normalize_project_id(project_id)
    if not clean_pid:
        return False, "Missing ACC project ID for Project Administrator check."

    norm_email = caller_email.strip().lower()
    norm_region = (region or "US").upper()
    cache_key = (clean_pid.lower(), norm_email, norm_region)
    now = time.time()

    token_2lo = get_admin_2legged_token()

    hub_ok, hub_err = _verify_optional_hub_pinning(clean_pid, norm_region, token_2lo)
    if not hub_ok:
        return False, hub_err

    cached = _PROJECT_ADMIN_CACHE.get(cache_key)
    if cached and now < cached[1]:
        if cached[0]:
            return True, None
        return (
            False,
            f"User '{caller_email}' is not an active Project Administrator on ACC project '{clean_pid}'. "
            "(If you are an ACC Hub/Account Admin, join this project in ACC first to activate Project Admin access.)",
        )

    query = urllib.parse.urlencode({"filter[email]": norm_email})
    url = f"{CONSTRUCTION_ADMIN_V1_URL}/projects/{urllib.parse.quote(clean_pid, safe='')}/users?{query}"
    st, resp = api_request(
        "GET",
        url,
        token=token_2lo,
        headers={"Region": norm_region},
    )

    is_admin = False
    if st == 200 and isinstance(resp, dict):
        users = resp.get("results")
        if not isinstance(users, list):
            users = resp.get("data") if isinstance(resp.get("data"), list) else []
        for u in users:
            if not isinstance(u, dict):
                continue
            u_email = str(u.get("email") or "").strip().lower()
            if u_email and u_email != norm_email:
                continue
            status_val = str(u.get("status") or "").strip().lower()
            access_levels = u.get("accessLevels") or {}
            if status_val == "active" and access_levels.get("projectAdmin") is True:
                is_admin = True
                break

    _PROJECT_ADMIN_CACHE[cache_key] = (is_admin, now + ADMIN_CACHE_TTL_SECONDS)
    if is_admin:
        return True, None

    return (
        False,
        f"User '{caller_email}' is not an active Project Administrator on ACC project '{clean_pid}'. "
        "(If you are an ACC Hub/Account Admin, join this project in ACC first to activate Project Admin access.)",
    )


def extract_hook_project_context(hook: dict[str, Any]) -> Optional[tuple[str, str]]:
    """Extract `(clean_project_id, region)` stored on a webhook's `hookAttribute`."""
    attr = hook.get("hookAttribute") or {}
    if not isinstance(attr, dict):
        return None
    raw_pid = attr.get("projectId") or attr.get("projectGuid")
    clean_pid = normalize_project_id(raw_pid)
    if not clean_pid:
        model_val = attr.get("model")
        try:
            clean_pid, _ = extract_project_context(model_val)
        except ValueError:
            return None
    region = str(hook.get("region") or attr.get("region") or detect_region(hook)).upper()
    return clean_pid, region


def filter_webhooks_for_caller(
    hooks: list[dict[str, Any]],
    caller_email: str,
) -> list[dict[str, Any]]:
    """Filter `hooks` concurrently so the caller only sees webhooks on projects where they are `projectAdmin`."""
    unique_projects: dict[tuple[str, str], Optional[tuple[str, str]]] = {}
    hook_contexts: list[Optional[tuple[str, str]]] = []

    for h in hooks:
        ctx = extract_hook_project_context(h)
        hook_contexts.append(ctx)
        if ctx is not None:
            unique_projects[(ctx[0].lower(), ctx[1])] = ctx

    if not unique_projects:
        return []

    allowed_keys: set[tuple[str, str]] = set()

    def _check_one(item: tuple[tuple[str, str], Optional[tuple[str, str]]]) -> Optional[tuple[str, str]]:
        key, ctx = item
        if ctx is None:
            return None
        ok, _ = verify_project_admin(ctx[0], caller_email, region=ctx[1])
        return key if ok else None

    max_workers = min(8, len(unique_projects))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for res in pool.map(_check_one, unique_projects.items()):
            if res is not None:
                allowed_keys.add(res)

    return [
        h
        for h, ctx in zip(hooks, hook_contexts)
        if ctx is not None and (ctx[0].lower(), ctx[1]) in allowed_keys
    ]


def record_workitem_owner(
    workitem_id: str,
    caller_sub: str,
    project_id: str,
    region: str = "US",
) -> None:
    clean_pid = normalize_project_id(project_id) or project_id
    now = time.time()
    expired = [k for k, v in _WORKITEM_OWNERS.items() if (now - v[3]) > WORKITEM_OWNER_TTL_SECONDS]
    for k in expired:
        _WORKITEM_OWNERS.pop(k, None)

    _WORKITEM_OWNERS[workitem_id] = (caller_sub, clean_pid, region.upper(), now)
    while len(_WORKITEM_OWNERS) > WORKITEM_OWNER_MAX_ENTRIES:
        _WORKITEM_OWNERS.popitem(last=False)


def verify_workitem_access(
    workitem_id: str,
    caller: CallerPrincipal,
    *,
    fallback_project_id: Optional[str] = None,
    fallback_region: str = "US",
) -> tuple[bool, Optional[str]]:
    """Verify `caller` may poll or download `workitem_id`:
    1. Submitting `caller.sub` matches recorded WorkItem owner, OR
    2. Caller is an active `projectAdmin` on the WorkItem's ACC project.
    """
    entry = _WORKITEM_OWNERS.get(workitem_id)
    if entry is not None:
        owner_sub, pid, reg, ts = entry
        if (time.time() - ts) <= WORKITEM_OWNER_TTL_SECONDS:
            if caller.sub == owner_sub:
                return True, None
            return verify_project_admin(pid, caller.email, region=reg)

    if fallback_project_id:
        return verify_project_admin(fallback_project_id, caller.email, region=fallback_region)

    return (
        False,
        f"Not authorized to access WorkItem '{workitem_id}' (owner mismatch or unknown project context; "
        "pass `?project_id=<acc_project_id>` if polling across server restarts).",
    )
