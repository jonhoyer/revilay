"""
Structured JSON audit logging and per-request `correlationId` (`X-Request-ID`) propagation
for Cloud Logging, Azure Log Analytics, and AWS CloudWatch Insights.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from datetime import datetime, timezone
import json
import logging
import re
from typing import Any, Optional
import uuid

AUDIT_LOGGER_NAME = "revilay.audit"
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{4,64}$")

_correlation_id_var: ContextVar[str] = ContextVar("revilay_correlation_id", default="")
_AUDIT_BUFFER_FOR_TESTS: list[dict[str, Any]] = []


def generate_correlation_id(incoming_header: Optional[str] = None) -> str:
    if incoming_header and _SAFE_REQUEST_ID_RE.fullmatch(incoming_header.strip()):
        return incoming_header.strip()
    return uuid.uuid4().hex[:16]


def set_correlation_id(cid: str) -> Token[str]:
    return _correlation_id_var.set(cid)


def reset_correlation_id(token: Token[str]) -> None:
    _correlation_id_var.reset(token)


def get_correlation_id() -> str:
    current = _correlation_id_var.get()
    if current:
        return current
    fresh = generate_correlation_id()
    _correlation_id_var.set(fresh)
    return fresh


def clear_recent_audit_events() -> None:
    _AUDIT_BUFFER_FOR_TESTS.clear()


def get_recent_audit_events() -> list[dict[str, Any]]:
    return list(_AUDIT_BUFFER_FOR_TESTS)


def emit_audit_event(
    event: str,
    outcome: str,
    *,
    caller_sub: Optional[str] = None,
    caller_email: Optional[str] = None,
    project_id: Optional[str] = None,
    resource: Optional[str] = None,
    script_update_mode: Optional[str] = None,
    client_ip: Optional[str] = None,
    detail: Optional[str] = None,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Emit a single-line structured JSON audit record to `revilay.audit`."""
    record: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "correlationId": get_correlation_id(),
        "event": event,
        "outcome": outcome,
    }
    if caller_sub:
        record["callerSub"] = caller_sub
    if caller_email:
        record["callerEmail"] = caller_email
    if project_id:
        record["projectId"] = project_id
    if resource:
        record["resource"] = resource
    if script_update_mode:
        record["scriptUpdateMode"] = script_update_mode
    if client_ip:
        record["clientIp"] = client_ip
    if detail:
        record["detail"] = detail
    if extra:
        record.update(extra)

    _AUDIT_BUFFER_FOR_TESTS.append(record)
    if len(_AUDIT_BUFFER_FOR_TESTS) > 200:
        del _AUDIT_BUFFER_FOR_TESTS[:-200]

    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    level = logging.WARNING if outcome in ("denied", "rejected", "error") else logging.INFO
    logger.log(level, json.dumps(record, separators=(",", ":")))
    return record
