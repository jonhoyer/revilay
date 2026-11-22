"""
Production security middlewares and guards for `revilay`:
  1. `MaxBodySizeMiddleware`              : Enforces 1 MB max HTTP request body (`413 Payload Too Large`)
  2. `SecurityHeadersMiddleware`          : Injects `X-Request-ID`, `nosniff`, `DENY`, and `no-store` headers
  3. `validate_safe_https_url`            : Blocks SSRF (`http://`, loopback, private, link-local, cloud metadata IPs)
  4. `check_and_record_webhook_delivery`  : Blocks stale timestamps & replayed `sha256(raw_body)` webhook deliveries
"""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import ipaddress
import json
import logging
import socket
import time
from typing import Any, Optional
import urllib.parse

from revit_da_runner import (
    api_request,
    ensure_state_bucket,
    get_signed_s3_download_url,
    upload_bytes_to_oss,
)

from . import audit, config, sync_guard

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
WEBHOOK_REPLAY_STATE_KEY = "webhook_replay_state.json"
WEBHOOK_REPLAY_TTL_SECONDS = 86400  # 24 hours
WEBHOOK_REPLAY_MAX_ENTRIES = 2048
RATE_LIMIT_MAX_TRACKED_IPS = 4096

_SEEN_WEBHOOK_DELIVERIES: OrderedDict[str, float] = OrderedDict()
_REPLAY_STATE_LOADED = False
_IP_TOKEN_BUCKETS: OrderedDict[str, tuple[float, float]] = OrderedDict()


class _PayloadTooLargeError(Exception):
    pass


class SSRFValidationError(ValueError):
    """Raised when an outbound URL fails HTTPS or private/metadata IP validation."""


class SecurityHeadersMiddleware:
    """Pure ASGI middleware assigning `X-Request-ID` (`correlationId`) and hardening response headers."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming_req_id = None
        for k, v in scope.get("headers") or ():
            if k.lower() == b"x-request-id":
                incoming_req_id = v.decode("latin-1", errors="ignore")
                break

        cid = audit.generate_correlation_id(incoming_req_id)
        scope.setdefault("state", {})["correlation_id"] = cid
        ctx_token = audit.set_correlation_id(cid)

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers") or [])
                existing_names = {k.lower() for k, _ in raw_headers}
                security_pairs = [
                    (b"x-request-id", cid.encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"cache-control", b"no-store"),
                ]
                for name, value in security_pairs:
                    if name not in existing_names:
                        raw_headers.append((name, value))
                message = dict(message, headers=raw_headers)
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            audit.reset_correlation_id(ctx_token)


class MaxBodySizeMiddleware:
    """Pure ASGI middleware rejecting payloads larger than `MAX_REQUEST_BODY_BYTES` with HTTP `413`."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def _send_413(self, send: Any, max_bytes: int) -> None:
        cid = audit.get_correlation_id()
        body = json.dumps(
            {
                "status": "error",
                "error": f"Request payload exceeds maximum allowed size ({max_bytes} bytes).",
                "correlationId": cid,
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = config.get_max_request_body_bytes()
        for k, v in scope.get("headers") or ():
            if k.lower() == b"content-length":
                try:
                    if int(v.decode("ascii").strip()) > max_bytes:
                        await self._send_413(send, max_bytes)
                        return
                except ValueError:
                    pass
                break

        total_received = 0
        response_started = False

        async def guarded_receive() -> dict[str, Any]:
            nonlocal total_received
            msg = await receive()
            if msg["type"] == "http.request":
                chunk = msg.get("body") or b""
                total_received += len(chunk)
                if total_received > max_bytes:
                    raise _PayloadTooLargeError()
            return msg

        async def tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except _PayloadTooLargeError:
            if not response_started:
                await self._send_413(send, max_bytes)


class RateLimitMiddleware:
    """Bounded in-memory per-IP token-bucket rate limiter protecting self-hosted & direct deployments.
    Exempts liveness probes (`/health`, `/healthz`, `/api/health`) and can be tuned via `RATE_LIMIT_PER_MINUTE`.
    """

    _EXEMPT_PATHS = {"/health", "/healthz", "/api/health"}

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        rpm = config.get_rate_limit_per_minute()
        path = scope.get("path") or ""
        if rpm <= 0 or path in self._EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return

        client_ip = None
        for k, v in scope.get("headers") or ():
            if k.lower() == b"x-forwarded-for":
                client_ip = v.decode("latin-1", errors="ignore").split(",")[0].strip()
                break
        if not client_ip:
            client_tuple = scope.get("client")
            client_ip = client_tuple[0] if client_tuple else "unknown"

        now = time.monotonic()
        refill_per_sec = rpm / 60.0
        burst_capacity = float(max(10, rpm // 2))

        entry = _IP_TOKEN_BUCKETS.get(client_ip)
        if entry is None:
            tokens = burst_capacity - 1.0
            _IP_TOKEN_BUCKETS[client_ip] = (tokens, now)
            while len(_IP_TOKEN_BUCKETS) > RATE_LIMIT_MAX_TRACKED_IPS:
                _IP_TOKEN_BUCKETS.popitem(last=False)
        else:
            prev_tokens, prev_ts = entry
            replenished = min(burst_capacity, prev_tokens + (now - prev_ts) * refill_per_sec)
            if replenished < 1.0:
                retry_after = max(1, int((1.0 - replenished) / refill_per_sec) + 1)
                cid = audit.get_correlation_id()
                body = json.dumps(
                    {
                        "status": "error",
                        "error": "Too many requests. Please slow down.",
                        "correlationId": cid,
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                            (b"retry-after", str(retry_after).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            _IP_TOKEN_BUCKETS[client_ip] = (replenished - 1.0, now)
            _IP_TOKEN_BUCKETS.move_to_end(client_ip)

        await self.app(scope, receive, send)


def reset_rate_limit_cache() -> None:
    _IP_TOKEN_BUCKETS.clear()


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return False


def validate_safe_https_url(url: str, *, field_name: str = "url") -> str:
    """Validate that `url` uses `https://` and does not resolve to loopback, private,
    link-local, multicast, CGNAT, or cloud-metadata (`169.254.169.254`) IP addresses.
    """
    if not url or not isinstance(url, str):
        raise SSRFValidationError(f"Invalid empty URL in '{field_name}'.")

    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise SSRFValidationError(
            f"Rejected URL in '{field_name}': only 'https://' URLs are allowed (got '{scheme or 'none'}://')."
        )

    if parsed.username or parsed.password:
        raise SSRFValidationError(f"Rejected URL in '{field_name}': embedded URL credentials are not allowed.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFValidationError(f"Rejected URL in '{field_name}': missing hostname.")

    if hostname in ("localhost", "metadata.google.internal", "metadata", "instance-data"):
        raise SSRFValidationError(f"Rejected URL in '{field_name}': forbidden internal hostname '{hostname}'.")

    # Direct IP literal check before DNS lookup
    try:
        literal_ip = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_forbidden_ip(literal_ip):
            raise SSRFValidationError(
                f"Rejected URL in '{field_name}': IP address '{literal_ip}' is in a private, loopback, or metadata range."
            )
        return cleaned

    port = parsed.port or 443
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFValidationError(f"Rejected URL in '{field_name}': could not resolve hostname '{hostname}' ({exc}).") from exc

    if not addr_infos:
        raise SSRFValidationError(f"Rejected URL in '{field_name}': hostname '{hostname}' resolved to no addresses.")

    for info in addr_infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_forbidden_ip(ip_obj):
            raise SSRFValidationError(
                f"Rejected URL in '{field_name}': hostname '{hostname}' resolved to restricted address '{ip_str}'."
            )

    return cleaned


def _looks_like_url_scheme(val: str) -> bool:
    s = val.strip().lower()
    return (
        s.startswith(("http://", "https://", "file://", "ftp://", "gopher://", "dict://"))
    )


def validate_pipeline_urls(
    *,
    script: Any = None,
    extra_files: Any = None,
    on_complete_url: Optional[str] = None,
    callback_url: Optional[str] = None,
) -> None:
    """Validate all external URLs supplied to `/api/run`, `/api/webhooks`, or `/api/webhook` against SSRF."""
    if isinstance(script, str):
        s_strip = script.strip()
        if "\n" not in s_strip and "\r" not in s_strip and _looks_like_url_scheme(s_strip):
            validate_safe_https_url(s_strip, field_name="script")

    if extra_files is not None:
        _validate_extra_files_urls(extra_files)

    if on_complete_url is not None and str(on_complete_url).strip():
        validate_safe_https_url(str(on_complete_url), field_name="on_complete_url")

    if callback_url is not None and str(callback_url).strip():
        validate_safe_https_url(str(callback_url), field_name="callback_url")


def _validate_extra_files_urls(extra_files: Any) -> None:
    if isinstance(extra_files, str):
        if _looks_like_url_scheme(extra_files):
            validate_safe_https_url(extra_files, field_name="extra_files")
        return
    if isinstance(extra_files, dict):
        if "downloadUrl" in extra_files and isinstance(extra_files["downloadUrl"], str):
            if _looks_like_url_scheme(extra_files["downloadUrl"]):
                validate_safe_https_url(extra_files["downloadUrl"], field_name="extra_files.downloadUrl")
            return
        for _k, v in extra_files.items():
            if isinstance(v, str) and _looks_like_url_scheme(v):
                validate_safe_https_url(v, field_name="extra_files")
        return
    if isinstance(extra_files, (list, tuple)):
        for item in extra_files:
            _validate_extra_files_urls(item)


def reset_webhook_replay_cache() -> None:
    global _REPLAY_STATE_LOADED
    _SEEN_WEBHOOK_DELIVERIES.clear()
    _REPLAY_STATE_LOADED = False


def _load_replay_state_from_oss(token_2legged: Optional[str], client_id: Optional[str]) -> None:
    global _REPLAY_STATE_LOADED
    if _REPLAY_STATE_LOADED or not token_2legged or not client_id:
        return
    _REPLAY_STATE_LOADED = True
    try:
        bucket_key = ensure_state_bucket(token_2legged, client_id)
        signed_url = get_signed_s3_download_url(
            token_2legged, bucket_key, WEBHOOK_REPLAY_STATE_KEY, allow_404=True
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
                    now = time.time()
                    for k, ts in loaded.items():
                        if isinstance(ts, (int, float)) and (now - float(ts)) <= WEBHOOK_REPLAY_TTL_SECONDS:
                            _SEEN_WEBHOOK_DELIVERIES[str(k)] = float(ts)
    except Exception as exc:
        logging.warning("Could not load webhook replay cache from OSS: %s", exc)


def _save_replay_state_to_oss(token_2legged: Optional[str], client_id: Optional[str]) -> None:
    if not token_2legged or not client_id:
        return
    try:
        bucket_key = ensure_state_bucket(token_2legged, client_id)
        recent_items = list(_SEEN_WEBHOOK_DELIVERIES.items())[-256:]
        data_bytes = json.dumps(dict(recent_items)).encode("utf-8")
        upload_bytes_to_oss(
            token_2legged,
            bucket_key,
            WEBHOOK_REPLAY_STATE_KEY,
            data_bytes,
            label="webhook replay dedup state",
        )
    except Exception as exc:
        logging.warning("Could not save webhook replay cache to OSS: %s", exc)


def _extract_webhook_event_timestamp(body_dict: dict[str, Any]) -> Optional[float]:
    payload = body_dict.get("payload")
    if isinstance(payload, dict):
        for field in ("time", "syncTime", "publishedTime", "modifiedTime", "createTime"):
            val = payload.get(field)
            if isinstance(val, str):
                parsed = sync_guard.parse_iso_timestamp(val)
                if parsed is not None:
                    return parsed
            elif isinstance(val, (int, float)) and val > 1_000_000_000:
                # Support epoch seconds or epoch milliseconds
                return float(val) / 1000.0 if val > 100_000_000_000 else float(val)
    top_ts = body_dict.get("timestamp")
    if isinstance(top_ts, str):
        return sync_guard.parse_iso_timestamp(top_ts)
    return None


def check_and_record_webhook_delivery(
    raw_body: bytes,
    body_dict: dict[str, Any],
    *,
    token_2legged: Optional[str] = None,
    client_id: Optional[str] = None,
) -> tuple[bool, Optional[str], int]:
    """Enforce Door 2 webhook timestamp freshness and `sha256(raw_body)` anti-replay deduplication.

    Returns `(allowed_to_process, status_or_error_reason, http_status_code)`.
    """
    now = time.time()
    max_age = config.get_webhook_max_age_seconds()

    event_ts = _extract_webhook_event_timestamp(body_dict)
    if event_ts is not None:
        age = now - event_ts
        if age > max_age:
            return (
                False,
                f"Rejected stale webhook delivery (event timestamp is {int(age)}s old > {max_age}s limit).",
                401,
            )
        if age < -300:
            return (
                False,
                "Rejected webhook delivery with timestamp more than 300s in the future.",
                401,
            )

    _load_replay_state_from_oss(token_2legged, client_id)

    # Evict expired entries
    expired_keys = [
        k for k, ts in _SEEN_WEBHOOK_DELIVERIES.items() if (now - ts) > WEBHOOK_REPLAY_TTL_SECONDS
    ]
    for k in expired_keys:
        _SEEN_WEBHOOK_DELIVERIES.pop(k, None)

    digest = hashlib.sha256(raw_body).hexdigest()
    if digest in _SEEN_WEBHOOK_DELIVERIES:
        return False, "duplicate_ignored", 200

    _SEEN_WEBHOOK_DELIVERIES[digest] = now
    while len(_SEEN_WEBHOOK_DELIVERIES) > WEBHOOK_REPLAY_MAX_ENTRIES:
        _SEEN_WEBHOOK_DELIVERIES.popitem(last=False)

    _save_replay_state_to_oss(token_2legged, client_id)
    return True, None, 200
