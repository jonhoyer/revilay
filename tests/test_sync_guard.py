from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from revilay import sync_guard


def test_sync_guard_state_machine_transitions(monkeypatch: pytest.MonkeyPatch):
    saved_snapshots: list[dict] = []

    monkeypatch.setattr(sync_guard, "ensure_state_bucket", lambda *_a, **_kw: "omniscript-state-test")
    monkeypatch.setattr(sync_guard, "get_signed_s3_download_url", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        sync_guard,
        "upload_bytes_to_oss",
        lambda _tok, _bkt, _key, data_bytes, **_kw: saved_snapshots.append(json.loads(data_bytes.decode("utf-8"))),
    )

    wi_state = {"status": "pending", "stats": {}}
    monkeypatch.setattr(
        sync_guard,
        "api_request",
        lambda method, url, **_kw: (200, wi_state),
    )

    model_guid = "model-guid-123"
    sync_guard.record_sync_workitem("tok-2lo", "cid", model_guid, "wi-1")
    assert len(saved_snapshots) == 1
    assert saved_snapshots[-1][model_guid]["syncConsumed"] is False

    # 1. `pending` -> skip duplicate trigger, keep syncConsumed=False
    skip, reason = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", model_guid)
    assert skip is True
    assert "pending" in (reason or "")
    assert sync_guard._RECENT_SYNC_TRIGGERS[model_guid]["syncConsumed"] is False

    # 2. `inprogress` -> skip DA's own sync, mark syncConsumed=True, and allow subsequent human sync
    wi_state["status"] = "inprogress"
    skip2, reason2 = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", model_guid)
    assert skip2 is True
    assert "in-progress" in (reason2 or "")
    assert sync_guard._RECENT_SYNC_TRIGGERS[model_guid]["syncConsumed"] is True

    # Next human sync is immediately allowed because syncConsumed is now True
    skip_human, _ = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", model_guid)
    assert skip_human is False


def test_sync_guard_post_finish_window_and_failed_workitem(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sync_guard, "ensure_state_bucket", lambda *_a, **_kw: "omniscript-state-test")
    monkeypatch.setattr(sync_guard, "get_signed_s3_download_url", lambda *_a, **_kw: None)
    monkeypatch.setattr(sync_guard, "upload_bytes_to_oss", lambda *_a, **_kw: "urn:ok")
    monkeypatch.setenv("WEBHOOK_SYNC_POST_FINISH_SECONDS", "60")

    wi_state: dict = {}
    monkeypatch.setattr(sync_guard, "api_request", lambda *_a, **_kw: (200, wi_state))

    # Case A: WorkItem finished 10s ago (.NET 7-digit fractional ISO timestamp) -> skip
    sync_guard.record_sync_workitem("tok-2lo", "cid", "m-recent", "wi-recent")
    ten_sec_ago = (datetime.now(timezone.utc) - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
    wi_state.update({"status": "success", "stats": {"timeFinished": ten_sec_ago}})

    skip_recent, _ = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", "m-recent")
    assert skip_recent is True

    # Case B: WorkItem finished 180s ago (> 60s window) -> allow human sync
    sync_guard.record_sync_workitem("tok-2lo", "cid", "m-old", "wi-old")
    three_min_ago = (datetime.now(timezone.utc) - timedelta(seconds=180)).strftime("%Y-%m-%dT%H:%M:%S.9876543Z")
    wi_state.update({"status": "success", "stats": {"timeFinished": three_min_ago}})

    skip_old, _ = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", "m-old")
    assert skip_old is False

    # Case C: WorkItem failed (`failedInstruction`) -> never synced to central, so allow human sync
    sync_guard.record_sync_workitem("tok-2lo", "cid", "m-fail", "wi-fail")
    wi_state.update({"status": "failedInstruction", "stats": {}})

    skip_fail, _ = sync_guard.check_and_consume_sync_guard("tok-2lo", "cid", "m-fail")
    assert skip_fail is False
    assert sync_guard._RECENT_SYNC_TRIGGERS["m-fail"]["syncConsumed"] is True
