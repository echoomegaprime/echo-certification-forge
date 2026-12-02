"""The worker claim heartbeat must survive a briefly busy database.

Production (2026-12-02): a claim taken at 19:46:44Z with a 30 s lease recorded no renewal;
the claim was recovered at 19:50:53Z and the run requeued in a state no retry could claim.
The heartbeat thread used to stop for good on the first storage error.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest

from echo_certification_forge import run_worker
from echo_certification_forge.run_worker import _ClaimHeartbeat
from echo_certification_forge.subscriber import SubscriberError


class _Governance:
    """Stands in for SubscriberGovernance: scripted heartbeat outcomes, then success."""

    def __init__(self, outcomes, *, interval=0.02, lease=0.6):
        self.policy = SimpleNamespace(
            worker_heartbeat_interval_seconds=interval,
            worker_claim_lease_seconds=lease,
        )
        self._outcomes = list(outcomes)
        self.calls = 0
        self.renewed = 0
        self._lock = threading.Lock()

    def heartbeat_worker_claim(self, claim):
        with self._lock:
            self.calls += 1
            outcome = self._outcomes.pop(0) if self._outcomes else None
        if outcome is not None:
            raise outcome
        with self._lock:
            self.renewed += 1
        return "lease"

    def assert_worker_claim_active(self, claim):
        return None


@pytest.fixture(autouse=True)
def _fast_retry(monkeypatch):
    monkeypatch.setattr(run_worker, "_HEARTBEAT_RETRY_SECONDS", 0.01)


def _run_for(heartbeat: _ClaimHeartbeat, seconds: float) -> None:
    heartbeat.start()
    time.sleep(seconds)
    heartbeat.stop()


def _claim():
    return SimpleNamespace(run_id="cert_test")


def test_transient_storage_errors_do_not_end_the_heartbeat():
    busy = [sqlite3.OperationalError("database is locked")] * 3
    governance = _Governance(busy)
    heartbeat = _ClaimHeartbeat(governance, _claim())
    _run_for(heartbeat, 0.3)
    assert governance.renewed >= 1, "heartbeat never renewed after the database recovered"
    heartbeat.assert_active()  # must not raise


def test_oserror_is_retried_too():
    governance = _Governance([OSError("temporarily unavailable")] * 2)
    heartbeat = _ClaimHeartbeat(governance, _claim())
    _run_for(heartbeat, 0.3)
    assert governance.renewed >= 1
    heartbeat.assert_active()


def test_storage_failure_past_the_retry_window_is_reported():
    governance = _Governance([sqlite3.OperationalError("locked")] * 10_000, lease=0.15)
    heartbeat = _ClaimHeartbeat(governance, _claim())
    _run_for(heartbeat, 0.5)
    assert governance.renewed == 0
    assert governance.calls > 1, "should have retried before giving up"
    with pytest.raises(SubscriberError) as caught:
        heartbeat.assert_active()
    assert caught.value.code == "worker_run_heartbeat_storage_failed"


def test_lost_storage_is_reported_within_a_third_of_the_lease():
    governance = _Governance([sqlite3.OperationalError("locked")] * 10_000, lease=0.9)
    heartbeat = _ClaimHeartbeat(governance, _claim())
    heartbeat.start()
    time.sleep(0.5)  # past lease / 3 (0.3 s), well short of the lease (0.9 s)
    try:
        with pytest.raises(SubscriberError):
            heartbeat.assert_active()
    finally:
        heartbeat.stop()


def test_governance_refusal_is_final_and_not_retried():
    governance = _Governance([SubscriberError(409, "worker_run_claim_inactive")])
    heartbeat = _ClaimHeartbeat(governance, _claim())
    _run_for(heartbeat, 0.2)
    assert governance.calls == 1
    with pytest.raises(SubscriberError) as caught:
        heartbeat.assert_active()
    assert caught.value.code == "worker_run_claim_inactive"


def test_healthy_heartbeat_keeps_its_normal_interval():
    governance = _Governance([], interval=0.05)
    heartbeat = _ClaimHeartbeat(governance, _claim())
    _run_for(heartbeat, 0.28)
    assert 3 <= governance.renewed <= 6
