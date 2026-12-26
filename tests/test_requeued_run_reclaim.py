"""A run requeued after a lapsed claim must be claimable again.

Production, 2026-10-09 to 2026-12-02: 12 runs stuck in QUEUED. In each, the first attempt
acquired the target and rewrote the run's identity, lost its claim before the reservation
was updated, and was requeued; every retry was then refused with
worker_run_binding_conflict because the run held the acquired digest and the reservation
the declared one.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta

from echo_certification_forge.acquisition import AcquiredTarget
from echo_certification_forge.canonical import canonical_json, sha256_json
from echo_certification_forge.intake import SubmitRequest
from echo_certification_forge.models import (
    RunState,
    TargetIdentity,
    declared_target_identity_digest,
)
from echo_certification_forge.run_worker import _worker_environment, run
from echo_certification_forge.signing import Ed25519VerdictSigner
from echo_certification_forge.subscriber import SubscriberError

from test_p7_subscriber_governance import _digest, _headers, _project, _provision, _stack

SOURCE_COMMIT = "a" * 40
REPOSITORY = "https://github.com/echo/example.git"
REFERENCE = f"{REPOSITORY}@{SOURCE_COMMIT}"


def _submit_and_lose_the_first_claim(tmp_path, manifest, monkeypatch, slug):
    """Submit an exact-commit git run, then fail attempt 1 the way production did."""
    store, governance, client = _stack(tmp_path, manifest)
    org = _provision(governance, slug, plan_code="professional")
    project = _project(client, org.organization_id, org.bootstrap_api_key, slug=slug)
    assert project.status_code == 201
    source = tmp_path / "source"
    source.mkdir()
    marker = tmp_path / "executed"
    (source / "journey.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('executed', encoding='utf-8')\n",
        encoding="utf-8",
    )
    artifact_sha256 = _digest("verified-acquired-git-tree")
    environment = _worker_environment()
    payload = {
        "tenant_id": org.organization_id,
        "project_id": project.json()["project_id"],
        "target": {
            "target_type": "git",
            "identity_digest": declared_target_identity_digest(
                org.organization_id, "git", None, SOURCE_COMMIT, REFERENCE
            ),
            "reference": REFERENCE,
            "source_commit": SOURCE_COMMIT,
            "url": REPOSITORY,
            "ref": SOURCE_COMMIT,
        },
        "environment": {
            "identity_digest": environment.identity_digest,
            "runner_image_digest": "sha256:" + environment.runner_image_sha256,
        },
        "policy_version": manifest.manifest_id,
        "idempotency_key": f"{slug}-0001",
        "journey": [sys.executable, "journey.py"],
    }
    response = client.post(
        "/v1/certifications",
        headers=_headers(org.organization_id, org.bootstrap_api_key),
        json=payload,
    )
    assert response.status_code == 201, response.text
    run_id = response.json()["run_id"]
    spec = SubmitRequest.model_validate(payload).target.worker_spec()
    monkeypatch.setattr(
        "echo_certification_forge.run_worker.acquire_target",
        lambda _spec, _dest: AcquiredTarget(
            source, "git", REFERENCE, artifact_sha256, SOURCE_COMMIT
        ),
    )

    def attempt():
        return run(
            run_id,
            org.organization_id,
            spec,
            store=store,
            manifest=manifest,
            signer=Ed25519VerdictSigner.generate(),
            subscribers=governance,
            journey=[sys.executable, "journey.py"],
        )

    def lapsed(*_args, **_kwargs):
        raise SubscriberError(409, "worker_run_claim_inactive")

    # Attempt 1: the store rewrites the run's identity, then the claim is found lapsed.
    with monkeypatch.context() as first:
        first.setattr(governance, "reconcile_worker_target_identity", lapsed)
        first.setattr(governance, "fail_worker_execution", lapsed)
        result = attempt()
    assert result["error"] == "target_reconciliation_failed"
    assert result["detail"] == "worker_run_claim_inactive"
    assert not marker.exists()
    # The lease runs out; the next claim attempt recovers and requeues the run.
    lease = governance.policy.worker_claim_lease_seconds
    monkeypatch.setattr(
        governance, "_clock", lambda: datetime.now(UTC) + timedelta(seconds=lease + 60)
    )
    acquired = TargetIdentity(
        tenant_id=org.organization_id,
        target_type="git",
        canonical_ref=REFERENCE,
        artifact_sha256=artifact_sha256,
        source_commit=SOURCE_COMMIT,
    )
    return store, governance, org, run_id, attempt, marker, acquired


def _audit_actions(db_path, run_id):
    with sqlite3.connect(db_path) as connection:
        return [
            row[0]
            for row in connection.execute(
                "SELECT action FROM subscriber_audit_events WHERE resource_id = ? "
                "ORDER BY created_at, rowid",
                (run_id,),
            )
        ]


def test_requeued_run_with_verified_acquired_identity_is_claimed_and_completes(
    tmp_path, manifest, monkeypatch
):
    store, governance, org, run_id, attempt, marker, acquired = (
        _submit_and_lose_the_first_claim(tmp_path, manifest, monkeypatch, "reclaim-ok")
    )
    drifted = store.get_run(run_id, org.organization_id)
    assert drifted["state"] == RunState.QUEUED.value
    assert drifted["target_identity_digest"] == acquired.identity_digest  # the drift

    result = attempt()

    assert result.get("error") is None, (result.get("error"), result.get("detail"))
    assert result["state"] == RunState.COMPLETED.value
    assert result["signed"] is True
    assert marker.exists()
    final = store.get_run(run_id, org.organization_id)
    assert json.loads(final["target_identity_json"]) == acquired.to_dict()
    actions = _audit_actions(store.db_path, run_id)
    assert "certification.worker_claim_prior_reconciliation_accepted" in actions


def test_requeued_run_whose_stored_identity_does_not_match_the_commitment_is_refused(
    tmp_path, manifest, monkeypatch
):
    store, governance, org, run_id, attempt, marker, acquired = (
        _submit_and_lose_the_first_claim(tmp_path, manifest, monkeypatch, "reclaim-bad")
    )
    forged = dict(acquired.to_dict())
    forged["source_commit"] = "b" * 40  # not the commit the dispatch committed to
    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE runs SET target_identity_json = ?, target_identity_digest = ? "
            "WHERE run_id = ? AND tenant_id = ?",
            (canonical_json(forged), sha256_json(forged), run_id, org.organization_id),
        )

    result = attempt()

    assert result["error"] == "subscriber_worker_claim_denied"
    assert result["detail"] == "worker_run_binding_conflict"
    assert not marker.exists()
    assert store.latest_signed_verdict(run_id, org.organization_id) is None
    assert "certification.worker_claim_prior_reconciliation_accepted" not in _audit_actions(
        store.db_path, run_id
    )
