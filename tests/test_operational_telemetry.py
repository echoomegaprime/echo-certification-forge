from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from echo_certification_forge.adapter_execution import (
    AdapterBundleTrustBinding,
    sign_adapter_bundle,
)
from echo_certification_forge.adapters import (
    AdapterExecutionRecord,
    AdapterIdentity,
    AdapterMaturity,
    AdapterQualityReport,
)
from echo_certification_forge.canonical import sha256_bytes, sha256_json, utc_now
from echo_certification_forge.operational_telemetry import (
    OperationalTelemetryError,
    OperationalTelemetryRegistry,
    SignedOperationalReport,
)
from echo_certification_forge.runner import (
    ControlPlaneTransportAuthority,
    RunnerCommand,
    RunnerEphemeralIdentity,
    TrustedTransportRegistry,
    create_transport_request,
)
from echo_certification_forge.service import ServiceContext, create_app
from echo_certification_forge.signing import TrustedPublicKeyRegistry
from echo_certification_forge.subscriber import (
    OrganizationStatus,
    SubscriberGovernance,
    SubscriberPolicy,
)


def _heartbeat_report(
    *,
    now=None,
    sequence: int = 1,
    response_id: str = "heartbeat-response-1",
    authority=None,
    runner=None,
    tenant_id: str = "tenant-alpha",
    runner_id: str = "runner-anvil-1",
):
    issued_at = now or utc_now()
    authority = authority or ControlPlaneTransportAuthority.generate()
    runner = runner or RunnerEphemeralIdentity.generate()
    credential = authority.issue(
        credential_id="heartbeat-credential-1",
        run_id="cert-heartbeat-1",
        tenant_id=tenant_id,
        runner_id=runner_id,
        runner_public_key_pem=runner.public_key_pem,
        scopes=(RunnerCommand.HEARTBEAT.value,),
        issued_at=issued_at,
        ttl=timedelta(minutes=10),
    )
    request = create_transport_request(
        request_id=f"heartbeat-request-{sequence}",
        credential=credential,
        nonce=f"heartbeat-nonce-{sequence:032d}",
        command=RunnerCommand.HEARTBEAT,
        sequence=sequence,
        issued_at=issued_at,
        body={"action": "heartbeat"},
    )
    response = runner.sign_response(
        response_id=response_id,
        request=request,
        status="ACCEPTED",
        body={
            "kind": "worker_heartbeat",
            "health": "HEALTHY",
            "capacity_total": 4,
            "capacity_available": 3,
            "active_run_count": 1,
            "worker_image_sha256": sha256_bytes(b"runner-image"),
        },
        issued_at=issued_at,
    )
    trusted = TrustedTransportRegistry.empty()
    trusted.add_pem(authority.public_key_pem)
    return SignedOperationalReport(credential=credential, response=response), trusted


def _adapter_record(
    adapter_id: str = "gs343",
    maturity: AdapterMaturity = AdapterMaturity.STABLE,
) -> AdapterExecutionRecord:
    identity = AdapterIdentity(
        adapter_id=adapter_id,
        version="v2",
        artifact_sha256=sha256_bytes(b"adapter"),
        configuration_sha256=sha256_bytes(b"configuration"),
        runtime_sha256=sha256_bytes(b"runtime"),
        maturity=maturity,
        provenance="signed-anvil-r5",
    )
    quality = AdapterQualityReport(
        adapter_id=adapter_id,
        passed_cases=25,
        total_cases=25,
        critical_failures=(),
        suite_sha256=sha256_bytes(b"suite"),
        evidence_ids=("gs343-r5",),
    )
    payload = {
        "identity": identity.to_dict(),
        "observed_identity_digest": identity.identity_digest,
        "quality": {
            "adapter_id": quality.adapter_id,
            "passed_cases": quality.passed_cases,
            "total_cases": quality.total_cases,
            "critical_failures": list(quality.critical_failures),
            "suite_sha256": quality.suite_sha256,
            "evidence_ids": list(quality.evidence_ids),
        },
        "execution_node": "ANVIL",
    }
    return AdapterExecutionRecord(
        identity=identity,
        observed_identity_digest=identity.identity_digest,
        quality=quality,
        execution_node="ANVIL",
        result_sha256=sha256_json(payload),
    )


def _signed_adapter_bundle(
    *,
    run_id: str,
    tenant_id: str,
    records: tuple[AdapterExecutionRecord, ...] | None = None,
):
    runner = RunnerEphemeralIdentity.generate()
    binding = AdapterBundleTrustBinding(
        registry_id="test-operational-registry",
        runner_key_id=runner.key_id,
        policy_id="test-operational-policy",
        policy_sha256=sha256_bytes(b"policy"),
        qualification_trust_pins_sha256=sha256_bytes(b"qualification-pins"),
        r5_trust_pins_sha256=sha256_bytes(b"r5-pins"),
        external_trust_pins_sha256=sha256_bytes(b"external-pins"),
    )
    return sign_adapter_bundle(
        records or (_adapter_record(),),
        run_id=run_id,
        tenant_id=tenant_id,
        trust_binding=binding,
        runner_identity=runner,
    )


def test_authenticated_heartbeat_projects_fresh_truth_and_stales(tmp_path: Path) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    report, trusted = _heartbeat_report(now=current)

    accepted = registry.ingest_worker_heartbeat(report, trusted, now=current)
    replay = registry.ingest_worker_heartbeat(report, trusted, now=current)
    fresh = registry.snapshot("tenant-alpha", now=current + timedelta(minutes=1))
    stale = registry.snapshot("tenant-alpha", now=current + timedelta(minutes=6))

    assert accepted == {"accepted": True, "idempotent": False, "runner_id": "runner-anvil-1"}
    assert replay["idempotent"] is True
    assert fresh["runner"]["health"] == "HEALTHY"
    assert fresh["runner"]["source"] == "authenticated_ed25519_worker_reports"
    assert fresh["runner"]["capacity_available"] == 3
    assert stale["runner"]["health"] == "STALE"
    assert stale["runner"]["fresh"] == 0


def test_heartbeat_rejects_untrusted_and_tampered_reports(tmp_path: Path) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    first, trusted = _heartbeat_report(now=current)
    untrusted = TrustedTransportRegistry.empty()
    with pytest.raises(OperationalTelemetryError, match="untrusted_operational_credential"):
        registry.ingest_worker_heartbeat(first, untrusted, now=current)

    tampered = first.model_copy(
        update={
            "response": first.response.model_copy(
                update={"signature_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
            )
        }
    )
    with pytest.raises(OperationalTelemetryError, match="invalid_operational_runner_signature"):
        registry.ingest_worker_heartbeat(tampered, trusted, now=current)

def test_signed_adapter_bundle_populates_tenant_scoped_registry(tmp_path: Path) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    signed = _signed_adapter_bundle(
        run_id="cert-adapter-1", tenant_id="tenant-alpha"
    )
    trusted = TrustedTransportRegistry.empty()
    trusted.add_pem(signed.control_plane_public_key_pem)
    accepted = registry.ingest_adapter_inventory(
        SignedOperationalReport(credential=signed.credential, response=signed.response),
        trusted,
        now=signed.response.issued_at,
    )
    snapshot = registry.snapshot("tenant-alpha", now=current)

    assert accepted["adapter_count"] == 1
    assert snapshot["adapters"]["inventory_status"] == "AVAILABLE"
    assert snapshot["adapters"]["maturity_status"] == "STABLE"
    assert snapshot["adapters"]["entries"][0]["adapter_id"] == "gs343"
    assert snapshot["adapters"]["entries"][0]["identity_digest"] == _adapter_record().identity.identity_digest


def test_empty_registry_is_explicitly_non_green(tmp_path: Path) -> None:
    snapshot = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3").snapshot(
        "tenant-empty"
    )
    assert snapshot["runner"]["health"] == "NO_AUTHENTICATED_HEARTBEATS"
    assert snapshot["adapters"]["inventory_status"] == "EMPTY"
    assert snapshot["adapters"]["maturity_status"] == "UNAVAILABLE"


def test_quarantine_excludes_runner_and_adapter_without_deleting_evidence(tmp_path: Path) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    heartbeat, heartbeat_trust = _heartbeat_report(now=current)
    registry.ingest_worker_heartbeat(heartbeat, heartbeat_trust, now=current)
    signed_adapter = _signed_adapter_bundle(
        run_id="cert-adapter-quarantine", tenant_id="tenant-alpha"
    )
    adapter_trust = TrustedTransportRegistry.empty()
    adapter_trust.add_pem(signed_adapter.control_plane_public_key_pem)
    registry.ingest_adapter_inventory(
        SignedOperationalReport(
            credential=signed_adapter.credential,
            response=signed_adapter.response,
        ),
        adapter_trust,
        now=signed_adapter.response.issued_at,
    )

    runner = registry.quarantine(
        "tenant-alpha",
        subject_type="runner",
        subject_id="runner-anvil-1",
        reason="investigating an image-integrity mismatch",
        actor="api_key:owner",
        now=current,
    )
    replay = registry.quarantine(
        "tenant-alpha",
        subject_type="runner",
        subject_id="runner-anvil-1",
        reason="a conflicting replay must not replace the original reason",
        actor="api_key:other",
        now=current + timedelta(seconds=1),
    )
    adapter = registry.quarantine(
        "tenant-alpha",
        subject_type="adapter",
        subject_id="gs343",
        reason="quality regression requires isolation",
        actor="api_key:owner",
        now=current,
    )
    isolated = registry.snapshot("tenant-alpha", now=current + timedelta(minutes=1))

    assert runner["idempotent"] is False
    assert replay["idempotent"] is True
    assert replay["reason"] == "investigating an image-integrity mismatch"
    assert adapter["quarantined"] is True
    assert isolated["runner"]["health"] == "QUARANTINED"
    assert isolated["runner"]["capacity_total"] == 0
    assert isolated["runner"]["entries"][0]["quarantined"] is True
    assert isolated["adapters"]["inventory_status"] == "QUARANTINED"
    assert isolated["adapters"]["total"] == 1
    assert isolated["adapters"]["available"] == 0
    assert isolated["adapters"]["entries"][0]["quarantined"] is True

    registry.release_quarantine(
        "tenant-alpha",
        subject_type="runner",
        subject_id="runner-anvil-1",
        reason="runner image was independently reverified",
        actor="api_key:owner",
        now=current + timedelta(minutes=2),
    )
    registry.release_quarantine(
        "tenant-alpha",
        subject_type="adapter",
        subject_id="gs343",
        reason="adapter quality suite passed again",
        actor="api_key:owner",
        now=current + timedelta(minutes=2),
    )
    restored = registry.snapshot("tenant-alpha", now=current + timedelta(minutes=3))
    assert restored["runner"]["health"] == "HEALTHY"
    assert restored["adapters"]["inventory_status"] == "AVAILABLE"
    assert restored["adapters"]["maturity_status"] == "STABLE"


def test_quarantine_rejects_unknown_or_inactive_subject(tmp_path: Path) -> None:
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    with pytest.raises(OperationalTelemetryError, match="operational_subject_not_found"):
        registry.quarantine(
            "tenant-alpha",
            subject_type="runner",
            subject_id="missing-runner",
            reason="unknown runners cannot create phantom quarantine state",
            actor="api_key:owner",
        )


def test_operational_key_rotation_requires_new_key_proof_and_survives_restart(
    tmp_path: Path,
) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    old_authority = ControlPlaneTransportAuthority.generate()
    new_authority = ControlPlaneTransportAuthority.generate()
    runner = RunnerEphemeralIdentity.generate()
    first, trusted = _heartbeat_report(
        now=current,
        authority=old_authority,
        runner=runner,
    )
    registry.ingest_worker_heartbeat(first, trusted, now=current)

    rotation = registry.begin_key_rotation(
        "tenant-alpha",
        old_key_id=old_authority.key_id,
        new_public_key_pem=new_authority.public_key_pem,
        overlap_seconds=600,
        reason="scheduled operational control-plane key rotation",
        actor="api_key:owner",
        trusted=trusted,
        now=current + timedelta(seconds=1),
    )
    assert rotation["state"] == "OVERLAP"
    assert rotation["new_key_id"] == new_authority.key_id
    with pytest.raises(OperationalTelemetryError, match="new_operational_key_unproven"):
        registry.finalize_key_rotation(
            "tenant-alpha",
            rotation_id=rotation["rotation_id"],
            actor="api_key:owner",
            trusted=trusted,
            now=current + timedelta(seconds=2),
        )

    proof, _unused = _heartbeat_report(
        now=current + timedelta(seconds=3),
        sequence=2,
        response_id="heartbeat-response-new-key",
        authority=new_authority,
        runner=runner,
    )
    registry.ingest_worker_heartbeat(proof, trusted, now=current + timedelta(seconds=3))
    finalized = registry.finalize_key_rotation(
        "tenant-alpha",
        rotation_id=rotation["rotation_id"],
        actor="api_key:owner",
        trusted=trusted,
        now=current + timedelta(seconds=4),
    )
    assert finalized["state"] == "FINALIZED"
    assert old_authority.key_id not in trusted.keys
    assert new_authority.key_id in trusted.keys

    restored = TrustedTransportRegistry.empty()
    restored.add_pem(old_authority.public_key_pem)
    registry.hydrate_transport_registry(restored)
    assert old_authority.key_id not in restored.keys
    assert restored.key_tenants[new_authority.key_id] == "tenant-alpha"

    old_replay, _unused = _heartbeat_report(
        now=current + timedelta(seconds=5),
        sequence=3,
        response_id="heartbeat-response-retired-key",
        authority=old_authority,
        runner=runner,
    )
    with pytest.raises(OperationalTelemetryError, match="untrusted_operational_credential"):
        registry.ingest_worker_heartbeat(
            old_replay, restored, now=current + timedelta(seconds=5)
        )


def test_operational_key_rotation_expiry_blocks_both_keys_without_proof(
    tmp_path: Path,
) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    old_authority = ControlPlaneTransportAuthority.generate()
    new_authority = ControlPlaneTransportAuthority.generate()
    trusted = TrustedTransportRegistry.empty()
    trusted.add_pem(old_authority.public_key_pem)
    rotation = registry.begin_key_rotation(
        "tenant-alpha",
        old_key_id=old_authority.key_id,
        new_public_key_pem=new_authority.public_key_pem,
        overlap_seconds=60,
        reason="prove fail-closed overlap expiry behavior",
        actor="api_key:owner",
        trusted=trusted,
        now=current,
    )

    registry.reconcile_key_rotations(trusted, now=current + timedelta(seconds=61))
    assert old_authority.key_id not in trusted.keys
    assert new_authority.key_id not in trusted.keys
    status = registry.key_rotation_status("tenant-alpha")
    assert status[0]["rotation_id"] == rotation["rotation_id"]
    assert status[0]["state"] == "BLOCKED"
    assert status[0]["proof_received"] is False


def test_durable_runner_enrollment_pins_runner_key_and_image(tmp_path: Path) -> None:
    current = utc_now()
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    authority = ControlPlaneTransportAuthority.generate()
    runner = RunnerEphemeralIdentity.generate()
    first, trusted = _heartbeat_report(
        now=current,
        authority=authority,
        runner=runner,
    )
    registry.ingest_worker_heartbeat(first, trusted, now=current)
    enrollment = registry.enroll_runner(
        "tenant-alpha",
        runner_id="runner-anvil-1",
        actor="api_key:owner",
        now=current + timedelta(seconds=1),
    )
    snapshot = registry.snapshot("tenant-alpha", now=current + timedelta(seconds=2))
    assert enrollment["status"] == "ACTIVE"
    assert snapshot["runner"]["enrollment_enforced"] is True
    assert snapshot["runner"]["enrolled"] == 1
    assert snapshot["runner"]["entries"][0]["enrolled"] is True

    unknown, _unused = _heartbeat_report(
        now=current + timedelta(seconds=3),
        sequence=1,
        response_id="heartbeat-response-unenrolled",
        authority=authority,
        runner_id="runner-anvil-unknown",
    )
    with pytest.raises(OperationalTelemetryError, match="runner_not_enrolled"):
        registry.ingest_worker_heartbeat(
            unknown, trusted, now=current + timedelta(seconds=3)
        )

    changed_identity, _unused = _heartbeat_report(
        now=current + timedelta(seconds=4),
        sequence=2,
        response_id="heartbeat-response-changed-identity",
        authority=authority,
        runner=RunnerEphemeralIdentity.generate(),
    )
    with pytest.raises(
        OperationalTelemetryError, match="runner_enrollment_identity_mismatch"
    ):
        registry.ingest_worker_heartbeat(
            changed_identity, trusted, now=current + timedelta(seconds=4)
        )

    registry.revoke_runner_enrollment(
        "tenant-alpha",
        runner_id="runner-anvil-1",
        reason="runner is intentionally retired from the worker pool",
        actor="api_key:owner",
        now=current + timedelta(seconds=5),
    )
    revoked = registry.snapshot("tenant-alpha", now=current + timedelta(seconds=6))
    assert revoked["runner"]["health"] == "UNENROLLED"
    assert revoked["runner"]["capacity_total"] == 0


def test_maturity_remediation_quarantines_nonstable_and_restores_stable_view(
    tmp_path: Path,
) -> None:
    registry = OperationalTelemetryRegistry(tmp_path / "telemetry.sqlite3")
    signed = _signed_adapter_bundle(
        records=(
            _adapter_record("gs343", AdapterMaturity.STABLE),
            _adapter_record("r2d2", AdapterMaturity.DEGRADED),
        ),
        run_id="cert-adapter-mixed",
        tenant_id="tenant-alpha",
    )
    trusted = TrustedTransportRegistry.empty()
    trusted.add_pem(signed.control_plane_public_key_pem)
    registry.ingest_adapter_inventory(
        SignedOperationalReport(credential=signed.credential, response=signed.response),
        trusted,
        now=signed.response.issued_at,
    )
    assert registry.snapshot("tenant-alpha")["adapters"]["maturity_status"] == "MIXED"

    result = registry.remediate_adapter_maturity(
        "tenant-alpha",
        reason="non-stable adapters cannot remain execution eligible",
        actor="api_key:owner",
    )
    remediated = registry.snapshot("tenant-alpha")
    assert result["quarantined_adapter_ids"] == ["r2d2"]
    assert result["maturity_status"] == "STABLE"
    assert remediated["adapters"]["maturity_status"] == "STABLE"
    assert remediated["adapters"]["available"] == 1
    assert remediated["adapters"]["quarantined"] == 1
    assert next(
        item for item in remediated["adapters"]["entries"] if item["adapter_id"] == "r2d2"
    )["quarantined"] is True
    with pytest.raises(OperationalTelemetryError, match="active_quarantine_not_found"):
        registry.release_quarantine(
            "tenant-alpha",
            subject_type="adapter",
            subject_id="missing-adapter",
            reason="there is no active quarantine to release",
            actor="api_key:owner",
        )


def test_service_ingests_signed_reports_and_projects_tenant_truth(store, manifest) -> None:
    subscribers = SubscriberGovernance(
        store.db_path,
        SubscriberPolicy.load(
            Path(__file__).parents[1] / "policies" / "subscriber-governance.v1.json"
        ),
        b"operational-telemetry-test-pepper-32-bytes-minimum",
    )
    account = subscribers.provision_organization(
        organization_id="tenant-alpha",
        owner_user_id="owner-operations",
        slug="operations",
        display_name="Operations",
        owner_email="operations@example.test",
        owner_display_name="Operations Owner",
        plan_code="professional",
        status=OrganizationStatus.ACTIVE,
    )
    heartbeat, trusted = _heartbeat_report()
    signed_adapter = _signed_adapter_bundle(
        run_id="cert-adapter-service", tenant_id="tenant-alpha"
    )
    trusted.add_pem(signed_adapter.control_plane_public_key_pem)
    client = TestClient(
        create_app(
            ServiceContext(
                store,
                manifest,
                TrustedPublicKeyRegistry.empty(),
                subscribers=subscribers,
                transport_registry=trusted,
            )
        )
    )

    heartbeat_response = client.post(
        "/v1/internal/worker-heartbeats",
        json=heartbeat.model_dump(mode="json"),
    )
    adapter_response = client.post(
        "/v1/internal/adapter-inventory",
        json=SignedOperationalReport(
            credential=signed_adapter.credential,
            response=signed_adapter.response,
        ).model_dump(mode="json"),
    )
    telemetry = client.get(
        "/v1/subscriber/telemetry",
        headers={
            "X-Tenant-ID": account.organization_id,
            "Authorization": f"Bearer {account.bootstrap_api_key}",
        },
    )

    assert heartbeat_response.status_code == 200
    assert adapter_response.status_code == 200
    assert telemetry.status_code == 200
    body = telemetry.json()
    assert body["capacity"]["runner_health"] == "HEALTHY"
    assert body["capacity"]["authenticated_runner_source"]["fresh"] == 1
    assert body["adapters"]["inventory_status"] == "AVAILABLE"
    assert body["adapters"]["maturity_status"] == "STABLE"
    assert body["adapters"]["entries"][0]["adapter_id"] == "gs343"

    quarantined = client.post(
        "/v1/subscriber/operational-quarantines",
        headers={
            "X-Tenant-ID": account.organization_id,
            "Authorization": f"Bearer {account.bootstrap_api_key}",
        },
        json={
            "command": "quarantine",
            "subject_type": "runner",
            "subject_id": "runner-anvil-1",
            "reason": "operator isolated the runner for verification",
        },
    )
    isolated = client.get(
        "/v1/subscriber/telemetry",
        headers={
            "X-Tenant-ID": account.organization_id,
            "Authorization": f"Bearer {account.bootstrap_api_key}",
        },
    )
    released = client.post(
        "/v1/subscriber/operational-quarantines/runner/runner-anvil-1/release",
        headers={
            "X-Tenant-ID": account.organization_id,
            "Authorization": f"Bearer {account.bootstrap_api_key}",
        },
        json={
            "command": "release",
            "reason": "independent verification completed successfully",
        },
    )
    audit = client.get(
        "/v1/subscriber/audit?limit=10",
        headers={
            "X-Tenant-ID": account.organization_id,
            "Authorization": f"Bearer {account.bootstrap_api_key}",
        },
    )

    assert quarantined.status_code == 200
    assert isolated.json()["capacity"]["runner_health"] == "QUARANTINED"
    assert released.status_code == 200
    assert released.json()["quarantined"] is False
    assert {entry["action"] for entry in audit.json()} >= {
        "operations.quarantine",
        "operations.quarantine.release",
    }


@pytest.fixture
def first_runner(store, manifest):
    """An enforced tenant with one enrolled runner and a new private worker."""
    subscribers = SubscriberGovernance(
        store.db_path,
        SubscriberPolicy.load(
            Path(__file__).parents[1] / "policies" / "subscriber-governance.v1.json"
        ),
        b"operational-telemetry-test-pepper-32-bytes-minimum",
    )
    tenant = "tenant-alpha"
    account = subscribers.provision_organization(
        organization_id=tenant,
        owner_user_id="owner-operations",
        slug="operations",
        display_name="Operations",
        owner_email="operations@example.test",
        owner_display_name="Operations Owner",
        plan_code="enterprise",
        status=OrganizationStatus.ACTIVE,
    )
    authority = ControlPlaneTransportAuthority.generate()
    original, trusted = _heartbeat_report(authority=authority)
    registry = OperationalTelemetryRegistry(store.db_path)
    registry.ingest_worker_heartbeat(original, trusted)
    registry.enroll_runner(tenant, runner_id=original.response.runner_id, actor="fixture")
    context = ServiceContext(
        store, manifest, TrustedPublicKeyRegistry.empty(),
        subscribers=subscribers, transport_registry=trusted, operational_registry=registry,
    )
    headers = {"X-Tenant-ID": tenant, "Authorization": f"Bearer {account.bootstrap_api_key}"}
    with TestClient(create_app(context), headers=headers) as client:
        digest = sha256_bytes(b"worker-registration")
        worker = client.post(
            "/v1/subscriber/private-workers",
            json={"display_name": "New independent worker", "attestation_sha256": digest},
        )
        assert worker.status_code == 201
        worker_id = worker.json()["worker_id"]
        runner = RunnerEphemeralIdentity.generate()

        def heartbeat(**overrides):
            defaults = dict(
                authority=authority, runner=runner, runner_id=worker_id,
                response_id="enrollment-proof",
            )
            report, _ = _heartbeat_report(**(defaults | overrides))
            return report.model_dump(mode="json")

        body = {
            "runner_id": worker_id,
            "initial_proof": {
                "attestation_sha256": digest,
                "runner_key_id": runner.key_id,
                "worker_image_sha256": sha256_bytes(b"runner-image"),
                "heartbeat": heartbeat(),
            },
        }
        yield client, body, heartbeat, registry, subscribers


_ENROLL = "/v1/subscriber/runner-enrollments"
_BEAT = "/v1/internal/worker-heartbeats"


def test_first_runner_enrollment_requires_second_distinct_live_report(first_runner):
    client, body, heartbeat, registry, _ = first_runner
    proof = body["initial_proof"]["heartbeat"]
    assert client.post(_BEAT, json=proof).status_code == 403
    assert client.post(_ENROLL, json={"runner_id": body["runner_id"]}).status_code == 404
    result = client.post(_ENROLL, json=body)
    assert result.status_code == 200
    assert result.json()["status"] == "ACTIVE"
    assert "credential" not in result.text
    # Possession of a valid enrollment proof is not live capacity.
    snapshot = registry.snapshot("tenant-alpha")["runner"]
    assert snapshot["enrolled"] == 2
    assert snapshot["fresh"] == 1
    assert client.post(_ENROLL, json=body).status_code == 409
    assert client.post(_BEAT, json=proof).status_code == 409
    fresh = heartbeat(response_id="after-admission", sequence=2)
    assert client.post(_BEAT, json=fresh).status_code == 200
    assert registry.snapshot("tenant-alpha")["runner"]["fresh"] == 2
    other = heartbeat(response_id="other-key", runner=RunnerEphemeralIdentity.generate())
    assert client.post(_BEAT, json=other).status_code == 409
    events = client.get("/v1/subscriber/audit?limit=30").json()
    enrollments = [e for e in events if e["action"] == "operations.runner_enrollment.activate"]
    assert len(enrollments) == 1
    assert "signature_b64" not in str(enrollments)
    revoked = client.post(
        f"{_ENROLL}/{body['runner_id']}/revoke", json={"reason": "finished worker qualification"}
    )
    assert revoked.status_code == 200
    body["initial_proof"]["heartbeat"] = heartbeat(response_id="after-revocation")
    assert client.post(_ENROLL, json=body).status_code == 409
    assert client.post(_BEAT, json=body["initial_proof"]["heartbeat"]).status_code == 403


def test_first_runner_rejects_identity_and_lifetime_mismatches(first_runner):
    client, body, heartbeat, registry, _ = first_runner
    proof = body["initial_proof"]
    other = ControlPlaneTransportAuthority.generate()
    for change, expected in [
        ({"runner_key_id": "ed25519:" + "0" * 32}, 409),
        ({"worker_image_sha256": "0" * 64}, 409),
        ({"attestation_sha256": "0" * 64}, 403),
        ({"heartbeat": heartbeat(tenant_id="another-tenant")}, 403),
        ({"heartbeat": heartbeat(runner_id="other")}, 403),
        ({"heartbeat": heartbeat(authority=other)}, 401),
        ({"heartbeat": heartbeat(now=utc_now() - timedelta(minutes=6))}, 409),
        ({"heartbeat": heartbeat(now=utc_now() + timedelta(seconds=50))}, 409),
        ({"heartbeat": heartbeat(response_id="heartbeat-response-1")}, 409),
        ({"heartbeat": {}}, 422),
    ]:
        rejected = client.post(_ENROLL, json=body | {"initial_proof": proof | change})
        assert rejected.status_code == expected, (change.keys(), rejected.status_code)
    assert registry.snapshot("tenant-alpha")["runner"]["enrolled"] == 1
    assert client.post(_ENROLL, json=body).status_code == 200


def test_first_runner_audit_failure_rolls_back_proof_and_pin(first_runner, monkeypatch):
    client, body, _, registry, subscribers = first_runner
    original = subscribers._append_audit

    def fail_activation(*args, **kwargs):
        if kwargs.get("action") == "operations.runner_enrollment.activate":
            raise RuntimeError("simulated audit failure")
        return original(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(subscribers, "_append_audit", fail_activation)
        failed = client.post(_ENROLL, json=body)
        assert failed.status_code == 500
        assert failed.json() == {"detail": "internal_server_error"}
    assert registry.snapshot("tenant-alpha")["runner"]["enrolled"] == 1
    assert client.post(_ENROLL, json=body).status_code == 200


def test_revoked_private_worker_cannot_use_first_runner_proof(first_runner):
    client, body, _, registry, _ = first_runner
    result = client.delete(f"/v1/subscriber/private-workers/{body['runner_id']}")
    assert result.status_code == 204
    assert client.post(_ENROLL, json=body).status_code == 403
    assert registry.snapshot("tenant-alpha")["runner"]["enrolled"] == 1
