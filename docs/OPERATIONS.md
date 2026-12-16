# Operations

## Operator principles

- Treat `NOT_READY` as the default and expected failure state.
- Diagnose with exact run, target, environment, policy, and evidence identities.
- Never edit evidence, verdicts, or release assets in place.
- Never restart production onto an unverified tree.
- Preserve the prior release until staging and post-promotion health are green.

## Verification sequence

1. Confirm the exact source SHA with local deterministic gates
   (`python -m pytest -q` and `python scripts/p1_acceptance.py`). GitHub Actions
   is disabled account-wide (support ticket #4663295); do not treat hosted CI as
   green and do not try to re-enable account Actions from this repository.
2. Execute the declared production-shaped journey with the pinned runner image.
3. Verify evidence custody, receipt chains, signatures, expiry, and revocation state.
4. Generate exact-source product readiness and verify it with the public trust root.
5. Boot staging from that same SHA and run live smoke and negative paths.
6. Promote atomically, health-check production, and roll back on any mismatch.
7. Publish immutable machine certificates and the repository certificate graphic.

## Secret scan

Run a redacted full-history scan before promoting a SHA:

```powershell
python scripts/full_history_secret_scan.py
```

The report is `artifacts/full_history_secret_scan.json`. It never stores secret
material. Blocking detectors are private-key blocks, GitHub tokens, and AWS
access keys. Hosted CI is not a substitute for this local gate.

## Incident triage

Capture the run ID, target SHA, environment digest, policy version, service health, dispatcher state,
and sanitized logs. A failed gate is not repaired by changing a verdict field; repair the failing
evidence-producing control, rerun from a new idempotency key, and retain the failed run for audit.

## Recovery

Production uses a current-release pointer and retained prior release. If post-promotion health or
identity differs, atomically restore the prior pointer, restart through the deployment gate, and
record the rollback receipt. Do not delete failed evidence or reuse a run ID for another target.

## Commission an additional private runner under enrollment enforcement

Use this procedure only for a new private worker in a tenant that already enforces enrollment. The existing enrollment request with a runner ID alone remains the procedure for a worker that already has an authenticated heartbeat. Normal heartbeat intake continues to reject unenrolled workers.

1. The operator verifies the private worker registration and independently checks its attestation, image digest and public signing identity. The worker must be active and covered by the tenant plan. Obtain the expected digests from the approved build and registration records. Never take the expected identity from an unverified submission.
2. The assigned worker obtains a short-lived credential from the existing trusted control plane and produces a new signed healthy heartbeat. Use the registered worker ID as the runner ID. Use an isolated administrator channel for transfer. Do not paste credential envelopes into tickets, logs, chat or source control.
3. An authorized operator submits the existing `POST /v1/subscriber/runner-enrollments` request with `runner_id` and the optional `initial_proof` object described below. The SDK operation is `echo.certforge.admin.runner_enroll` and keeps its required command and operator approval. Check the deployed SDK schema before use.
4. Confirm the enrollment audit entry. Send a separate signed heartbeat with a new response ID through normal intake. Verify the enrolled identity and fresh capacity in tenant telemetry before assigning any job. A successful enrollment does not certify a product, qualify adapters or satisfy an independent production test.

| Field inside `initial_proof` | Source |
| --- | --- |
| `attestation_sha256` | Digest on the active private worker registration |
| `runner_key_id` | Independently approved Ed25519 runner key ID |
| `worker_image_sha256` | Independently verified immutable worker image digest |
| `heartbeat` | Signed operational report carrying the control plane credential and the worker response |

The proof must identify the requesting tenant and registered worker, match both pins, and be current within five minutes and within its credential lifetime. The transaction rechecks permissions, the tenant plan and registration, rejects existing enrollment history including revocations, active quarantine and prior heartbeat history, reserves the proof and appends the audit record. A failure rolls back all three writes. The proof cannot be reused as a capacity report. If the response is lost, read back enrollment and audit state before taking further action.

### Staging and recovery

Stage the service and matching generated SDK schema together. Use an isolated tenant and a separately authorized test worker. Verify refusal of an ordinary unenrolled heartbeat, a successful administrator-approved enrollment, zero additional available capacity before the second report, and fresh capacity only after the distinct heartbeat arrives. Verify that revocation prevents new reports and that replaying the first proof cannot undo revocation.

There is no database migration. If commissioning must be reversed, stop dispatch, drain the worker and use the existing enrollment revocation procedure. Verify removal from available capacity, preserve the audit history, and roll back service and SDK schema as a pair under the approved release procedure. A service rollback alone does not revoke a previously enrolled identity. Do not turn off enforcement.
