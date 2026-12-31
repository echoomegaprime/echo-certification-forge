# Operations

## Operator principles

- Treat `NOT_READY` as the default and expected failure state.
- Diagnose with exact run, target, environment, policy, and evidence identities.
- Never edit evidence, verdicts, or release assets in place.
- Never restart production onto an unverified tree.
- Preserve the prior release until staging and post-promotion health are green.

## Verification sequence

Before a worker may issue `PRODUCTION_READY`, mount a collector envelope through
`--production-e2e-attestation` (or
`ECHO_CERTFORGE_PRODUCTION_E2E_ATTESTATION`) and a directory containing only the
pinned collector public keys through `--trusted-production-e2e-keys` (or
`ECHO_CERTFORGE_TRUSTED_PRODUCTION_E2E_KEYS`). The private collector key must not
be present on the worker. Absence, signature failure, expiration, or any exact
identity/E2E mismatch is a normal `NOT_READY` result, never a bypass.

The durable subscriber dispatcher resolves attestations from
`ECHO_CERTFORGE_PRODUCTION_E2E_ATTESTATION_DIR`. Each envelope is named
`<target_identity_digest>.<environment_identity_digest>.json`; both values are
the exact 64-character digests published for the queued run. The matching
collector public key is pinned independently under
`ECHO_CERTFORGE_TRUSTED_PRODUCTION_E2E_KEYS`. Both directories are root-owned
and readable by the dispatcher but are not writable by its `forge` service
identity. Install a collector envelope atomically (temporary file followed by
rename), never place a private key in either directory, and never accept a
target-selected path or target-supplied public key. Missing, untrusted, stale,
or identity-mismatched envelopes remain `NOT_READY`.

Exact Git acquisition uses the bounded dispatcher setting
`ECHO_CERTFORGE_GIT_ACQUISITION_TIMEOUT_SECONDS` (production default: 900;
allowed range: 30–1800 seconds). This bounds network and checkout stalls while
allowing large repositories to materialize under normal disk contention. An
invalid value fails the acquisition before creating the target destination;
never remove the timeout to make a run pass.

The 900-second default is sized for the governed Echo monorepo (approximately
1 GiB and more than 23,000 files). The previous 300-second ceiling produced a
reproducible false infrastructure failure during exact-SHA checkout while the
disk remained healthy and the checkout continued making I/O progress.

Private GitHub targets use the dispatcher-owned GitHub App identity configured by
`ECHO_CERTFORGE_GITHUB_APP_ID` and
`ECHO_CERTFORGE_GITHUB_PRIVATE_KEY_FILE`. The worker mints a short-lived
installation token restricted to the requested repository and `contents:read`.
Git receives that token only through an ephemeral `GIT_ASKPASS` process
environment; the token is never placed in the repository URL, command line,
target record, evidence, or exception text. The askpass helper is removed after
acquisition on both success and failure. A partially configured App identity,
missing installation, invalid key, or token-mint failure blocks acquisition.
Do not replace this path with a PAT-bearing URL or a persistent credential
helper.

1. Confirm hosted CI succeeded for the exact source SHA.
2. Execute the declared production-shaped journey with the pinned runner image.
3. Verify evidence custody, receipt chains, signatures, expiry, and revocation state.
4. Generate exact-source product readiness and verify it with the public trust root.
5. Boot staging from that same SHA and run live smoke and negative paths.
6. Promote atomically, health-check production, and roll back on any mismatch.
7. Publish immutable machine certificates and the repository certificate graphic.

The Echo GitHub Autonomy production collector must use profile
`echo-github-autonomy-remote-mcp-v2` and exactly the three governed accounts.
Profile v1 and evidence containing the retired `Bmcbob76` identity fail closed.

## Releasing to FORGE

Use `deploy/release_forge.sh`, not `deploy_forge.sh` on its own: the latter does not know
`echo-certforge-dispatcher-2`.

```bash
export ECHO_CERTFORGE_PROD_ADAPTER_DIR=<qualified adapter directory>
deploy/release_forge.sh seal   <full-sha> <work-dir> --check
deploy/release_forge.sh seal   <full-sha> <work-dir>
deploy/release_forge.sh deploy <full-sha> <work-dir> --check
deploy/release_forge.sh deploy <full-sha> <work-dir>
```

`--check` runs the mode's checks and stops: nothing is signed, no service is touched and nothing
is written outside the work folder. It does not run master acceptance or `deploy_forge.sh`, so
their own checks can still refuse the real run.

The work folder holds what qualification produced:

| Path | Content |
| --- | --- |
| `candidate/` | Clone at the exact commit, with `.ci-venv/` and the `artifacts/` of this qualification |
| `hosted-ci.json` | Hosted run: `status`, `conclusion`, `headSha` |
| `p4-runs/` | P4 gate run, including its JSON report |
| `status.txt` | One line per gate result, then `DONE commit=<sha>` |

Every gate line ends with the commit it ran on. A gate that produces a report also names that
report's SHA-256, so a report left over from another run is refused. The last line for a gate and
commit counts.

```text
<time> ci install rc=0 commit=<sha>
<time> ci compileall rc=0 commit=<sha>
<time> ci pytest rc=0 commit=<sha>
<time> ci verify_p1 rc=0 commit=<sha> report=<sha256 of artifacts/p1_verification_report.json>
<time> ci p6 rc=0 commit=<sha> report=<sha256 of artifacts/p6_acceptance.summary.json>
<time> ci p7 rc=0 commit=<sha> report=<sha256 of artifacts/p7_acceptance_report.json>
<time> P4 exit=0 commit=<sha> report=<sha256 of the P4 report>
DONE commit=<sha>
```

P2 and P3 evidence is the copy committed at that commit; P3's recorded source digests must match it.

`deploy` refuses while a run is claimed or executing, copies the database into the work folder,
keeps the second dispatcher off while `deploy_forge.sh` promotes, then rewrites only the two release
lines of its `10-release.conf`. A second dispatcher that was stopped or failed is bound but not
started; one that is not installed is not created. On any failure its drop-in is put back, and so is
its running state if the current release link still points where it did. `RESTORE OF echo-certforge-dispatcher-2 FAILED` means they were not: the lines after it
give the state left behind.

If the release link has changed (the new code is live, for instance when a check fails after
`deploy_forge.sh` succeeded), the second dispatcher is left stopped, because its old binding does not
match that code. The API and first dispatcher stay as they are. Check all three, settle the release,
then run `sudo systemctl start echo-certforge-dispatcher-2.service`.

## Order of a release: qualify, seal, deploy

1. **Qualify** on HAMMER, one exact commit:
   `bash deploy/qualify.sh <full-sha> <branch> <base-dir>`. `<base-dir>` holds the bare repository
   `source.git`, `tools/cosign/cosign`, `tools/trivy/trivy` and, for own-machine evidence,
   `runner-key.pem` and the `scanners/` folder ([LOCAL_CI.md](LOCAL_CI.md)). It writes `<base-dir>/run-<sha12>/status.txt`.
   It holds no release key and deploys nothing. A red step leaves the others running; any red line
   blocks the release. To run the same commit again, move the run folder aside.
2. **Seal** where the release key is: `release_forge.sh seal <full-sha> <run-folder> --check`, then
   without `--check`. The run folder holds exactly one of `hosted-ci.json`, or
   `local-ci-record.json` with `runner-key.pub.pem`. An own-machine record expires after 24 hours,
   for deploy too.
3. **Deploy**: `release_forge.sh deploy <full-sha> <run-folder> --check`, then without `--check`.

The owner must approve: adding a runner key to `deploy/local-ci/runner-keys.json` (once, before the
commit is qualified), the scanner digests in the plan and every entry in `reviewed-findings.json`, using own-machine evidence instead of a hosted run, the seal, and the deploy.

## Secret scan

Run a redacted full-history scan before promoting a SHA:

```powershell
python scripts/full_history_secret_scan.py
```

The report is `artifacts/full_history_secret_scan.json`. It never stores secret
material. Blocking detectors are private-key blocks, GitHub tokens, and AWS
access keys. Hosted CI is not a substitute for this local gate.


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

## Incident triage

Capture the run ID, target SHA, environment digest, policy version, service health, dispatcher state,
and sanitized logs. A failed gate is not repaired by changing a verdict field; repair the failing
evidence-producing control, rerun from a new idempotency key, and retain the failed run for audit.

For `acquisition_failed` with GitHub reporting `Repository not found`, first
confirm that both GitHub App settings are present, their files are readable by
the dispatcher, and that the App is installed on the named repository. Never
print the private key, minted token, process environment, or credential-helper
output while diagnosing the failure.

## Recovery

Production uses a current-release pointer and retained prior release. If post-promotion health or
identity differs, atomically restore the prior pointer, restart through the deployment gate, and
record the rollback receipt. Do not delete failed evidence or reuse a run ID for another target.
