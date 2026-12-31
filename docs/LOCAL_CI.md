# Checks on our own machines

Hosted GitHub Actions is off for the account. `scripts/local_ci.py` runs the same checks on a
machine we own and signs what happened. `scripts/master_acceptance.py` accepts that record in
place of a hosted run, and the CI gate then reads `evidence_kind: own-machine-run` with the runner id.

## What it does

1. Makes a fresh one-commit clone of the exact commit. Uncommitted and untracked files are not in it.
2. Reads the plan committed at that commit (`deploy/local-ci/certification-forge.json`): every
   `run:` step of `ci.yml`, then CodeQL (`security-extended`).
3. Downloads the dependencies on the host, wheels only, into a new folder, and records each file
   name and sha256.
4. Runs each step in a throwaway container: image pinned by digest, **no network for any step**,
   no capabilities, no new privileges, non-root, read-only root, memory, CPU and pid limits, no
   Docker socket, no host paths. Source, wheels and CodeQL are copied into Docker volumes.
5. Signs the record (Ed25519), pass or fail. A failed, timed-out or unrun step is a failure.

The CodeQL gate fails on any result of level `error` or security severity 7.0 and above, old or new.

## What it does not prove

- **We own the machine.** A person with root, or with the signing key, can make up a passing
  record. A hosted run is witnessed by someone else; this is our own word.
- **One test does not run.** `test_real_docker_sandbox_runs_benign_and_blocks_network` skips,
  because containers get no Docker. A hosted runner has Docker and runs it. `deploy/qualify.sh`
  runs it on the host and `release_forge.sh` will not seal or deploy without that green line. The
  signed record itself does not cover it.
- **A new test that needs a missing tool would skip silently.** The check image is `python:3.13`,
  which has fewer tools than a hosted runner (no `jq`, for one). Read the skip count in `pytest.log`.
- **Dependencies are recorded, not pinned.** The repository has no hash-locked requirements file.
  Each run takes the newest versions that satisfy `pyproject.toml`, from the host's pip index, as
  a hosted run would. The verifier checks that they are listed, not that they are the right ones.
- The record does not fix the CodeQL version (the `codeql-version` log shows it) or the Docker version.
- The runner id is what the runner said. The signing key is what identifies a machine.
- The runner and verifier are only as honest as the copy of this repository they are run from.

## Run it on HAMMER

Needs Linux containers under Docker, git, Python 3.12+ with pip and `cryptography` (install this
package), and the CodeQL CLI bundle on `PATH` (a missing `codeql` fails the run). Give Docker at
least 4 GB and 2 CPUs.

```bash
python scripts/local_ci.py --repo . --commit "$(git rev-parse HEAD)" \
  --plan deploy/local-ci/certification-forge.json --output ~/certforge-ci/out \
  --signing-key ~/certforge-ci/runner-key.pem --runner-id hammer
```

The record is `local-ci-record.json` in the output folder, step logs are in `logs/`. It is good
for 24 hours. Then, with the other acceptance arguments as usual, in place of `--ci`:

```bash
python scripts/master_acceptance.py ... \
  --local-ci ~/certforge-ci/out/local-ci-record.json \
  --local-ci-public-key ~/certforge-ci/runner-key.pub.pem
```

Run it from a clone that contains the source commit.

## Add a runner key

The list `deploy/local-ci/runner-keys.json` ships empty, so nothing is accepted until the owner
adds a key. On the runner:

```bash
openssl genpkey -algorithm ed25519 -out runner-key.pem && chmod 600 runner-key.pem
openssl pkey -in runner-key.pem -pubout -out runner-key.pub.pem
python -c "from echo_certification_forge.signing import TrustedPublicKeyRegistry as R; print(R.empty().add_pem(open('runner-key.pub.pem').read()))"
```

Put the printed `ed25519:...` id in `runner_key_ids` and merge that through a reviewed pull
request. The list is read from the commit being certified, so the key must be committed at or
before it. Never use the release signing key: it is refused. Keep the private key off the
repository and out of any container.
