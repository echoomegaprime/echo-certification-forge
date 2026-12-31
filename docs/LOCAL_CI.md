# Checks on our own machines

Hosted GitHub Actions is off for the account. `scripts/local_ci.py` runs the same checks on a
machine we own and signs what happened. `scripts/master_acceptance.py` accepts that record in
place of a hosted run, and the CI gate then reads `evidence_kind: own-machine-run` with the runner id.

## What it does

1. Makes a fresh one-commit clone of the exact commit. Uncommitted and untracked files are not in it.
2. Reads the plan committed at that commit (`deploy/local-ci/certification-forge.json`): every
   `run:` step of `ci.yml`, then four scanners (below).
3. Downloads the dependencies on the host, wheels only, into a new folder, and records each file
   name and sha256.
4. Runs each step in a throwaway container: image pinned by digest, **no network for any step**,
   no capabilities, no new privileges, non-root, read-only root, memory, CPU and pid limits, no
   Docker socket, no host paths. Source, wheels and
   scanner files are copied into Docker volumes.
5. Signs the record (Ed25519), pass or fail. A failed, timed-out or unrun step is a failure.

## The scanners

Echo Sentinel's four tools run on the exact commit, source read-only, no network. Their command
lines are in code (`local_ci_scanners.py`), so the plan cannot drop a flag.

| Tool | Version | Counts as HIGH |
|---|---|---|
| gitleaks | 8.30.1 | every finding |
| trufflehog | 3.101.0 (`--no-verification --no-update`) | every finding |
| semgrep | 1.190.0, rules in `deploy/local-ci/semgrep-rules.yml` | severity ERROR, HIGH or CRITICAL |
| bandit | 1.9.4 | issue severity HIGH |

- **Gate:** any HIGH finding fails unless its fingerprint (tool, rule, file, sha256 of the matched
  lines) is in `deploy/local-ci/reviewed-findings.json` at that commit. Change the line and the
  entry no longer covers it. Entries that match nothing are reported and listed in the record.
- A missing tool, a digest or version that differs, a timeout, output that cannot be read, or
  nothing scanned is a failure. semgrep or bandit reporting a file it could not parse fails too.
- The record and logs hold tool, rule, file, line number and hash. Matched text is never written;
  raw scanner output is deleted. To see a finding, open the file at that line.
- A repository's own `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore` and `.bandit` are
  scanned under another name so they cannot hide anything, and inline ignore comments are off.

An entry in the reviewed list, added through a reviewed pull request (copy the values from the
scan log):

```json
{"tool": "bandit", "rule": "B602", "file": "scripts/x.py", "line_sha256": "<64 hex>",
 "reason": "why this is safe", "reviewed_by": "who looked"}
```

## Give the runner the tools

One folder, four subfolders:

```
scanners/gitleaks/gitleaks        linux x86-64 binary
scanners/trufflehog/trufflehog    linux x86-64 binary
scanners/semgrep/*.whl            pip download semgrep==1.190.0 and everything it needs
scanners/bandit/*.whl             pip download bandit==1.9.4 and everything it needs
```

Wheels must be for Linux x86-64 and Python 3.13, for example
`python -m pip download --only-binary :all: --python-version 3.13 --implementation cp
--platform manylinux_2_34_x86_64 --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64
--dest scanners/semgrep semgrep==1.190.0`.

The plan pins one sha256 per tool, over every file name and content in its folder. It ships as
`FILL-IN-SHA256-FROM-THE-REAL-MACHINE`, so **every run fails until the owner fills it in**. After
checking where the files came from, print each value and commit it:

```bash
python scripts/local_ci.py --tool-digest scanners/gitleaks
```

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
- **The starter semgrep rules are thin** (five Python patterns, written for this change). They are
  not Echo Sentinel's rules; replace the file and its sha256 with those.
- The scanners look at the files of one commit, not the history. The secret scanners report bytes
  scanned, not files. A semgrep syntax error can go unreported; compileall covers Python syntax.
- The record does not fix the Docker version.
- The runner id is what the runner said. The signing key is what identifies a machine.
- The runner and verifier are only as honest as the copy of this repository they are run from.

## Run it on HAMMER

Needs Linux containers under Docker, git, Python 3.12+ with pip and `cryptography` (install this
package), and the scanner folder above. Give Docker at least 4 GB and 2 CPUs.

```bash
python scripts/local_ci.py --repo . --commit "$(git rev-parse HEAD)" \
  --plan deploy/local-ci/certification-forge.json --output ~/certforge-ci/out \
  --signing-key ~/certforge-ci/runner-key.pem --runner-id hammer --tools ~/certforge-ci/scanners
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
