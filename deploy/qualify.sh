#!/usr/bin/env bash
# Qualify one exact commit on the build machine. Seals and deploys nothing; see docs/OPERATIONS.md.
#   qualify.sh <full-sha> <branch> <base-dir>
# <base-dir> holds the bare source repository source.git, the tools, and every folder written here.
# Writes <base-dir>/run-<sha12>/status.txt, which release_forge.sh reads.
set -uo pipefail

log() { echo "$(date -u +%H:%M:%SZ) $*"; }
stop() { log "STOP $*" >&2; exit 1; }
usage() { echo "usage: qualify.sh <40-hex-sha> <branch> <base-dir>" >&2; exit 2; }

[ $# -eq 3 ] || usage
SHA=$1 BRANCH=$2
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || usage
BASE=$(cd "$3" && pwd) || usage

W=$BASE/run-${SHA:0:12}
C=$W/candidate
PY=$C/.ci-venv/bin/python
SOURCE=${CERTFORGE_SOURCE_GIT:-$BASE/source.git}
RUNNER_KEY=${CERTFORGE_RUNNER_KEY:-$BASE/runner-key.pem}
export COSIGN=${COSIGN:-$BASE/tools/cosign/cosign}
export TRIVY=${TRIVY:-$BASE/tools/trivy/trivy}

# Old lines, and above all an old DONE, must not be read as this run's.
[ ! -e "$W/status.txt" ] && [ ! -e "$C" ] || stop "$W already holds a run; move it aside first"

export HOME=$BASE/home TMPDIR=$BASE/tmp PIP_CACHE_DIR=$BASE/pip-cache \
  TRIVY_CACHE_DIR=$BASE/trivy-cache XDG_CACHE_HOME=$BASE/cache
unset PYTHONPATH
umask 022 # the sandbox test's container user must be able to read the files it is given
mkdir -p "$W/logs" "$HOME" "$TMPDIR" "$PIP_CACHE_DIR" "$TRIVY_CACHE_DIR" "$XDG_CACHE_HOME" ||
  stop "cannot create folders under $BASE"

RED=0
# record <gate> <rc> [report]: one status line; only a green step may name a report.
record() {
  local line
  line="$(date -u +%H:%M:%SZ) $1=$2 commit=$SHA"
  if [ "$2" != 0 ]; then
    RED=1
  elif [ -n "${3:-}" ]; then
    local digest
    if digest=$(sha256sum "$3"); then
      line+=" report=${digest%% *}"
    else
      log "report missing: $3" >&2
    fi
  fi
  echo "$line" | tee -a "$W/status.txt"
}

# step <gate> <log-name> <report or ''> <command...>: a failure is recorded and the run goes on.
step() {
  local gate=$1 name=$2 report=$3 rc
  shift 3
  log "running $name"
  (cd "$C" && "$@") >"$W/logs/$name.log" 2>&1 </dev/null
  rc=$?
  record "$gate" "$rc" "$report"
}

clone() {
  git clone -q --no-checkout --branch "$BRANCH" "$SOURCE" "$C" &&
    git -C "$C" merge-base --is-ancestor "$SHA" "origin/$BRANCH" &&
    git -C "$C" checkout -q --detach "$SHA" &&
    [ "$(git -C "$C" rev-parse HEAD)" = "$SHA" ]
}

install() {
  "${CERTFORGE_PYTHON:-python3}" -m venv "$C/.ci-venv" && "$PY" -m pip install -e '.[dev]'
}

p4_gate() {
  : >"$W/empty-git-credentials" &&
    REPO_URL=$SOURCE BRANCH=$BRANCH GIT_CRED_FILE=$W/empty-git-credentials PY=$PY \
      WORK_ROOT=$W/p4-runs bash scripts/run_p4_gate.sh "$SHA" qualify
}

# pytest exits 0 for a skipped test, so the result file must say that exactly one test really passed.
docker_sandbox() {
  "$PY" -m pytest -q -rs --junitxml="$W/docker-sandbox.xml" \
    "tests/test_t4p8_sandbox.py::test_real_docker_sandbox_runs_benign_and_blocks_network" &&
    "$PY" - "$W/docker-sandbox.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET

suites = list(ET.parse(sys.argv[1]).getroot().iter("testsuite"))
total = {key: sum(int(s.get(key, 0)) for s in suites) for key in ("tests", "failures", "errors", "skipped")}
print(total)
if total != {"tests": 1, "failures": 0, "errors": 0, "skipped": 0}:
    raise SystemExit("the real Docker sandbox test did not run and pass")
PY
}

# Signs a record of the checks with this machine's runner key (not the release key).
local_ci() {
  local rc
  "$PY" scripts/local_ci.py --repo "$C" --commit "$SHA" --plan deploy/local-ci/certification-forge.json \
    --output "$W/local-ci" --signing-key "$RUNNER_KEY" \
    --tools "${CERTFORGE_SCANNER_TOOLS:-$BASE/scanners}" \
    --runner-id "${CERTFORGE_RUNNER_ID:-$(hostname -s)}"
  rc=$?
  if [ -f "$W/local-ci/local-ci-record.json" ]; then
    openssl pkey -in "$RUNNER_KEY" -pubout -out "$W/runner-key.pub.pem" &&
      cp "$W/local-ci/local-ci-record.json" "$W/local-ci-record.json" || return 1
  fi
  return "$rc"
}

log "qualifying $SHA from $BRANCH in $W"
if ! clone >"$W/logs/clone.log" 2>&1; then
  record "ci clone rc" 1
  stop "cannot check out $SHA from $BRANCH of $SOURCE; see $W/logs/clone.log"
fi

P4_REPORT=$W/p4-runs/p4-${SHA:0:7}-qualify/p4_hostile_result.json
step "ci install rc" install "" install
step "P4 exit" p4 "$P4_REPORT" p4_gate
step "ci compileall rc" compileall "" "$PY" -m compileall -q src tests
step "ci verify_p1 rc" verify_p1 "$C/artifacts/p1_verification_report.json" "$PY" scripts/verify_p1.py
step "ci p6 rc" p6 "$C/artifacts/p6_acceptance.summary.json" "$PY" scripts/p6_acceptance.py
step "ci p7 rc" p7 "$C/artifacts/p7_acceptance_report.json" "$PY" scripts/p7_acceptance.py
step "ci pytest rc" pytest "" "$PY" -m pytest -q
step "ci docker-sandbox rc" docker-sandbox "" docker_sandbox
if [ -e "$RUNNER_KEY" ]; then
  step "ci local_ci rc" local-ci "" local_ci
else
  log "no runner key at $RUNNER_KEY: no own-machine record"
fi

echo "DONE commit=$SHA" >>"$W/status.txt"
log "DONE $SHA red=$RED work=$W"
exit "$RED"
