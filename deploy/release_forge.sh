#!/usr/bin/env bash
# Exact-commit release of all three Certification Forge services. See docs/OPERATIONS.md.
#   release_forge.sh seal   <full-sha> <work-dir> [--check]  check every gate, sign readiness
#   release_forge.sh deploy <full-sha> <work-dir> [--check]  promote with deploy_forge.sh
set -euo pipefail

log() { echo "$(date -u +%H:%M:%SZ) $*"; }
stop() { log "STOP $*" >&2; exit 1; }
usage() { echo "usage: release_forge.sh seal|deploy <40-hex-sha> <work-dir> [--check]" >&2; exit 2; }

[ $# -eq 3 ] || [ $# -eq 4 ] || usage
MODE=$1 SHA=$2 CHECK=0
case "$MODE" in seal|deploy) ;; *) usage ;; esac
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || usage
if [ $# -eq 4 ]; then [ "$4" = --check ] || usage; CHECK=1; fi
W=$(cd "$3" && pwd) || usage

C=$W/candidate
PY=$C/.ci-venv/bin/python
STATE=${CERTFORGE_STATE_ROOT:-/home/forge/echo-certification-forge/var}
CURRENT_LINK=${CERTFORGE_CURRENT_LINK:-/home/forge/echo-certification-forge-current}
DB=${ECHO_CERTFORGE_DB:-/mnt/documentation/echo/certforge/certforge.sqlite3}
ADAPTER=${ECHO_CERTFORGE_PROD_ADAPTER_DIR:?set it to the qualified adapter directory}
ADAPTER_REPORT=${ECHO_CERTFORGE_ADAPTER_ACCEPTANCE_REPORT:-$ADAPTER/adapter-acceptance-report.json}
OUT=$STATE/product-readiness/$SHA
EV=$OUT/seal-evidence
REPORT=$OUT/product-readiness.json
API=echo-certforge
D1=echo-certforge-dispatcher
D2=echo-certforge-dispatcher-2
D2CONF=${CERTFORGE_SYSTEMD_DIR:-/etc/systemd/system}/$D2.service.d/10-release.conf
PROC=${CERTFORGE_PROC_ROOT:-/proc}
SETTLE_S=${CERTFORGE_SETTLE_S:-8}
DEPLOY_LOCK=${CERTFORGE_DEPLOY_LOCK:-/run/lock/echo-certforge-deploy.lock}
mkdir -p "$W/tmp"
export TMPDIR=$W/tmp HOME=${HOME:-/home/forge} PYTHONDONTWRITEBYTECODE=1

# holds <expression>: true only if the JSON object d on stdin satisfies it. Python, not jq, so the
# tests of this script also run in the check container, which has no jq.
holds() {
  python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if eval("(" + sys.argv[1] + ")") else 1)' "$1"
}

# The last status.txt line for one gate at this commit: a later red run beats an earlier green one.
green() {
  local line
  line=$(grep -E " $1=[0-9]+ commit=$SHA( report=[0-9a-f]{64})?\$" "$W/status.txt" | tail -n 1) || true
  [[ "$line" == *" $1=0 commit=$SHA"* ]] || stop "gate not green for $SHA: $1"
  GATE_REPORT=
  if [[ "$line" == *" report="* ]]; then GATE_REPORT=${line##* report=}; fi
}

# A report file counts only if it is the one the green gate line was written for.
green_report() {
  local digest
  green "$1"
  [ -n "$GATE_REPORT" ] || stop "gate line names no report: $1"
  digest=$(sha256sum "$2") || stop "report missing: $2"
  [ "${digest%% *}" = "$GATE_REPORT" ] || stop "$2 is not the report of this gate run"
}

# A gate this script does not know by name still counts: its latest line for this commit must be green.
no_red_gate() {
  local red
  red=$(sed -nE "s/^[^ ]+ (.+)=([0-9]+) commit=$SHA( report=[0-9a-f]{64})?\$/\2 \1/p" "$W/status.txt" |
    awk '{rc=$1; sub(/^[0-9]+ /, ""); last[$0]=rc} END {for (gate in last) if (last[gate] != "0") print gate}' |
    paste -sd, -) || stop "cannot read status.txt"
  [ -z "$red" ] || stop "gate not green for $SHA: $red"
}

# Sets CI_KIND and CI_FILE. A hosted run and an own-machine record are never mixed.
ci_evidence() {
  local hosted=$W/hosted-ci.json own=$W/local-ci-record.json
  [ ! -e "$hosted" ] || [ ! -e "$own" ] || stop "both $hosted and $own are present; keep exactly one"
  if [ -e "$own" ]; then
    CI_KIND=own-machine-run CI_FILE=$own
    [ -f "$W/runner-key.pub.pem" ] || stop "runner public key missing: $W/runner-key.pub.pem"
  else
    CI_KIND=hosted-run CI_FILE=$hosted
    [ -f "$hosted" ] || stop "no CI evidence: need $hosted or $own"
    holds "d['status']=='completed' and d['conclusion']=='success' and d['headSha']=='$SHA'" \
      <"$hosted" || stop "hosted CI not green for $SHA"
  fi
  log "CI evidence: $CI_KIND ($CI_FILE)"
}

all_gates() {
  local head dirty found step
  [ -f "$W/status.txt" ] || stop "no status.txt in $W"
  grep -qx "DONE commit=$SHA" "$W/status.txt" || stop "qualification has not finished for $SHA"
  head=$(git -C "$C" rev-parse HEAD)
  [ "$head" = "$SHA" ] || stop "candidate is not $SHA"
  # P2 and P3 evidence is committed, so a changed copy is not the evidence of this commit.
  dirty=$(git --no-optional-locks -C "$C" status --porcelain --untracked-files=no -- \
    src scripts tests policies contracts deploy acceptance pyproject.toml \
    artifacts/p2_forge_acceptance.json artifacts/p3_forge_acceptance.json)
  [ -z "$dirty" ] || stop "candidate source modified"
  ci_evidence
  for step in install compileall pytest docker-sandbox; do green "ci $step rc"; done
  green_report "ci verify_p1 rc" "$C/artifacts/p1_verification_report.json"
  green_report "ci p6 rc" "$C/artifacts/p6_acceptance.summary.json"
  green_report "ci p7 rc" "$C/artifacts/p7_acceptance_report.json"

  green "P4 exit"
  [ -n "$GATE_REPORT" ] || stop "gate line names no report: P4 exit"
  found=$(find "$W/p4-runs" -name '*.json' -size +20k -not -path '*/src/*' -exec sha256sum {} +) ||
    stop "no P4 report"
  P4=$(awk -v d="$GATE_REPORT" '$1==d {sub(/^[^ ]+ +/, ""); print; exit}' <<<"$found")
  [ -n "$P4" ] || stop "no P4 report matching the P4 gate line"
  holds "d['completed_phase_gate']=='P4' and d['run_outcome']=='COMPLETE' and d['passed'] is True
    and d['source_commit']=='$SHA' and not d.get('failed_checks')" <"$P4" ||
    stop "P4 report is not a completed gate for $SHA"

  no_red_gate

  # The same validators master_acceptance.py applies when it signs. An own-machine record must not
  # be signed with the release key, whose public half is read here.
  PYTHONPATH=$C/src "$PY" - "$C" "$SHA" "$P4" "$ADAPTER_REPORT" "$CI_FILE" "$CI_KIND" \
    "$W/runner-key.pub.pem" "$STATE/trusted-public-keys/run-signing-key.pem" <<'PY' || stop "gate evidence rejected"
import importlib.util
import sys
from pathlib import Path

root, sha = Path(sys.argv[1]), sys.argv[2]
spec = importlib.util.spec_from_file_location("master", root / "scripts" / "master_acceptance.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
artifacts = root / "artifacts"
for name, path, check in (
    ("P1", artifacts / "p1_verification_report.json", lambda v: m._generic_passed(v, "P1")),
    ("P2", artifacts / "p2_forge_acceptance.json", lambda v: m._complete_passed(v, "P2")),
    ("P3", artifacts / "p3_forge_acceptance.json", lambda v: m._complete_passed(v, "P3")),
    ("P4", Path(sys.argv[3]), m._p4),
    ("P5", Path(sys.argv[4]), m._p5),
    ("P6", artifacts / "p6_acceptance.summary.json", m._p6),
    ("P7", artifacts / "p7_acceptance_report.json", m._p7),
    ("SDK", root / "contracts" / "certforge-sdk-capabilities.v1.json", m._sdk),
):
    try:
        m._gate(name, path, check)
    except (OSError, ValueError) as error:
        raise SystemExit(f"{name}: {error}")
ci_file, kind = Path(sys.argv[5]), sys.argv[6]
try:
    if kind == "own-machine-run":
        from echo_certification_forge.signing import TrustedPublicKeyRegistry

        release = TrustedPublicKeyRegistry.empty().add_pem(Path(sys.argv[8]).read_text(encoding="ascii"))
        gate = m._local_ci_gate(ci_file, Path(sys.argv[7]), sha, release)
        print("CI verified:", gate["evidence_kind"], "runner", gate["runner_id"])
    else:
        m._gate("CI", ci_file, lambda v: m._ci(v, sha))
except (OSError, ValueError) as error:
    raise SystemExit(f"CI: {error}")
p3 = m._load(artifacts / "p3_forge_acceptance.json")[0]
for name, digest in p3["source_identity"].items():
    if m.sha256_bytes((root / name).read_bytes()) != digest:
        raise SystemExit(f"P3: evidence was produced from a different {name}")
PY
  log "every gate green for $SHA; P4=$P4"
}

verify_readiness() {
  PYTHONPATH=$C/src "$PY" - "$REPORT" "$STATE/trusted-public-keys" "$SHA" "$ADAPTER_REPORT" <<'PY' || stop "readiness not verified"
from pathlib import Path
import sys

from echo_certification_forge.product_readiness import verify_product_readiness
from echo_certification_forge.signing import TrustedPublicKeyRegistry

s = verify_product_readiness(
    Path(sys.argv[1]),
    TrustedPublicKeyRegistry.from_directory(Path(sys.argv[2])),
    expected_source_commit=sys.argv[3],
    adapter_report_path=Path(sys.argv[4]),
)
if not s.ready:
    raise SystemExit(f"readiness verification failed: {s.reason}")
print("readiness verified", s.report_sha256)
PY
}

seal() {
  local key=$STATE/run-signing-key.pem stamp tree_dir tree ci_args
  all_gates
  [ ! -e "$REPORT" ] || stop "readiness already exists: $REPORT"
  [ -r "$key" ] || stop "signing key not readable: $key"
  if [ "$CHECK" = 1 ]; then log "CHECK OK seal $SHA"; return; fi
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  tree_dir=$(mktemp -d "$W/tmp/tree.XXXXXX")
  git -C "$C" archive "$SHA" | tar -x -C "$tree_dir"
  tree=$(PYTHONPATH=$C/src "$PY" -c 'import sys; from pathlib import Path
from echo_certification_forge.acquisition import _tree_digest
print(_tree_digest(Path(sys.argv[1])))' "$tree_dir")
  mkdir -p "$EV"
  cp "$C/artifacts/p1_verification_report.json" "$EV/p1.json"
  cp "$C/artifacts/p2_forge_acceptance.json" "$EV/p2.json"
  cp "$C/artifacts/p3_forge_acceptance.json" "$EV/p3.json"
  cp "$P4" "$EV/p4.json"
  cp "$ADAPTER_REPORT" "$EV/p5.json"
  cp "$C/artifacts/p6_acceptance.summary.json" "$EV/p6.json"
  cp "$C/artifacts/p7_acceptance_report.json" "$EV/p7.json"
  cp "$C/contracts/certforge-sdk-capabilities.v1.json" "$EV/sdk.json"
  if [ "$CI_KIND" = own-machine-run ]; then
    cp "$CI_FILE" "$EV/local-ci-record.json"
    cp "$W/runner-key.pub.pem" "$EV/runner-key.pub.pem"
    ci_args=(--local-ci "$EV/local-ci-record.json" --local-ci-public-key "$EV/runner-key.pub.pem")
  else
    cp "$CI_FILE" "$EV/ci.json"
    ci_args=(--ci "$EV/ci.json")
  fi
  PYTHONPATH=$C/src "$PY" "$C/scripts/master_acceptance.py" \
    --fixture "$C/acceptance/master-imperfect-app" --output "$OUT" \
    --source-commit "$SHA" --source-tree-sha256 "$tree" --signing-key "$key" \
    --vulnerability-policy "$C/policies/master-vulnerable-dependencies.v1.json" \
    --rule-manifest "$C/policies/mandatory-rules.v2.json" \
    --p1 "$EV/p1.json" --p2 "$EV/p2.json" --p3 "$EV/p3.json" --p4 "$EV/p4.json" \
    --p5 "$EV/p5.json" --p6 "$EV/p6.json" --p7 "$EV/p7.json" \
    --sdk "$EV/sdk.json" "${ci_args[@]}" --run-id "master-${SHA:0:7}-$stamp"
  verify_readiness
  log "SEALED $SHA with CI evidence: $CI_KIND"
}

prop() { systemctl show "$1.service" --property "$2" --value; }

no_run_in_flight() {
  python3 - "$DB" <<'PY' || stop "a certification run is in flight, or the database cannot be read"
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
busy = 0
for table, states in (
    ("subscriber_run_dispatches", ("CLAIMED", "EXECUTING", "RUNNING", "DISPATCHING")),
    ("subscriber_run_reservations", ("EXECUTING", "STARTED")),
):
    rows = c.execute(f"select state,count(*) from {table} group by state").fetchall()
    print(table, rows)
    busy += sum(n for state, n in rows if state in states)
sys.exit(1 if busy else 0)
PY
}

# Sets D2_LOAD, D2_STATE and HAD_CONF, and refuses anything that could not be put back.
inspect_second_dispatcher() {
  local key conf
  D2_LOAD=$(prop "$D2" LoadState)
  D2_STATE='' HAD_CONF=0
  case "$D2_LOAD" in
    not-found) log "$D2 is not installed: it will not be created"; return ;;
    loaded) ;;
    *) stop "$D2 has LoadState '$D2_LOAD'" ;;
  esac
  D2_STATE=$(prop "$D2" ActiveState)
  case "$D2_STATE" in
    active) ;;
    inactive|failed) log "$D2 is $D2_STATE: it will be bound but not started" ;;
    *) stop "$D2 is '$D2_STATE'; settle it first" ;;
  esac
  sudo -n true || stop "sudo is not available"
  if sudo -n test -f "$D2CONF"; then
    HAD_CONF=1
    conf=$(sudo -n cat "$D2CONF") || stop "cannot read $D2CONF"
    for key in ECHO_CERTFORGE_SOURCE_COMMIT ECHO_CERTFORGE_PRODUCT_READINESS_REPORT; do
      [ "$(grep -v '^#' <<<"$conf" | grep -c "$key")" = 1 ] &&
        [ "$(grep -c "^Environment=$key=" <<<"$conf")" = 1 ] ||
        stop "$D2CONF does not set $key exactly once on its own Environment= line"
    done
  fi
}

bind_second_dispatcher() {
  local new=$W/tmp/d2-10-release.conf.new
  if [ "$HAD_CONF" = 1 ]; then
    # Only the two release lines change; anything else in the drop-in stays.
    sed \
      -e "s|^Environment=ECHO_CERTFORGE_SOURCE_COMMIT=.*|Environment=ECHO_CERTFORGE_SOURCE_COMMIT=$SHA|" \
      -e "s|^Environment=ECHO_CERTFORGE_PRODUCT_READINESS_REPORT=.*|Environment=ECHO_CERTFORGE_PRODUCT_READINESS_REPORT=$REPORT|" \
      "$D2_BACKUP" >"$new"
    sudo -n cp "$new" "$D2CONF"
  else
    printf '# exact release binding\n[Service]\nEnvironment=ECHO_CERTFORGE_SOURCE_COMMIT=%s\nEnvironment=ECHO_CERTFORGE_PRODUCT_READINESS_REPORT=%s\n' \
      "$SHA" "$REPORT" >"$new"
    sudo -n install -d -m 0755 "$(dirname "$D2CONF")"
    sudo -n install -m 0644 "$new" "$D2CONF"
  fi
  rm -f "$new" # it can hold other settings from the drop-in
  sudo -n systemctl daemon-reload
}

# The release the current link points to, or "none". readlink -f alone names a missing link itself.
current_release() {
  if [ -e "$CURRENT_LINK" ]; then readlink -f "$CURRENT_LINK"; else echo none; fi
}

restore_second_dispatcher() {
  local rc=$? ok=1 state conf unit states='' now
  trap - EXIT
  trap '' INT TERM HUP
  set +e
  log "restoring $D2"
  sudo -n systemctl stop "$D2.service" || ok=0
  if [ "$HAD_CONF" = 1 ]; then
    sudo -n cp "$D2_BACKUP" "$D2CONF"
    if sudo -n cat "$D2CONF" | cmp -s - "$D2_BACKUP"; then
      conf="as before"
    else
      conf="NOT RESTORED, good copy in $D2_BACKUP" ok=0
    fi
  else
    sudo -n rm -f "$D2CONF"
    if sudo -n test -e "$D2CONF"; then
      conf="STILL PRESENT, there was none before" ok=0
    else
      conf="absent, as before"
    fi
  fi
  sudo -n systemctl daemon-reload || ok=0
  now=$(current_release)
  if [ "$D2_STATE" = active ] && [ "$now" = "$PREV" ]; then
    sudo -n systemctl start "$D2.service" || ok=0
    sleep "$SETTLE_S"
    state=$(prop "$D2" ActiveState)
    [ "$state" = active ] || ok=0
  else
    state=$(prop "$D2" ActiveState)
    [ "$state" != active ] || ok=0
  fi
  for unit in "$API" "$D1" "$D2"; do states+=" $unit=$(prop "$unit" ActiveState)"; done
  if [ "$ok" = 1 ] && [ "$D2_STATE" = active ] && [ "$now" != "$PREV" ]; then
    log "$D2 LEFT STOPPED because the release changed (was $PREV, now $now); drop-in $conf"
    log "once the release state is settled, start it with: sudo systemctl start $D2.service"
  elif [ "$ok" = 1 ]; then
    log "$D2 restored: $state (was $D2_STATE), drop-in $conf"
  else
    log "!!!!!!!! RESTORE OF $D2 FAILED !!!!!!!!" >&2
    log "!! $D2 is '$state', was '$D2_STATE'" >&2
    log "!! drop-in $D2CONF: $conf" >&2
  fi
  log "FAILED rc=$rc; services:$states; current release: $now"
  [ "$rc" != 0 ] || rc=1
  exit "$rc"
}

prove_running() {
  local unit=$1 release=$2 state pid cwd
  state=$(prop "$unit" ActiveState)
  [ "$state" = active ] || stop "$unit is $state"
  pid=$(prop "$unit" MainPID)
  [ "${pid:-0}" -gt 1 ] || stop "$unit has no main process"
  tr '\0' '\n' <"$PROC/$pid/environ" | grep -x "ECHO_CERTFORGE_SOURCE_COMMIT=$SHA" >/dev/null ||
    stop "$unit not bound to $SHA"
  cwd=$(readlink -f "$PROC/$pid/cwd")
  [ "$cwd" = "$release" ] || stop "$unit runs from $cwd, not the current release $release"
  log "$unit active pid=$pid release=$(basename "$release")"
}

deploy() {
  local api_pid service_db release status copy umask_was
  all_gates
  verify_readiness
  no_run_in_flight
  api_pid=$(prop "$API" MainPID)
  if [ "${api_pid:-0}" -gt 1 ]; then
    service_db=$(tr '\0' '\n' <"$PROC/$api_pid/environ" | sed -n 's/^ECHO_CERTFORGE_DB=//p')
    [ -z "$service_db" ] || [ "$service_db" = "$DB" ] ||
      stop "$API uses the database $service_db, not $DB; set ECHO_CERTFORGE_DB"
  fi
  [ -f "$C/deploy/deploy_forge.sh" ] || stop "candidate has no deploy_forge.sh"
  [ ! -e "$DEPLOY_LOCK" ] || flock -n "$DEPLOY_LOCK" true || stop "a deployment is already running"
  inspect_second_dispatcher
  if [ "$CHECK" = 1 ]; then log "CHECK OK deploy $SHA"; return; fi

  exec 8>"${CERTFORGE_RELEASE_LOCK:-/run/lock/echo-certforge-release.lock}"
  flock -n 8 || stop "another release is already running"
  PREV=$(current_release)
  log "previous release $PREV"
  umask_was=$(umask)
  umask 077 # the drop-in copy and the database copy are private
  if [ "$D2_LOAD" = loaded ]; then
    D2_BACKUP=$W/d2-10-release.conf.before
    if [ "$HAD_CONF" = 1 ]; then sudo -n cat "$D2CONF" >"$D2_BACKUP"; fi
    trap restore_second_dispatcher EXIT
    # deploy_forge.sh does not know this dispatcher: keep it off the database while the release changes.
    if [ "$D2_STATE" = active ]; then
      sudo -n systemctl stop "$D2.service"
      [ "$(prop "$D2" ActiveState)" != active ] || stop "$D2 would not stop"
      no_run_in_flight # it may have claimed a run since the first look
    fi
  fi
  copy=$W/certforge-before-$SHA-$(date -u +%Y%m%dT%H%M%SZ).sqlite3
  python3 - "$DB" "$copy" <<'PY' || stop "database copy failed"
import sqlite3, sys
a = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
b = sqlite3.connect(sys.argv[2])
with b:
    a.backup(b)
result = b.execute("pragma integrity_check").fetchone()[0]
print("database copy", result)
sys.exit(0 if result == "ok" else 1)
PY
  umask "$umask_was"

  CERTFORGE_SOURCE_REPO=$C CERTFORGE_BRANCH=main CERTFORGE_EXPECTED_COMMIT_SHA=$SHA \
    CERTFORGE_PRODUCT_READINESS_REPORT=$REPORT CERTFORGE_ADAPTER_MODE=required \
    CERTFORGE_STAGING_PORT=${CERTFORGE_STAGING_PORT:-8399} \
    CERTFORGE_STATE_ROOT=$STATE CERTFORGE_CURRENT_LINK=$CURRENT_LINK \
    ECHO_CERTFORGE_PROD_ADAPTER_DIR=$ADAPTER ECHO_CERTFORGE_ADAPTER_ACCEPTANCE_REPORT=$ADAPTER_REPORT \
    bash "$C/deploy/deploy_forge.sh"

  if [ "$D2_LOAD" = loaded ]; then
    bind_second_dispatcher
    if [ "$D2_STATE" = active ]; then sudo -n systemctl start "$D2.service"; fi
  fi
  sleep "$SETTLE_S"
  release=$(readlink -f "$CURRENT_LINK")
  [ "$(cat "$release/.certforge-release-sha")" = "$SHA" ] || stop "current release is not $SHA"
  prove_running "$API" "$release"
  prove_running "$D1" "$release"
  if [ "$D2_STATE" = active ]; then
    prove_running "$D2" "$release"
  elif [ "$D2_LOAD" = loaded ]; then
    [ "$(prop "$D2" ActiveState)" != active ] || stop "$D2 was started but must stay off"
    [[ " $(prop "$D2" Environment) " == *" ECHO_CERTFORGE_SOURCE_COMMIT=$SHA "* ]] ||
      stop "$D2 not bound to $SHA"
    log "$D2 left $D2_STATE, bound to $SHA"
  fi
  status=$(curl -fsS "http://127.0.0.1:${CERTFORGE_PROD_PORT:-8309}/v1/status")
  holds "d['release_verdict']=='PRODUCTION_READY' and d['source_commit']=='$SHA'" <<<"$status" ||
    stop "live status is not PRODUCTION_READY for $SHA"
  trap - EXIT
  curl -sS -o /dev/null -w 'public status http %{http_code}\n' https://cert.echo-op.com/v1/status || true
  log "DEPLOYED $SHA previous=$PREV"
}

"$MODE"
