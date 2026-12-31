"""deploy/release_forge.sh, run for real against stand-ins for systemd, sudo, git, curl and deploy_forge.sh."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from echo_certification_forge.canonical import to_utc_iso, utc_now
from echo_certification_forge.local_ci_evidence import PLAN_PATH, RUNNER_KEYS_PATH, parse_plan, plan_steps
from echo_certification_forge.local_ci_scanners import REVIEWED_PATH, tool_digest
from echo_certification_forge.signing import Ed25519VerdictSigner

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "release_forge.sh"
SHA = "a1" * 20
OTHER = "b2" * 20
OLD = "c3" * 20
API, D1, D2 = "echo-certforge", "echo-certforge-dispatcher", "echo-certforge-dispatcher-2"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not all(shutil.which(t) for t in ("bash", "flock")),
    reason="release_forge.sh needs bash and flock",
)

# One program plays systemctl and deploy_forge.sh so both see the same service state.
FAKE_SYSTEM = r'''
import json, os, sys
from pathlib import Path

fake = Path(os.environ["FAKE_ROOT"])
state_file = fake / "units.json"
units = json.loads(state_file.read_text())
flags = json.loads((fake / "flags.json").read_text())
link = fake / "current"
conf = fake / "systemd" / "echo-certforge-dispatcher-2.service.d" / "10-release.conf"


def note(line):
    with (fake / "calls.log").open("a") as log:
        log.write(line + "\n")


def conf_env():
    if not conf.exists():
        return []
    return [l[len("Environment="):] for l in conf.read_text().splitlines() if l.startswith("Environment=")]


def start(name, env):
    unit = units[name]
    fake_pid = fake / "next_pid"
    pid = int(fake_pid.read_text()) + 1
    fake_pid.write_text(str(pid))
    proc = fake / "proc" / str(pid)
    proc.mkdir(parents=True)
    if flags.get("wrong_commit") == name:
        env = ["ECHO_CERTFORGE_SOURCE_COMMIT=" + "d4" * 20]
    env = env + ["ECHO_CERTFORGE_DB=" + str(fake / "db.sqlite3")]
    (proc / "environ").write_bytes(b"\0".join(e.encode() for e in env) + b"\0")
    os.symlink(os.path.realpath(link), proc / "cwd")
    unit["ActiveState"] = "active"
    unit["MainPID"] = str(pid)


args = sys.argv[1:]
if args[0] == "deploy":
    sha = os.environ["CERTFORGE_EXPECTED_COMMIT_SHA"]
    note(f"deploy {sha} d2={units['echo-certforge-dispatcher-2']['ActiveState']}")
    if flags.get("fail_deploy"):
        sys.exit(1)
    release = fake / "releases" / sha
    release.mkdir(parents=True)
    (release / ".certforge-release-sha").write_text(sha + "\n")
    link.unlink(missing_ok=True)
    link.symlink_to(release)
    for name in ("echo-certforge", "echo-certforge-dispatcher"):
        start(name, ["ECHO_CERTFORGE_SOURCE_COMMIT=" + sha])
elif args[0] == "show":
    unit = units.get(args[1].removesuffix(".service"), {"LoadState": "not-found", "ActiveState": "inactive"})
    print(unit.get(args[args.index("--property") + 1], ""))
else:
    note("systemctl " + " ".join(args))
    if args[0] == "daemon-reload":
        units["echo-certforge-dispatcher-2"]["Environment"] = " ".join(conf_env())
    else:
        name = args[1].removesuffix(".service")
        if args[0] == "stop" and units[name]["ActiveState"] == "active":
            units[name].update(ActiveState="inactive", MainPID="0")
        elif args[0] == "start":
            if flags.get("fail_start"):
                sys.exit(1)
            start(name, conf_env())
state_file.write_text(json.dumps(units))
'''

FAKE_GIT = r'''#!/usr/bin/env bash
while [ "$1" != rev-parse ] && [ "$1" != status ] && [ "$1" != archive ] && [ "$1" != show ]; do
  [ "$1" = -C ] && { repo=$2; shift; }
  shift
done
case "$1" in
  rev-parse) case "$2" in *tree*) printf '%040d\n' 7 ;; *) cat "$FAKE_ROOT/head" ;; esac ;;
  show) cat "$repo/${2#*:}" ;;
  status) cat "$FAKE_ROOT/dirty" ;;
  archive) tar -c -C "$repo" policies ;;
esac
'''

FAKE_CURL = r'''#!/usr/bin/env bash
case "$*" in
  *127.0.0.1*) cat "$FAKE_ROOT/status.json" ;;
  *) printf 'public status http 200\n' ;;
esac
'''

# Stands in for master_acceptance.py (which needs Docker): signs with the real library.
FAKE_MASTER = r'''
import json, sys
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from echo_certification_forge.canonical import sha256_bytes, to_utc_iso
from echo_certification_forge.product_readiness import create_product_readiness_envelope
from echo_certification_forge.signing import Ed25519VerdictSigner

args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
Path(__file__).with_name("master-args.json").write_text(json.dumps(args))
now = datetime.now(UTC)
envelope = create_product_readiness_envelope(
    signer=Ed25519VerdictSigner.from_private_pem(Path(args["--signing-key"]).read_bytes()),
    source_commit=args["--source-commit"],
    source_tree_sha256=args["--source-tree-sha256"],
    generated_at=to_utc_iso(now),
    expires_at=to_utc_iso(now + timedelta(days=1)),
    gates={n: {"state": "COMPLETE", "evidence_sha256": sha256_bytes(n.encode())}
           for n in ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "SDK", "CI", "MASTER")},
    master_run={"run_id": args["--run-id"], "run_outcome": "COMPLETE", "target_release_verdict": "NOT_READY",
                "signed_verdict_verified": True, "evidence_chain_verified": True, "sandbox_isolation": "docker",
                "requirements_passed": True, "rerun_command": "stand-in"},
)
out = Path(args["--output"])
out.mkdir(parents=True, exist_ok=True)
(out / "product-readiness.json").write_text(json.dumps(asdict(envelope)))
'''

GATES = (
    "ci install rc", "ci compileall rc", "ci verify_p1 rc", "ci p6 rc", "ci p7 rc", "ci pytest rc", "P4 exit",
    "ci docker-sandbox rc",
)
REPORTS = {
    "ci verify_p1 rc": "candidate/artifacts/p1_verification_report.json",
    "ci p6 rc": "candidate/artifacts/p6_acceptance.summary.json",
    "ci p7 rc": "candidate/artifacts/p7_acceptance_report.json",
    "P4 exit": "p4-runs/run/p4_hostile_result.json",
}


def _executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def _json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


@dataclass
class Rig:
    root: Path

    @property
    def work(self) -> Path:
        return self.root / "work"

    @property
    def state(self) -> Path:
        return self.root / "state"

    @property
    def report(self) -> Path:
        return self.state / "product-readiness" / SHA / "product-readiness.json"

    @property
    def dropin(self) -> Path:
        return self.root / "systemd" / f"{D2}.service.d" / "10-release.conf"

    def run(self, *args: str, sha: str = SHA) -> subprocess.CompletedProcess[str]:
        mode, *rest = args
        env = {
            **os.environ,
            "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "FAKE_ROOT": str(self.root),
            "CERTFORGE_STATE_ROOT": str(self.state),
            "CERTFORGE_CURRENT_LINK": str(self.root / "current"),
            "CERTFORGE_SYSTEMD_DIR": str(self.root / "systemd"),
            "CERTFORGE_PROC_ROOT": str(self.root / "proc"),
            "CERTFORGE_SETTLE_S": "0",
            "CERTFORGE_DEPLOY_LOCK": str(self.root / "deploy.lock"),
            "CERTFORGE_RELEASE_LOCK": str(self.root / "release.lock"),
            "ECHO_CERTFORGE_DB": str(self.root / "db.sqlite3"),
            "ECHO_CERTFORGE_PROD_ADAPTER_DIR": str(self.root / "adapter"),
        }
        env.pop("ECHO_CERTFORGE_ADAPTER_ACCEPTANCE_REPORT", None)
        return subprocess.run(
            ["bash", str(SCRIPT), mode, sha, str(self.work), *rest],
            capture_output=True, text=True, timeout=120, env=env,
        )

    def calls(self) -> list[str]:
        log = self.root / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def units(self) -> dict:
        return json.loads((self.root / "units.json").read_text())

    def set_unit(self, name: str, **values: str) -> None:
        units = self.units()
        units[name].update(values)
        _json(self.root / "units.json", units)

    def flag(self, **values: object) -> None:
        _json(self.root / "flags.json", values)

    def write_status(self, *, drop: str = "", red: str = "", other: str = "", extra: str = "", done: str = SHA) -> None:
        lines = []
        for gate in GATES:
            if gate == drop:
                continue
            line = f"00:00:00Z {gate}={1 if gate == red else 0} commit={OTHER if gate == other else SHA}"
            if gate in REPORTS:
                line += f" report={sha256((self.work / REPORTS[gate]).read_bytes()).hexdigest()}"
            lines.append(line)
        if extra:
            lines.append(extra)
        lines.append(f"DONE commit={done}")
        (self.work / "status.txt").write_text("\n".join(lines) + "\n")

    def database(self, dispatch: str = "COMPLETED", reservation: str = "COMPLETED") -> None:
        db = self.root / "db.sqlite3"
        db.unlink(missing_ok=True)
        with sqlite3.connect(db) as c:
            for table, state in (("dispatches", dispatch), ("reservations", reservation)):
                c.execute(f"create table subscriber_run_{table}(state text)")
                c.execute(f"insert into subscriber_run_{table} values (?)", (state,))

    def seal_ok(self) -> None:
        result = self.run("seal")
        assert result.returncode == 0, result.stdout + result.stderr

    def snapshot(self) -> dict[str, bytes]:
        """Everything outside the work folder, except the stand-ins' own call log."""
        return {
            str(p): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and not p.is_symlink() and self.work not in p.parents and p.name != "calls.log"
        }


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    r = Rig(tmp_path)
    candidate = r.work / "candidate"
    for folder in ("src", "contracts", "policies"):
        shutil.copytree(ROOT / folder, candidate / folder, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    for name in ("scripts/master_acceptance.py", "scripts/p3_forge_acceptance.py",
                 "artifacts/p2_forge_acceptance.json", "artifacts/p3_forge_acceptance.json"):
        (candidate / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, candidate / name)
    _json(candidate / "artifacts/p1_verification_report.json", {"passed": True})
    _json(candidate / "artifacts/p6_acceptance.summary.json", {"passed": True, "checks_total": 12, "checks_passed": 12})
    _json(candidate / "artifacts/p7_acceptance_report.json", {"passed": True, "scenarios": {"one": {"passed": True}}})
    _json(r.work / "p4-runs/run/p4_hostile_result.json", {
        "completed_phase_gate": "P4", "run_outcome": "COMPLETE", "passed": True, "source_commit": SHA,
        "failed_checks": [], "padding": "x" * 30000,
    })
    _json(r.work / "hosted-ci.json", {"status": "completed", "conclusion": "success", "headSha": SHA})
    r.write_status()

    (candidate / "deploy").mkdir()
    (candidate / "deploy/deploy_forge.sh").write_text(f'exec "{sys.executable}" "$FAKE_ROOT/system.py" deploy\n')
    (candidate / ".ci-venv/bin").mkdir(parents=True)
    (tmp_path / "master.py").write_text(FAKE_MASTER)
    _executable(candidate / ".ci-venv/bin/python", (
        "#!/usr/bin/env bash\n"
        f'case "$1" in */master_acceptance.py) exec "{sys.executable}" "$FAKE_ROOT/master.py" "$@" ;; esac\n'
        f'exec "{sys.executable}" "$@"\n'
    ))

    _json(tmp_path / "adapter/adapter-acceptance-report.json", {
        "schema_version": "1.0.0", "adapter_gate": "GO", "adapter_gate_eligible": True,
        "accepted_adapters": ["gs343", "r2d2"],
        "policy": {"required_maturity": "STABLE", "minimum_cases": 3,
                   "required_adapters": [{"adapter_id": "gs343"}, {"adapter_id": "r2d2"}]},
        "records": [{"identity": {"adapter_id": a, "maturity": "STABLE"},
                     "quality": {"adapter_id": a, "passed_cases": 240, "total_cases": 240, "critical_failures": []}}
                    for a in ("gs343", "r2d2")],
    })

    key = Ed25519PrivateKey.generate()
    (r.state / "trusted-public-keys").mkdir(parents=True)
    (r.state / "run-signing-key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (r.state / "trusted-public-keys/run-signing-key.pem").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    (tmp_path / "bin").mkdir()
    (tmp_path / "system.py").write_text(FAKE_SYSTEM)
    _executable(tmp_path / "bin/systemctl", f'#!/usr/bin/env bash\nexec "{sys.executable}" "$FAKE_ROOT/system.py" "$@"\n')
    _executable(tmp_path / "bin/sudo", '#!/usr/bin/env bash\n[ "$1" = -n ] && shift\nexec "$@"\n')
    _executable(tmp_path / "bin/git", FAKE_GIT)
    _executable(tmp_path / "bin/curl", FAKE_CURL)

    (tmp_path / "head").write_text(SHA + "\n")
    (tmp_path / "dirty").write_text("")
    (tmp_path / "next_pid").write_text("100")
    _json(tmp_path / "status.json", {"release_verdict": "PRODUCTION_READY", "source_commit": SHA})
    _json(tmp_path / "units.json", {
        name: {"LoadState": "loaded", "ActiveState": "active", "MainPID": "0"} for name in (API, D1, D2)
    })
    r.flag()
    r.database()
    (tmp_path / "releases/old").mkdir(parents=True)
    (tmp_path / "current").symlink_to(tmp_path / "releases/old")
    r.dropin.parent.mkdir(parents=True)
    r.dropin.write_text(
        "# exact release binding\n[Service]\n"
        f"Environment=ECHO_CERTFORGE_SOURCE_COMMIT={OLD}\n"
        "Environment=ECHO_CERTFORGE_PRODUCT_READINESS_REPORT=/old/product-readiness.json\n"
        "Environment=SECOND_DISPATCHER_ONLY=kept\n"
    )
    return r


def _refused(result: subprocess.CompletedProcess[str], reason: str) -> None:
    assert result.returncode != 0, result.stdout
    assert reason in result.stdout + result.stderr, result.stdout + result.stderr


def test_seal_signs_for_the_exact_commit(rig: Rig) -> None:
    rig.seal_ok()
    assert json.loads(rig.report.read_text())["payload"]["source_commit"] == SHA
    assert rig.calls() == []
    _refused(rig.run("seal"), "readiness already exists")


@pytest.mark.parametrize("sha", ["a1a1a1a", SHA.upper(), SHA + "0", "main"])
def test_only_a_full_sha_is_accepted(rig: Rig, sha: str) -> None:
    assert rig.run("seal", sha=sha).returncode == 2
    assert not rig.report.exists()


@pytest.mark.parametrize("gate", GATES)
@pytest.mark.parametrize("fault", ["drop", "red", "other"])
def test_each_gate_must_be_green_for_this_commit(rig: Rig, gate: str, fault: str) -> None:
    rig.write_status(**{fault: gate})
    _refused(rig.run("seal"), f"gate not green for {SHA}: {gate}")
    assert not rig.report.exists()


def test_a_later_red_run_beats_an_earlier_green_one(rig: Rig) -> None:
    rig.write_status(extra=f"01:00:00Z ci pytest rc=1 commit={SHA}")
    _refused(rig.run("seal"), "gate not green")


def test_qualification_finished_for_another_commit_is_refused(rig: Rig) -> None:
    rig.write_status(done=OTHER)
    _refused(rig.run("seal"), "qualification has not finished")


@pytest.mark.parametrize("gate", sorted(REPORTS))
def test_a_report_left_by_another_run_is_refused(rig: Rig, gate: str) -> None:
    report = rig.work / REPORTS[gate]
    value = json.loads(report.read_text())
    report.write_text(json.dumps({**value, "from": "another run"}))
    result = rig.run("seal")
    _refused(result, "P4" if gate == "P4 exit" else "is not the report of this gate run")
    assert not rig.report.exists()


@pytest.mark.parametrize("relative, change, reason", [
    ("candidate/artifacts/p1_verification_report.json", {"passed": False}, "P1"),
    ("candidate/artifacts/p6_acceptance.summary.json", {"checks_passed": 11}, "P6"),
    ("candidate/artifacts/p7_acceptance_report.json", {"scenarios": {"one": {"passed": False}}}, "P7"),
    ("p4-runs/run/p4_hostile_result.json", {"source_commit": OTHER}, "P4 report is not a completed gate"),
    ("p4-runs/run/p4_hostile_result.json", {"failed_checks": ["escape"]}, "P4 report is not a completed gate"),
    ("candidate/artifacts/p2_forge_acceptance.json", {"passed": False}, "P2"),
    ("adapter/adapter-acceptance-report.json", {"adapter_gate": "BLOCK"}, "P5"),
    ("p4-runs/run/p4_hostile_result.json", {"passed": "yes"}, "P4 report is not a completed gate"),
    ("p4-runs/run/p4_hostile_result.json", {"run_outcome": "ABORTED"}, "P4 report is not a completed gate"),
    ("p4-runs/run/p4_hostile_result.json", {"completed_phase_gate": "P3"}, "P4 report is not a completed gate"),
    ("work/hosted-ci.json", {"status": "in_progress"}, "hosted CI not green"),
    ("work/hosted-ci.json", {"headSha": OTHER}, "hosted CI not green"),
    ("work/hosted-ci.json", {"conclusion": "failure"}, "hosted CI not green"),
])
def test_failing_evidence_is_refused_even_with_green_lines(rig: Rig, relative: str, change: dict, reason: str) -> None:
    base = rig.root if relative.startswith(("adapter/", "work/")) else rig.work
    path = base / relative
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    rig.write_status()
    _refused(rig.run("seal"), reason)
    assert not rig.report.exists()


def test_wrong_or_modified_candidate_is_refused(rig: Rig) -> None:
    (rig.root / "head").write_text(OTHER + "\n")
    _refused(rig.run("seal"), "candidate is not")
    (rig.root / "head").write_text(SHA + "\n")
    (rig.root / "dirty").write_text(" M src/x.py\n")
    _refused(rig.run("seal"), "candidate source modified")


def test_p3_evidence_from_other_source_is_refused(rig: Rig) -> None:
    anchor = rig.work / "candidate/src/echo_certification_forge/anchor.py"
    anchor.write_text(anchor.read_text() + "\n# changed since the P3 run\n")
    _refused(rig.run("seal"), "P3: evidence was produced from a different")


def test_deploy_moves_all_three_services(rig: Rig) -> None:
    rig.seal_ok()
    result = rig.run("deploy")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"deploy {SHA} d2=inactive" in rig.calls()
    assert rig.units()[D2]["ActiveState"] == "active"
    assert rig.dropin.read_text() == (
        "# exact release binding\n[Service]\n"
        f"Environment=ECHO_CERTFORGE_SOURCE_COMMIT={SHA}\n"
        f"Environment=ECHO_CERTFORGE_PRODUCT_READINESS_REPORT={rig.report}\n"
        "Environment=SECOND_DISPATCHER_ONLY=kept\n"
    )
    (copy,) = rig.work.glob("certforge-before-*.sqlite3")
    assert copy.stat().st_mode & 0o077 == 0
    for name in (API, D1, D2):
        assert f"{name} active pid=" in result.stdout


def test_deploy_refuses_without_a_sealed_report(rig: Rig) -> None:
    _refused(rig.run("deploy"), "readiness not verified")
    assert rig.calls() == []


@pytest.mark.parametrize("dispatch, reservation", [
    ("CLAIMED", "BOUND"), ("PENDING", "EXECUTING"), ("PENDING", "STARTED"),
])
def test_deploy_refuses_while_a_run_is_in_flight(rig: Rig, dispatch: str, reservation: str) -> None:
    rig.seal_ok()
    rig.database(dispatch, reservation)
    _refused(rig.run("deploy"), "a certification run is in flight")
    assert rig.calls() == []


def test_deploy_refuses_when_the_database_cannot_be_read(rig: Rig) -> None:
    rig.seal_ok()
    (rig.root / "db.sqlite3").unlink()
    _refused(rig.run("deploy"), "cannot be read")
    assert rig.calls() == []


def _forget_previous_release(rig: Rig, previous: bool) -> None:
    if not previous:
        (rig.root / "current").unlink()


@pytest.mark.parametrize("previous", [True, False])
def test_failure_with_the_release_unchanged_restarts_the_second_dispatcher(rig: Rig, previous: bool) -> None:
    rig.seal_ok()
    _forget_previous_release(rig, previous)
    before = rig.dropin.read_text()
    rig.flag(fail_deploy=True)
    result = rig.run("deploy")
    _refused(result, f"{D2} restored: active (was active), drop-in as before")
    assert rig.dropin.read_text() == before
    assert rig.units()[D2]["ActiveState"] == "active"


@pytest.mark.parametrize("previous", [True, False])
@pytest.mark.parametrize("unit", [D1, D2])
def test_failure_after_the_release_changed_leaves_the_second_dispatcher_stopped(
    rig: Rig, unit: str, previous: bool
) -> None:
    rig.seal_ok()
    _forget_previous_release(rig, previous)
    before = rig.dropin.read_text()
    rig.flag(wrong_commit=unit)
    result = rig.run("deploy")
    _refused(result, f"{D2} LEFT STOPPED because the release changed")
    assert f"{unit} not bound to {SHA}" in result.stderr
    assert f"sudo systemctl start {D2}.service" in result.stdout
    assert rig.dropin.read_text() == before
    assert rig.units()[D2]["ActiveState"] == "inactive"
    # Only the deploy itself may have started it, before the failing check.
    assert rig.calls()[-2:] == [f"systemctl stop {D2}.service", "systemctl daemon-reload"]
    assert "DEPLOYED" not in result.stdout


def test_live_status_for_another_commit_fails_the_deploy(rig: Rig) -> None:
    rig.seal_ok()
    _json(rig.root / "status.json", {"release_verdict": "PRODUCTION_READY", "source_commit": OTHER})
    _refused(rig.run("deploy"), "live status is not PRODUCTION_READY")


def test_a_failed_restore_says_what_is_left(rig: Rig) -> None:
    rig.seal_ok()
    rig.flag(fail_deploy=True, fail_start=True)
    result = rig.run("deploy")
    _refused(result, f"RESTORE OF {D2} FAILED")
    assert f"{D2} is 'inactive', was 'active'" in result.stderr
    assert f"drop-in {rig.dropin}: as before" in result.stderr


def test_absent_second_dispatcher_is_not_created(rig: Rig) -> None:
    rig.seal_ok()
    shutil.rmtree(rig.dropin.parent)
    rig.set_unit(D2, LoadState="not-found", ActiveState="inactive")
    result = rig.run("deploy")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "is not installed" in result.stdout
    assert not rig.dropin.parent.exists()
    assert not any(D2 in call for call in rig.calls() if call.startswith("systemctl"))


@pytest.mark.parametrize("state", ["inactive", "failed"])
@pytest.mark.parametrize("fail", [False, True])
def test_stopped_second_dispatcher_is_never_started(rig: Rig, state: str, fail: bool) -> None:
    rig.seal_ok()
    before = rig.dropin.read_text()
    rig.set_unit(D2, ActiveState=state)
    rig.flag(fail_deploy=fail)
    result = rig.run("deploy")
    assert (result.returncode != 0) is fail, result.stdout + result.stderr
    assert f"systemctl start {D2}.service" not in rig.calls()
    assert rig.units()[D2]["ActiveState"] == state
    assert (rig.dropin.read_text() == before) is fail


def test_a_missing_dropin_is_removed_again_on_failure(rig: Rig) -> None:
    rig.seal_ok()
    rig.dropin.unlink()
    rig.flag(wrong_commit=D2)
    _refused(rig.run("deploy"), "absent, as before")
    assert not rig.dropin.exists()


@pytest.mark.parametrize("state", ["activating", "deactivating"])
def test_unsettled_second_dispatcher_is_refused(rig: Rig, state: str) -> None:
    rig.seal_ok()
    rig.set_unit(D2, ActiveState=state)
    _refused(rig.run("deploy"), "settle it first")
    assert rig.calls() == []


def test_a_dropin_that_cannot_be_rebound_safely_is_refused(rig: Rig) -> None:
    rig.seal_ok()
    rig.dropin.write_text(f'[Service]\nEnvironment="ECHO_CERTFORGE_SOURCE_COMMIT={OLD}"\n')
    _refused(rig.run("deploy"), "exactly once")
    assert rig.calls() == []


@pytest.mark.parametrize("mode", ["seal", "deploy"])
def test_check_changes_nothing(rig: Rig, mode: str) -> None:
    if mode == "deploy":
        rig.seal_ok()
    before = rig.snapshot()
    result = rig.run(mode, "--check")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"CHECK OK {mode} {SHA}" in result.stdout
    assert rig.snapshot() == before
    assert rig.calls() == []
    assert not list(rig.work.glob("certforge-before-*"))
    assert rig.report.exists() is (mode == "deploy")


def test_the_script_names_no_commit_or_run() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    import re

    assert not re.search(r"\b(?=[0-9a-f]*\d)[0-9a-f]{7,40}\b|20\d{6}", text)


# --- own-machine CI evidence -----------------------------------------------------------------


def _filled_plan() -> bytes:
    """The committed plan with the scanner digests an owner would fill in."""
    plan = json.loads((ROOT / PLAN_PATH).read_bytes())
    for tool in plan["scanners"]["tools"].values():
        tool["sha256"] = tool_digest([{"file": "tool", "sha256": "0" * 64}])
    return json.dumps(plan).encode()


def _record_payload(
    signer: Ed25519VerdictSigner, sha: str, tree_id: str, *, age: timedelta = timedelta(0), **changes: object
) -> dict:
    plan_raw = _filled_plan()
    plan = parse_plan(plan_raw)
    files = [{"file": "tool", "sha256": "0" * 64}]
    now = utc_now() - age
    return {
        "schema_name": "echo.certforge.local-ci-record", "schema_version": "1.0.0",
        "evidence_kind": "own-machine-run", "runner_id": "hammer", "repository": plan["repository"],
        "commit": sha, "tree": tree_id, "plan_digest": sha256(plan_raw).hexdigest(),
        "image": plan["image"], "packages": [{"file": "a-1-py3-none-any.whl", "sha256": "0" * 64}],
        "scanners": {
            "rules_sha256": plan["scanners"]["rules"]["sha256"], "findings": [], "stale_reviewed": [],
            "tools": {name: {"version": tool["version"], "sha256": tool["sha256"], "files": files}
                      for name, tool in plan["scanners"]["tools"].items()},
        },
        "started_at": to_utc_iso(now - timedelta(minutes=5)), "ended_at": to_utc_iso(now),
        "steps": [{"name": s["name"], "argv": s["argv"], "exit_code": 0, "duration_ms": 1, "log_sha256": "0" * 64}
                  for s in plan_steps(plan)],
        "conclusion": "success", "error": None, "signing_key_id": signer.key_id, **changes,
    }


def _runner_record(
    rig: Rig, signer: Ed25519VerdictSigner | None = None, *, age: timedelta = timedelta(0), **changes: object
) -> Ed25519VerdictSigner:
    """Put a signed own-machine record, its public key and the committed allow-list in place."""
    signer = signer or Ed25519VerdictSigner.generate()
    candidate = rig.work / "candidate"
    (candidate / "deploy/local-ci").mkdir(parents=True, exist_ok=True)
    (candidate / PLAN_PATH).write_bytes(_filled_plan())
    for name in (REVIEWED_PATH, "deploy/local-ci/semgrep-rules.yml"):
        (candidate / name).write_bytes((ROOT / name).read_bytes())
    _json(candidate / RUNNER_KEYS_PATH, {"schema_version": "1.0.0", "runner_key_ids": [signer.key_id]})
    payload = _record_payload(signer, SHA, f"{7:040d}", age=age, **changes)
    _json(rig.work / "local-ci-record.json", asdict(signer.sign_payload(payload)))
    (rig.work / "runner-key.pub.pem").write_text(signer.public_key_pem)
    (rig.work / "hosted-ci.json").unlink(missing_ok=True)
    return signer


def test_seal_with_an_own_machine_record(rig: Rig) -> None:
    _runner_record(rig)
    result = rig.run("seal")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"CI evidence: own-machine-run ({rig.work / 'local-ci-record.json'})" in result.stdout
    assert "CI verified: own-machine-run runner hammer" in result.stdout
    assert f"SEALED {SHA} with CI evidence: own-machine-run" in result.stdout
    evidence = rig.report.parent / "seal-evidence"
    for name in ("local-ci-record.json", "runner-key.pub.pem"):
        assert (evidence / name).read_bytes() == (rig.work / name).read_bytes()
    assert not (evidence / "ci.json").exists()
    args = json.loads((rig.root / "master-args.json").read_text())
    assert args["--local-ci"] == str(evidence / "local-ci-record.json")
    assert args["--local-ci-public-key"] == str(evidence / "runner-key.pub.pem")
    assert "--ci" not in args
    deployed = rig.run("deploy")
    assert deployed.returncode == 0, deployed.stdout + deployed.stderr


def test_seal_with_a_hosted_run_says_so(rig: Rig) -> None:
    result = rig.run("seal")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"CI evidence: hosted-run ({rig.work / 'hosted-ci.json'})" in result.stdout
    args = json.loads((rig.root / "master-args.json").read_text())
    assert "--ci" in args and "--local-ci" not in args


def test_both_kinds_of_ci_evidence_are_refused(rig: Rig) -> None:
    hosted = (rig.work / "hosted-ci.json").read_bytes()
    _runner_record(rig)
    (rig.work / "hosted-ci.json").write_bytes(hosted)
    _refused(rig.run("seal"), "keep exactly one")
    assert not rig.report.exists()


def test_no_ci_evidence_is_refused(rig: Rig) -> None:
    (rig.work / "hosted-ci.json").unlink()
    _refused(rig.run("seal"), "no CI evidence")


def test_a_record_without_its_public_key_is_refused(rig: Rig) -> None:
    _runner_record(rig)
    (rig.work / "runner-key.pub.pem").unlink()
    _refused(rig.run("seal"), "runner public key missing")


@pytest.mark.parametrize("changes, reason", [
    ({"commit": OTHER}, "exact source commit"),
    ({"conclusion": "failure"}, "not successful"),
    ({"age": timedelta(hours=25)}, "older than 24 hours"),
])
def test_a_bad_own_machine_record_is_refused(rig: Rig, changes: dict, reason: str) -> None:
    _runner_record(rig, **changes)
    _refused(rig.run("seal"), reason)
    assert not rig.report.exists()


def test_a_record_signed_with_the_release_key_is_refused(rig: Rig) -> None:
    release = Ed25519VerdictSigner.from_private_pem((rig.state / "run-signing-key.pem").read_bytes())
    _runner_record(rig, release)
    _refused(rig.run("seal"), "differ from the release signing key")
    assert not rig.report.exists()


@pytest.mark.parametrize("own", [False, True])
@pytest.mark.parametrize("gate", ["ci docker-sandbox rc", "ci local_ci rc", "ci anything else"])
def test_any_red_line_stops_both_kinds_of_release(rig: Rig, own: bool, gate: str) -> None:
    if own:
        _runner_record(rig)
    rig.write_status(extra=f"01:00:00Z {gate}=1 commit={SHA}")
    _refused(rig.run("seal"), f"gate not green for {SHA}: {gate}")
    assert not rig.report.exists()


@pytest.mark.parametrize("own", [False, True])
def test_the_docker_sandbox_line_is_required_for_both_kinds(rig: Rig, own: bool) -> None:
    if own:
        _runner_record(rig)
    rig.write_status(drop="ci docker-sandbox rc")
    _refused(rig.run("seal"), "gate not green for " + SHA + ": ci docker-sandbox rc")
