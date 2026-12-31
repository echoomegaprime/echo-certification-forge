"""deploy/qualify.sh, run for real with stand-ins for Python's work, then read back by release_forge.sh."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from echo_certification_forge.local_ci_evidence import PLAN_PATH, RUNNER_KEYS_PATH
from echo_certification_forge.local_ci_scanners import REVIEWED_PATH
from echo_certification_forge.signing import Ed25519VerdictSigner
from test_release_forge import ROOT, Rig, _executable, _filled_plan, _json, _record_payload, _refused, rig  # noqa: F401

SCRIPT = ROOT / "deploy" / "qualify.sh"
BRANCH = "release-branch"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not all(shutil.which(t) for t in ("bash", "flock", "git", "openssl")),
    reason="qualify.sh needs bash, git, openssl and flock",
)

# Plays "python3" and the candidate's venv python. Anything it does not fake runs on real Python.
FAKE_PYTHON = r'''
import json, os, shutil, sys
from pathlib import Path

me, args = Path(sys.argv[1]), sys.argv[2:]
fake = Path(os.environ["FAKE_ROOT"])
flags = json.loads((fake / "flags.json").read_text())


def did(step):
    with (fake / "steps.log").open("a") as log:
        log.write(json.dumps({"step": step, "cwd": os.getcwd(), "env": {
            k: os.environ.get(k) for k in ("HOME", "TMPDIR", "PIP_CACHE_DIR", "TRIVY_CACHE_DIR")}}) + "\n")
    if flags.get("fail") == step:
        sys.exit(1)


def report(name, value):
    Path("artifacts").mkdir(exist_ok=True)
    Path("artifacts", name).write_text(json.dumps(value))


if args[:2] == ["-m", "venv"]:
    venv = Path(args[2]) / "bin"
    venv.mkdir(parents=True)
    shutil.copy(me, venv / "python")
elif args[:3] == ["-m", "pip", "install"]:
    did("install")
elif args[:2] == ["-m", "compileall"]:
    did("compileall")
elif args[:2] == ["-m", "pytest"]:
    junit = [a.split("=", 1)[1] for a in args if a.startswith("--junitxml=")]
    if junit:
        outcome = flags.get("sandbox", "passed")
        counts = {"tests": 1, "failures": int(outcome == "failed"), "errors": 0, "skipped": int(outcome == "skipped")}
        attributes = " ".join(f'{k}="{v}"' for k, v in counts.items())
        Path(junit[0]).write_text(f"<testsuites><testsuite {attributes}/></testsuites>")
        did("docker-sandbox")
        sys.exit(1 if outcome == "failed" else 0)  # pytest exits 0 for a skip
    did("pytest")
elif args[:1] == ["scripts/verify_p1.py"]:
    did("verify_p1")
    report("p1_verification_report.json", {"passed": True})
elif args[:1] == ["scripts/p6_acceptance.py"]:
    did("p6")
    report("p6_acceptance.summary.json", {"passed": True, "checks_total": 12, "checks_passed": 12})
elif args[:1] == ["scripts/p7_acceptance.py"]:
    did("p7")
    report("p7_acceptance_report.json", {"passed": True, "scenarios": {"one": {"passed": True}}})
elif args[:1] == ["scripts/local_ci.py"]:
    output = Path(args[args.index("--output") + 1])
    output.mkdir(parents=True)
    shutil.copy(fake / "prepared-record.json", output / "local-ci-record.json")
    (fake / "local_ci.args").write_text("\n".join(args))
    did("local_ci")
else:
    os.execv(sys.executable, [sys.executable, *args])
'''

FAKE_P4 = r'''#!/usr/bin/env bash
env | grep -E '^(REPO_URL|BRANCH|GIT_CRED_FILE|COSIGN|TRIVY|PY|WORK_ROOT|HOME|TMPDIR)=' >"$FAKE_ROOT/p4.env"
echo '{"step": "p4"}' >>"$FAKE_ROOT/steps.log"
! grep -q '"fail": "p4"' "$FAKE_ROOT/flags.json" || exit 1
out=$WORK_ROOT/p4-${1:0:7}-$2
mkdir -p "$out"
printf '{"completed_phase_gate":"P4","run_outcome":"COMPLETE","passed":true,"source_commit":"%s","failed_checks":[],"padding":"%s"}' \
  "$1" "$(head -c 30000 /dev/zero | tr '\0' x)" >"$out/p4_hostile_result.json"
'''

STEPS = ["install", "p4", "compileall", "verify_p1", "p6", "p7", "pytest", "docker-sandbox", "local_ci"]
GATE = {
    "install": "ci install rc", "p4": "P4 exit", "compileall": "ci compileall rc", "verify_p1": "ci verify_p1 rc",
    "p6": "ci p6 rc", "p7": "ci p7 rc", "pytest": "ci pytest rc", "docker-sandbox": "ci docker-sandbox rc",
    "local_ci": "ci local_ci rc",
}


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
         "-C", str(repo), *args],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


@dataclass
class Build:
    rig: Rig
    base: Path
    sha: str

    @property
    def work(self) -> Path:
        return self.base / f"run-{self.sha[:12]}"

    def qualify(self, sha: str | None = None) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "FAKE_ROOT": str(self.rig.root),
            "CERTFORGE_PYTHON": str(self.rig.root / "python3"),
            "CERTFORGE_RUNNER_ID": "hammer",
        }
        for name in ("COSIGN", "TRIVY", "CERTFORGE_SOURCE_GIT", "CERTFORGE_RUNNER_KEY"):
            env.pop(name, None)
        return subprocess.run(
            ["bash", str(SCRIPT), sha or self.sha, BRANCH, str(self.base)],
            capture_output=True, text=True, timeout=120, env=env,
        )

    def status(self) -> list[str]:
        return (self.work / "status.txt").read_text().splitlines()

    def steps(self) -> list[dict]:
        return [json.loads(line) for line in (self.rig.root / "steps.log").read_text().splitlines()]

    def seal_check(self) -> subprocess.CompletedProcess[str]:
        """release_forge.sh on the folder qualify.sh left, with the real git."""
        stand_in = self.rig.root / "bin/git"
        if stand_in.exists():
            stand_in.rename(self.rig.root / "git.unused")
        if not self.rig.work.is_symlink():
            self.rig.work.rename(self.rig.root / "work.unused")
            self.rig.work.symlink_to(self.work)
        return self.rig.run("seal", "--check", sha=self.sha)


@pytest.fixture
def build(rig: Rig) -> Build:  # noqa: F811
    signer = Ed25519VerdictSigner.generate()
    source = rig.root / "source-tree"
    for folder in ("src", "contracts", "policies"):
        shutil.copytree(ROOT / folder, source / folder, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    for name in ("scripts/master_acceptance.py", "scripts/p3_forge_acceptance.py", REVIEWED_PATH,
                 "deploy/local-ci/semgrep-rules.yml",
                 "artifacts/p2_forge_acceptance.json", "artifacts/p3_forge_acceptance.json"):
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, source / name)
    (source / PLAN_PATH).write_bytes(_filled_plan())
    _json(source / RUNNER_KEYS_PATH, {"schema_version": "1.0.0", "runner_key_ids": [signer.key_id]})
    _executable(source / "scripts/run_p4_gate.sh", FAKE_P4)
    _git(source, "init", "-q", "-b", BRANCH)
    _git(source, "add", "-A", "-f")
    _git(source, "commit", "-qm", "source")
    sha = _git(source, "rev-parse", "HEAD")

    base = rig.root / "base"
    base.mkdir()
    _git(rig.root, "clone", "-q", "--bare", str(source), str(base / "source.git"))
    (base / "runner-key.pem").write_bytes(signer._private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    record = _record_payload(signer, sha, _git(source, "rev-parse", "HEAD^{tree}"))
    _json(rig.root / "prepared-record.json", asdict(signer.sign_payload(record)))

    (rig.root / "fakepy.py").write_text(FAKE_PYTHON)
    _executable(rig.root / "python3", f'#!/usr/bin/env bash\nexec "{sys.executable}" "{rig.root}/fakepy.py" "$0" "$@"\n')
    return Build(rig, base, sha)


def test_a_green_run_is_accepted_by_the_release_script(build: Build) -> None:
    result = build.qualify()
    assert result.returncode == 0, result.stdout + result.stderr
    assert [s["step"] for s in build.steps()] == STEPS
    lines = build.status()
    assert lines[-1] == f"DONE commit={build.sha}"
    assert [line.split(" ", 1)[1].split("=")[0] for line in lines[:-1]] == [GATE[s] for s in STEPS]
    assert all(f"=0 commit={build.sha}" in line for line in lines[:-1])
    p7 = build.work / "candidate/artifacts/p7_acceptance_report.json"
    assert any(line.endswith(f"report={sha256(p7.read_bytes()).hexdigest()}") for line in lines)
    fake_root = next(build.rig.root.rglob("local_ci.args")).read_text().splitlines()
    assert fake_root[fake_root.index("--tools") + 1] == str(build.base / "scanners")
    checked = build.seal_check()
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "CI verified: own-machine-run runner hammer" in checked.stdout


@pytest.mark.parametrize("failing", STEPS)
def test_a_failed_step_is_recorded_the_rest_run_and_nothing_releases(build: Build, failing: str) -> None:
    build.rig.flag(fail=failing)
    result = build.qualify()
    assert result.returncode == 1, result.stdout + result.stderr
    assert [s["step"] for s in build.steps()] == STEPS
    assert f"{GATE[failing]}=1 commit={build.sha}" in "\n".join(build.status())
    assert build.status()[-1] == f"DONE commit={build.sha}"
    _refused(build.seal_check(), "gate not green")


@pytest.mark.parametrize("outcome", ["skipped", "failed"])
def test_the_sandbox_gate_is_red_unless_the_test_really_passed(build: Build, outcome: str) -> None:
    build.rig.flag(sandbox=outcome)
    assert build.qualify().returncode == 1
    assert any(f"ci docker-sandbox rc=1 commit={build.sha}" in line for line in build.status())
    _refused(build.seal_check(), "gate not green")


def test_everything_is_written_under_the_base_folder(build: Build) -> None:
    assert build.qualify().returncode == 0
    for step in build.steps():
        if step["step"] != "p4":
            assert step["cwd"] == str(build.work / "candidate")
            assert all(value.startswith(str(build.base) + "/") for value in step["env"].values())
    p4 = dict(line.split("=", 1) for line in (build.rig.root / "p4.env").read_text().splitlines())
    assert p4 == {
        "REPO_URL": str(build.base / "source.git"), "BRANCH": BRANCH,
        "GIT_CRED_FILE": str(build.work / "empty-git-credentials"),
        "COSIGN": str(build.base / "tools/cosign/cosign"), "TRIVY": str(build.base / "tools/trivy/trivy"),
        "PY": str(build.work / "candidate/.ci-venv/bin/python"), "WORK_ROOT": str(build.work / "p4-runs"),
        "HOME": str(build.base / "home"), "TMPDIR": str(build.base / "tmp"),
    }
    assert (build.work / "empty-git-credentials").read_bytes() == b""


def test_without_a_runner_key_no_record_is_made(build: Build) -> None:
    (build.base / "runner-key.pem").rename(build.base / "runner-key.elsewhere")
    assert build.qualify().returncode == 0
    assert [s["step"] for s in build.steps()] == STEPS[:-1]
    assert not (build.work / "local-ci-record.json").exists()
    _refused(build.seal_check(), "no CI evidence")


def test_a_used_run_folder_is_refused_and_left_alone(build: Build) -> None:
    assert build.qualify().returncode == 0
    before = build.status()
    _refused(build.qualify(), "already holds a run")
    assert build.status() == before


def test_a_commit_that_is_not_on_the_branch_gets_no_done_line(build: Build) -> None:
    source = build.rig.root / "source-tree"
    _git(source, "checkout", "-q", "-b", "side")
    _git(source, "commit", "-q", "--allow-empty", "-m", "not on the release branch")
    other = _git(source, "rev-parse", "HEAD")
    _git(source, "push", "-q", str(build.base / "source.git"), "side")
    result = build.qualify(other)
    _refused(result, "cannot check out")
    status = (build.base / f"run-{other[:12]}" / "status.txt").read_text()
    assert f"ci clone rc=1 commit={other}" in status and "DONE" not in status
    assert not (build.rig.root / "steps.log").exists()


def test_the_sandbox_test_it_names_exists() -> None:
    name = "test_real_docker_sandbox_runs_benign_and_blocks_network"
    assert f"tests/test_t4p8_sandbox.py::{name}" in SCRIPT.read_text()
    assert f"def {name}(" in (ROOT / "tests/test_t4p8_sandbox.py").read_text()
