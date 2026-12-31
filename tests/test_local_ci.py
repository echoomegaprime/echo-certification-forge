from __future__ import annotations

import base64
import importlib.util
import io
import json
import re
import shlex
import subprocess
import sys
import tarfile
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

import pytest

from echo_certification_forge.canonical import canonical_json, sha256_bytes, to_utc_iso, utc_now
from echo_certification_forge.local_ci_evidence import (
    PLAN_PATH,
    REPOSITORY,
    RUNNER_KEYS_PATH,
    parse_plan,
    plan_steps,
    verify_local_ci,
)
from echo_certification_forge.signing import Ed25519VerdictSigner


ROOT = Path(__file__).parents[1]
IMAGE = "python:3.13@sha256:" + "1" * 64
RELEASE_KEY_ID = "ed25519:" + "0" * 32
PYPROJECT = """[build-system]
requires = ["backend>=1"]
[project]
dependencies = ["library>=2"]
[project.optional-dependencies]
dev = ["tester"]
"""


def _script(name: str):
    spec = importlib.util.spec_from_file_location(f"certforge_{name}_cli", ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


local_ci = _script("local_ci")


def _step(name: str, *argv: str, timeout_s: int = 30) -> dict:
    return {"name": name, "argv": list(argv), "timeout_s": timeout_s}


def _plan() -> dict:
    return {
        "schema_version": "1.0.0",
        "repository": REPOSITORY,
        "image": IMAGE,
        "packages": {"extras": ["dev"], "also": ["editables"]},
        "install": [_step("install", "python", "-m", "pip", "install", "-e", ".")],
        "steps": [_step("tests", "python", "-m", "pytest"), _step("acceptance", "python", "check.py")],
    }


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
         "-C", str(repo), *args],
        check=True, capture_output=True, text=True,
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")
    return _git(repo, "rev-parse", "HEAD")


class Lab:
    """A tiny repository with a committed plan, and a docker stand-in that records its calls."""

    def __init__(self, root: Path, plan: dict | None = None) -> None:
        self.root = root
        self.signer = Ed25519VerdictSigner.generate()
        self.repo = root / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q")
        self.plan = plan or _plan()
        self.commit = _commit(self.repo, {
            PLAN_PATH: json.dumps(self.plan),
            RUNNER_KEYS_PATH: json.dumps({"schema_version": "1.0.0", "runner_key_ids": [self.signer.key_id]}),
            "check.py": "print('ok')\n",
            "pyproject.toml": PYPROJECT,
        })
        self.calls = root / "calls.jsonl"
        self.behaviour = root / "behaviour.json"
        self.behaviour.write_text("{}", encoding="utf-8")
        self.stub = root / "docker_stub.py"
        self.stub.write_text(
            f"""import json, sys, time
args = sys.argv[1:]
with open({str(self.calls)!r}, "a") as log:
    log.write(json.dumps(args) + "\\n")
behaviour = json.load(open({str(self.behaviour)!r}))
if args[0] == "cp":
    sys.stdin.buffer.read()
if args[0] == "run":
    step = args[args.index("--name") + 1].split("-", 4)[4]
    print("ran", step)
    sys.stdout.flush()
    if step == behaviour.get("hang"):
        time.sleep(60)
    sys.exit(1 if step == behaviour.get("fail") else 0)
""",
            encoding="utf-8",
        )

        self.pip_calls = root / "pip.jsonl"
        self.pip = root / "pip_stub.py"
        self.pip.write_text(
            f"""import json, pathlib, sys
with open({str(self.pip_calls)!r}, "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
destination = pathlib.Path(sys.argv[sys.argv.index("--dest") + 1])
(destination / "library-2.0-py3-none-any.whl").write_bytes(b"wheel bytes")
""",
            encoding="utf-8",
        )

    def run(self, **behaviour: str) -> dict:
        self.behaviour.write_text(json.dumps(behaviour), encoding="utf-8")
        return local_ci.run_local_ci(
            repo=self.repo, commit=self.commit, plan_path=PLAN_PATH, output=self.root / "out",
            signer=self.signer, runner_id="hammer", docker=(sys.executable, str(self.stub)),
            pip=(sys.executable, str(self.pip)),
        )

    def record(self) -> dict:
        return json.loads((self.root / "out" / local_ci.RECORD_NAME).read_bytes())

    def docker_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def verify(self, record: bytes | None = None, **overrides) -> str:
        options = {
            "repo": self.repo,
            "source_commit": self.commit,
            "release_key_id": RELEASE_KEY_ID,
            "public_key_pem": self.signer.public_key_pem,
            **overrides,
        }
        public_key_pem = options.pop("public_key_pem")
        if record is None:
            record = (self.root / "out" / local_ci.RECORD_NAME).read_bytes()
        return verify_local_ci(record, public_key_pem, **options)

    def resigned(self, change) -> bytes:
        payload = self.record()["payload"]
        change(payload)
        return json.dumps(asdict(self.signer.sign_payload(payload))).encode()


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


@pytest.fixture
def passed(lab: Lab) -> Lab:
    lab.run()
    return lab


def test_valid_record_passes(passed: Lab) -> None:
    assert passed.verify() == "hammer"
    record = passed.record()["payload"]
    assert record["evidence_kind"] == "own-machine-run"
    assert record["conclusion"] == "success"
    for step in record["steps"]:
        log = passed.root / "out" / "logs" / f"{step['name']}.log"
        assert step["log_sha256"] == sha256_bytes(log.read_bytes())
    text = canonical_json(record).lower().replace(REPOSITORY, "")
    assert "github" not in text and "hosted" not in text


def test_containers_are_locked_down_and_none_has_a_network(passed: Lab) -> None:
    calls = passed.docker_calls()
    runs = [call for call in calls if call[0] == "run"]
    started = [call for call in calls if call[0] in ("run", "create")]
    assert started and all(call[call.index("--network") + 1] == "none" for call in started)
    assert all(call.count("--network") == 1 for call in started)
    for call in runs:
        joined = " ".join(call)
        for flag in ("--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
                     "--memory 4g", "--cpus 2", "--pids-limit 512", "--user 1000:1000"):
            assert flag in joined
        mounts = [call[i + 1] for i, arg in enumerate(call) if arg == "-v"]
        # named volumes only: no host path and so no Docker socket
        assert mounts and all(mount.startswith("certforge-local-ci-") for mount in mounts)
    created = {call[2] for call in calls if call[:2] == ["volume", "create"]}
    removed = {call[-1] for call in calls if call[:2] == ["volume", "rm"]}
    assert created and created == removed


@pytest.mark.parametrize("behaviour", [{"fail": "tests"}, {"hang": "tests"}])
def test_failed_or_timed_out_step_fails_the_signed_run(tmp_path: Path, behaviour: dict) -> None:
    plan = _plan()
    plan["steps"][0]["timeout_s"] = 2
    lab = Lab(tmp_path, plan)
    payload = lab.run(**behaviour)
    assert payload["conclusion"] == "failure"
    by_name = {step["name"]: step for step in payload["steps"]}
    assert by_name["tests"]["exit_code"] == (124 if "hang" in behaviour else 1)
    assert by_name["acceptance"]["exit_code"] is None  # not run, and recorded as such
    if "hang" in behaviour:
        assert any(call[0] == "kill" for call in lab.docker_calls())
    with pytest.raises(ValueError, match="did not succeed"):
        lab.verify()


def test_missing_codeql_fails_the_run(tmp_path: Path) -> None:
    plan = _plan()
    plan["codeql"] = {"cli": "certforge-no-such-codeql",
                      "steps": [_step("codeql-analyze", "codeql", "database", "analyze")]}
    lab = Lab(tmp_path, plan)
    payload = lab.run()
    assert payload["conclusion"] == "failure"
    assert "codeql CLI not found" in payload["error"]
    assert payload["steps"][-1]["exit_code"] is None
    with pytest.raises(ValueError):
        lab.verify()


def test_codeql_runs_without_network_from_its_own_volume(tmp_path: Path, monkeypatch) -> None:
    distribution = tmp_path / "codeql-dist"
    (distribution / "python").mkdir(parents=True)
    cli = distribution / "codeql"
    cli.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(local_ci.shutil, "which", lambda name: str(cli))
    plan = _plan()
    plan["codeql"] = {"cli": "codeql", "steps": [_step("codeql-analyze", "codeql", "database", "analyze")]}
    lab = Lab(tmp_path, plan)
    assert lab.run()["conclusion"] == "success"
    analysis = [call for call in lab.docker_calls() if call[0] == "run"][-1]
    assert analysis[analysis.index("--network") + 1] == "none"
    assert any(arg.endswith("-codeql:/codeql:ro") for arg in analysis)
    assert lab.verify() == "hammer"


def test_docker_outage_is_a_signed_failure(lab: Lab) -> None:
    lab.stub.write_text("import sys\nsys.exit(125)\n", encoding="utf-8")
    payload = lab.run()
    assert payload["conclusion"] == "failure"
    assert "docker" in payload["error"]
    assert lab.record()["payload"]["conclusion"] == "failure"


def test_aborted_run_leaves_no_earlier_pass_behind(passed: Lab) -> None:
    passed.commit = "f" * 40  # the next run cannot even check out
    with pytest.raises(ValueError):
        passed.run()
    assert not (passed.root / "out" / local_ci.RECORD_NAME).exists()


def test_checkout_is_exact_and_ignores_local_changes(lab: Lab, tmp_path: Path) -> None:
    (lab.repo / "check.py").write_text("print('edited')\n", encoding="utf-8")
    (lab.repo / "untracked.py").write_text("", encoding="utf-8")
    destination = tmp_path / "copy"
    tree = local_ci.checkout(lab.repo, lab.commit, destination)
    assert (destination / "check.py").read_text(encoding="utf-8") == "print('ok')\n"
    assert not (destination / "untracked.py").exists()
    local_ci.verify_checkout(destination, lab.commit, tree)
    (destination / "planted.py").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="untracked"):
        local_ci.verify_checkout(destination, lab.commit, tree)


def test_copied_files_belong_to_the_unprivileged_user(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "file").write_text("x", encoding="utf-8")
    captured = tmp_path / "archive.tar"
    stub = tmp_path / "stub.py"
    stub.write_text(
        f"import sys\nif sys.argv[1] == 'cp':\n    open({str(captured)!r}, 'wb').write(sys.stdin.buffer.read())\n",
        encoding="utf-8",
    )
    local_ci.Containers(IMAGE, (sys.executable, str(stub))).fill("volume", source)
    with tarfile.open(fileobj=io.BytesIO(captured.read_bytes())) as archive:
        members = archive.getmembers()
    assert {member.name for member in members} == {"data", "data/file"}
    assert all(member.uid == member.gid == 1000 for member in members)


def test_dependencies_are_downloaded_here_and_installed_offline(passed: Lab) -> None:
    asked = json.loads(passed.pip_calls.read_text().splitlines()[0])
    assert asked[0] == "download"
    assert asked[asked.index("--only-binary") + 1] == ":all:"
    assert asked[asked.index("--retries") + 1] == "0"
    assert asked[asked.index("--") + 1:] == ["backend>=1", "library>=2", "tester", "editables"]
    assert passed.record()["payload"]["packages"] == [
        {"file": "library-2.0-py3-none-any.whl", "sha256": sha256_bytes(b"wheel bytes")}
    ]
    install = [call for call in passed.docker_calls() if call[0] == "run"][0]
    assert {"PIP_NO_INDEX=1", "PIP_FIND_LINKS=/wheels"} <= set(install)
    assert any(arg.endswith("-wheels:/wheels:ro") for arg in install)


def test_failed_download_fails_the_run_once_and_starts_nothing(lab: Lab) -> None:
    with lab.pip.open("a") as stub:
        stub.write("sys.exit(1)\n")
    payload = lab.run()
    assert payload["conclusion"] == "failure"
    assert "download failed" in payload["error"]
    assert payload["packages"] == []
    assert len(lab.pip_calls.read_text().splitlines()) == 1  # no retry
    assert not lab.calls.exists()
    assert (lab.root / "out" / "logs" / "download.log").is_file()


@pytest.mark.parametrize("requirement", [
    "--index-url=http://example.invalid", "pkg @ https://example.invalid/pkg.tar.gz",
    "https://example.invalid/pkg.whl",
])
def test_requirement_that_pip_would_read_as_option_or_url_is_refused(tmp_path: Path, requirement: str) -> None:
    plan = _plan()
    plan["packages"]["also"] = [requirement]
    lab = Lab(tmp_path, plan)
    payload = lab.run()
    assert payload["conclusion"] == "failure" and "unsupported requirement" in payload["error"]
    assert not lab.pip_calls.exists()


@pytest.mark.parametrize("packages,message", [
    ([], "no installed packages"),
    ([{"file": "a.whl", "sha256": "abc"}], "SHA-256"),
    ([{"file": "a.tar.gz", "sha256": "0" * 64}], "not a wheel"),
    ([{"file": "a.whl", "sha256": "0" * 64}] * 2, "twice"),
    ([{"file": "a.whl", "sha256": "0" * 64, "url": "x"}], "unknown fields"),
])
def test_refuses_bad_package_list(passed: Lab, packages: list, message: str) -> None:
    _refused(passed, lambda p: p.update(packages=packages), message)


# --- refusals --------------------------------------------------------------------------------


def _refused(lab: Lab, change, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        lab.verify(lab.resigned(change))


def test_refuses_bad_signature(passed: Lab) -> None:
    envelope = passed.record()
    envelope["payload"]["runner_id"] = "someone-else"
    with pytest.raises(ValueError, match="signature refused"):
        passed.verify(json.dumps(envelope).encode())


def test_refuses_the_release_signing_key(passed: Lab) -> None:
    with pytest.raises(ValueError, match="differ from the release signing key"):
        passed.verify(release_key_id=passed.signer.key_id)


def test_refuses_a_key_that_is_not_on_the_committed_allow_list(passed: Lab) -> None:
    other = Ed25519VerdictSigner.generate()
    payload = passed.record()["payload"] | {"signing_key_id": other.key_id}
    record = json.dumps(asdict(other.sign_payload(payload))).encode()
    # adding the key to the working tree without committing it changes nothing
    (passed.repo / RUNNER_KEYS_PATH).write_text(
        json.dumps({"schema_version": "1.0.0", "runner_key_ids": [other.key_id]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="allow-list"):
        passed.verify(record, public_key_pem=other.public_key_pem)


def test_committed_allow_list_holds_only_key_ids() -> None:
    keys = json.loads((ROOT / RUNNER_KEYS_PATH).read_bytes())["runner_key_ids"]
    assert all(re.fullmatch(r"ed25519:[0-9a-f]{32}", key) for key in keys)


def test_refuses_wrong_commit(passed: Lab) -> None:
    _refused(passed, lambda p: p.update(commit="b" * 40), "exact source commit")


def test_refuses_record_of_an_older_commit(passed: Lab) -> None:
    newer = _commit(passed.repo, {"check.py": "print('new')\n"})
    with pytest.raises(ValueError, match="exact source commit"):
        passed.verify(source_commit=newer)


def test_refuses_wrong_tree(passed: Lab) -> None:
    _refused(passed, lambda p: p.update(tree="b" * 40), "tree does not match")


def test_refuses_wrong_repository(passed: Lab) -> None:
    _refused(passed, lambda p: p.update(repository="someone/else"), "different repository")


def test_refuses_another_plan(passed: Lab) -> None:
    _refused(passed, lambda p: p.update(plan_digest="0" * 64), "committed plan")


@pytest.mark.parametrize("image,message", [
    ("python:3.13", "pinned by digest"),
    ("python:3.13@sha256:" + "2" * 64, "planned image"),
])
def test_refuses_image(passed: Lab, image: str, message: str) -> None:
    _refused(passed, lambda p: p.update(image=image), message)


@pytest.mark.parametrize("change", [
    lambda steps: steps.pop(),
    lambda steps: steps.append(dict(steps[-1], name="extra")),
    lambda steps: steps.reverse(),
    lambda steps: steps[1].update(argv=["true"]),
])
def test_refuses_missing_extra_reordered_or_altered_steps(passed: Lab, change) -> None:
    _refused(passed, lambda p: change(p["steps"]), "do not match the committed plan")


@pytest.mark.parametrize("field,value,message", [
    ("exit_code", 1, "did not succeed"),
    ("exit_code", None, "did not succeed"),
    ("exit_code", False, "did not succeed"),
    ("duration_ms", None, "no duration"),
    ("log_sha256", None, "no log digest"),
    ("log_sha256", "abc", "SHA-256"),
])
def test_refuses_failed_step_or_missing_log_digest(passed: Lab, field: str, value, message: str) -> None:
    _refused(passed, lambda p: p["steps"][1].update({field: value}), message)


@pytest.mark.parametrize("change", [{"conclusion": "failure"}, {"error": "OSError: disk"}])
def test_refuses_unsuccessful_conclusion(passed: Lab, change: dict) -> None:
    _refused(passed, lambda p: p.update(change), "not successful")


def _times(start: timedelta, end: timedelta):
    return lambda p: p.update(started_at=to_utc_iso(utc_now() + start), ended_at=to_utc_iso(utc_now() + end))


@pytest.mark.parametrize("start,end,message", [
    (timedelta(hours=-25), timedelta(hours=-1), "older than 24 hours"),
    (timedelta(minutes=-1), timedelta(minutes=-2), "ended before it started"),
    (timedelta(minutes=-1), timedelta(minutes=5), "in the future"),
])
def test_refuses_bad_times(passed: Lab, start: timedelta, end: timedelta, message: str) -> None:
    _refused(passed, _times(start, end), message)


@pytest.mark.parametrize("change", [
    lambda p: p.update(note="extra"),
    lambda p: p["steps"][0].update(note="extra"),
])
def test_refuses_unknown_fields(passed: Lab, change) -> None:
    _refused(passed, change, "unknown fields")


def test_refuses_unknown_envelope_field(passed: Lab) -> None:
    record = json.dumps(passed.record() | {"note": "extra"}).encode()
    with pytest.raises(ValueError, match="unknown fields"):
        passed.verify(record)


def test_refuses_wrong_evidence_kind(passed: Lab) -> None:
    _refused(passed, lambda p: p.update(evidence_kind="hosted-run"), "evidence_kind")


def test_refuses_duplicate_json_keys(passed: Lab) -> None:
    text = json.dumps(passed.record())
    duplicated = text.replace('"conclusion": "success"', '"conclusion": "failure", "conclusion": "success"')
    assert duplicated != text
    with pytest.raises(ValueError, match="duplicate JSON key"):
        passed.verify(duplicated.encode())


def test_refuses_malformed_signature(passed: Lab) -> None:
    envelope = passed.record()
    envelope["signature_b64"] = base64.b64encode(b"short").decode() + "!"
    with pytest.raises(ValueError):
        passed.verify(json.dumps(envelope).encode())


# --- master acceptance -------------------------------------------------------------------------


def test_master_gate_names_the_own_machine_runner(passed: Lab, monkeypatch) -> None:
    master = _script("master_acceptance")
    record = passed.root / "out" / local_ci.RECORD_NAME
    public_key = passed.root / "runner.pub"
    public_key.write_text(passed.signer.public_key_pem, encoding="ascii")
    seen = {}

    def verify(raw, pem, **options):
        seen.update(options)
        return verify_local_ci(raw, pem, **(options | {"repo": passed.repo}))

    monkeypatch.setattr(master, "verify_local_ci", verify)
    gate = master._local_ci_gate(record, public_key, passed.commit, RELEASE_KEY_ID)
    assert gate == {
        "state": "COMPLETE",
        "evidence_sha256": sha256_bytes(record.read_bytes()),
        "evidence_kind": "own-machine-run",
        "runner_id": "hammer",
    }
    assert seen["repo"] == ROOT
    with pytest.raises(ValueError, match="release signing key"):
        master._local_ci_gate(record, public_key, passed.commit, passed.signer.key_id)


@pytest.mark.parametrize("extra", [
    [],
    ["--ci", "a", "--local-ci", "b", "--local-ci-public-key", "c"],
    ["--local-ci", "b"],
    ["--ci", "a", "--local-ci-public-key", "c"],
])
def test_master_requires_exactly_one_ci_source(monkeypatch, extra: list[str]) -> None:
    required = ["fixture", "output", "source-commit", "source-tree-sha256", "signing-key",
                "vulnerability-policy", "rule-manifest", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "sdk"]
    argv = ["master_acceptance.py", *(part for name in required for part in (f"--{name}", "x")), *extra]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit):
        _script("master_acceptance").parse_args()


# --- the committed plan ------------------------------------------------------------------------


def _workflow_commands(name: str) -> list[list[str]]:
    text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    values = re.findall(r"^\s*(?:-\s+)?run:\s*(.*)$", text, re.MULTILINE)
    assert not any(value.startswith(("|", ">")) for value in values), "teach this test block scalars"
    return [shlex.split(value) for value in values]


def test_plan_has_every_ci_run_step_in_order() -> None:
    plan = parse_plan((ROOT / PLAN_PATH).read_bytes())
    planned = [step["argv"] for step in plan_steps(plan)]
    commands = _workflow_commands("ci.yml")
    assert commands
    missing = [command for command in commands if command not in planned]
    assert not missing
    assert [argv for argv in planned if argv in commands] == commands


def test_plan_covers_the_codeql_workflow() -> None:
    workflow = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    assert not _workflow_commands("codeql.yml")
    assert "languages: python" in workflow and "queries: security-extended" in workflow
    steps = {s["name"]: s["argv"] for s in parse_plan((ROOT / PLAN_PATH).read_bytes())["codeql"]["steps"]}
    assert "--language=python" in steps["codeql-database"]
    assert any(arg.endswith("python-security-extended.qls") for arg in steps["codeql-analyze"])
    assert "--gate-sarif" in steps["codeql-gate"]


@pytest.mark.parametrize("change,message", [
    (lambda p: p.update(extra=1), "unknown fields"),
    (lambda p: p["steps"][0].update(shell=True), "unknown fields"),
    (lambda p: p["steps"][0].update(argv="python -m pytest"), "list of strings"),
    (lambda p: p.update(image="python:3.13"), "pinned by digest"),
    (lambda p: p["steps"].clear(), "non-empty"),
    (lambda p: p["steps"][0].update(name="../escape"), "name is invalid"),
    (lambda p: p["steps"][0].update(name="install"), "unique"),
])
def test_plan_is_strict(change, message: str) -> None:
    plan = _plan()
    change(plan)
    with pytest.raises(ValueError, match=message):
        parse_plan(json.dumps(plan).encode())


@pytest.mark.parametrize("level,severity,expected", [
    ("warning", "5.0", 0),
    ("warning", "7.5", 1),
    ("error", None, 1),
])
def test_codeql_gate(tmp_path: Path, level: str, severity: str | None, expected: int) -> None:
    rule = {"id": "py/x", "defaultConfiguration": {"level": level},
            "properties": {"security-severity": severity} if severity else {}}
    report = tmp_path / "codeql.sarif"
    report.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": "CodeQL", "rules": []}, "extensions": [{"rules": [rule]}]},
        "results": [{"ruleId": "py/x"}],
    }]}), encoding="utf-8")
    assert local_ci.gate_sarif(report) == expected


def test_codeql_gate_refuses_an_empty_report(tmp_path: Path) -> None:
    report = tmp_path / "codeql.sarif"
    report.write_text('{"runs": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="no runs"):
        local_ci.gate_sarif(report)
