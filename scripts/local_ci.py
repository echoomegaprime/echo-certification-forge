#!/usr/bin/env python3
"""Run one repository's checks at one exact commit in throwaway containers and sign the result.

The committed plan is the list of checks. This machine downloads the dependencies as wheels and
records their hashes; source and wheels are copied into Docker volumes. No container has a
network, a host path, the Docker socket, this machine's environment or the signing key.
See docs/LOCAL_CI.md.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from echo_certification_forge.canonical import (  # noqa: E402
    require_identifier,
    sha256_bytes,
    to_utc_iso,
    utc_now,
)
from echo_certification_forge.local_ci_evidence import (  # noqa: E402
    EVIDENCE_KIND,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    git,
    parse_plan,
    plan_steps,
)
from echo_certification_forge.signing import Ed25519VerdictSigner  # noqa: E402

RECORD_NAME = "local-ci-record.json"
_UID = 1000
_LIMITS = ("--memory", "4g", "--memory-swap", "4g", "--cpus", "2", "--pids-limit", "512")
_PATH = "/deps/venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
_SETUP_TIMEOUT_S = 1800
_DOWNLOAD_TIMEOUT_S = 900
_OFFLINE = ("PIP_NO_INDEX=1", "PIP_FIND_LINKS=/wheels")
_GLIBC = (36, 35, 34, 33, 32, 31, 28, 27, 24, 17, 12, 5)


def checkout(repo: Path, commit: str, destination: Path) -> str:
    """Make a fresh one-commit clone (no hooks, no submodules) and return its tree id."""
    destination.mkdir()
    git(destination, "init", "-q")
    git(destination, "fetch", "-q", "--depth", "1", "--no-tags", repo.resolve().as_uri(), commit)
    git(destination, "checkout", "-q", "--detach", commit)
    (destination / ".git" / "FETCH_HEAD").unlink()  # holds a host path
    return git(destination, "rev-parse", f"{commit}^{{tree}}").decode("ascii").strip()


def verify_checkout(directory: Path, commit: str, tree: str) -> None:
    head = git(directory, "rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").split()
    if head != [commit, tree]:
        raise ValueError("checkout commit or tree changed")
    if git(directory, "status", "--porcelain", "--untracked-files=all", "--ignored").strip():
        raise ValueError("checkout has local changes or untracked files")


def requirements(source: Path, packages: dict[str, list[str]]) -> list[str]:
    """What an isolated editable install needs: build backend, dependencies and extras."""
    project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    wanted = [*project["build-system"]["requires"], *project["project"].get("dependencies", [])]
    for extra in packages["extras"]:
        wanted += project["project"]["optional-dependencies"][extra]
    wanted += packages["also"]
    for item in wanted:
        # pip would read these as options or URLs, and a URL source runs its build on this machine
        if not isinstance(item, str) or item.startswith("-") or "@" in item or "://" in item:
            raise ValueError(f"unsupported requirement: {item!r}")
    return wanted


def download(wanted: list[str], destination: Path, log: Path, pip: tuple[str, ...]) -> list[dict[str, str]]:
    """Download wheels for the container on this machine; return each file name and sha256."""
    destination.mkdir()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(),
                                                          platform.machine().lower())
    tags = [f"manylinux_2_{minor}_{machine}" for minor in _GLIBC]
    tags += [f"manylinux2014_{machine}", f"linux_{machine}"]
    command = [
        *pip, "download", "--dest", str(destination), "--retries", "0",
        "--only-binary", ":all:",  # building a source package would run its code here
        "--implementation", "cp", "--python-version", "3.13", "--abi", "cp313",
        *(part for tag in tags for part in ("--platform", tag)),
        "--", *wanted,
    ]
    with log.open("wb") as handle:
        completed = subprocess.run(
            command, cwd=destination, stdin=subprocess.DEVNULL, stdout=handle,
            stderr=subprocess.STDOUT, timeout=_DOWNLOAD_TIMEOUT_S, check=False,
        )
    if completed.returncode != 0:
        raise RuntimeError(f"dependency download failed with exit code {completed.returncode}")
    files = [
        {"file": path.name, "sha256": sha256_bytes(path.read_bytes())}
        for path in sorted(destination.iterdir())
    ]
    if not files:
        raise RuntimeError("dependency download produced no files")
    return files


class Containers:
    """The docker commands of one run; every name is removed by ``close``."""

    def __init__(self, image: str, docker: tuple[str, ...]) -> None:
        self.image = image
        self.docker = docker
        self.prefix = f"certforge-local-ci-{uuid.uuid4().hex[:12]}"
        self.volumes: list[str] = []
        self.names: list[str] = []

    def _docker(self, *args: str) -> None:
        completed = subprocess.run(
            [*self.docker, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=_SETUP_TIMEOUT_S, check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace").strip()[-500:]
            raise RuntimeError(f"docker {args[0]} failed: {detail}")

    def volume(self, label: str) -> str:
        name = f"{self.prefix}-{label}"
        self.volumes.append(name)
        self._docker("volume", "create", name)
        return name

    def fill(self, volume: str, source: Path) -> None:
        """Copy a directory into an empty volume, owned by the unprivileged check user."""
        helper = f"{volume}-copy"
        self.names.append(helper)
        self._docker("create", "--name", helper, "--network", "none", "-v", f"{volume}:/v/data",
                     self.image, "true")

        def owned(member: tarfile.TarInfo) -> tarfile.TarInfo:
            member.uid = member.gid = _UID
            member.uname = member.gname = ""
            return member

        with tempfile.TemporaryFile() as archive:
            with tarfile.open(fileobj=archive, mode="w") as tar:
                tar.add(source, arcname="data", filter=owned)
            archive.seek(0)
            completed = subprocess.run(
                [*self.docker, "cp", "-", f"{helper}:/v"], stdin=archive,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=_SETUP_TIMEOUT_S, check=False,
            )
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace").strip()[-500:]
            raise RuntimeError(f"docker cp failed: {detail}")
        self._docker("rm", helper)

    def command(self, name: str, argv: list[str], mounts: list[str], path: str,
                env: tuple[str, ...]) -> list[str]:
        command = [
            *self.docker, "run", "--rm", "--name", name,
            "--network", "none",
            *_LIMITS,
            "--read-only",
            "--tmpfs", "/tmp:rw,exec,nosuid,size=2g",
            "--user", f"{_UID}:{_UID}",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--env", "HOME=/tmp",
            "--env", f"PATH={path}",
        ]
        for value in env:
            command += ["--env", value]
        for mount in mounts:
            command += ["-v", mount]
        return [*command, "-w", "/work", self.image, *argv]

    def run(self, step: dict[str, Any], log: Path, *, mounts: list[str], path: str = _PATH,
            env: tuple[str, ...] = ()) -> int:
        name = f"{self.prefix}-{step['name']}"
        self.names.append(name)
        with log.open("wb") as handle:
            process = subprocess.Popen(
                self.command(name, step["argv"], mounts, path, env),
                stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
            )
            try:
                return process.wait(timeout=step["timeout_s"])
            except subprocess.TimeoutExpired:
                handle.write(b"\nlocal-ci: step timed out\n")
                return 124
            finally:
                if process.poll() is None:  # timeout or interrupt: stop the container too
                    subprocess.run([*self.docker, "kill", name], capture_output=True,
                                   timeout=60, check=False)
                    process.kill()
                    process.wait(timeout=30)

    def close(self) -> None:
        for args in [("rm", "-f", name) for name in self.names] + [
            ("volume", "rm", "-f", name) for name in self.volumes
        ]:
            try:
                self._docker(*args)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                pass  # already removed by --rm; cleanup never changes the conclusion


def codeql_distribution(cli: str) -> Path:
    found = shutil.which(cli)
    if found is None:
        raise RuntimeError(f"codeql CLI not found: {cli}")
    directory = Path(found).resolve().parent
    if not (directory / "python").is_dir():
        raise RuntimeError(f"codeql CLI has no Python extractor beside it: {directory}")
    return directory


def execute(plan: dict[str, Any], source: Path, wheels: Path, logs: Path, docker: tuple[str, ...],
            results: dict[str, dict[str, Any]]) -> None:
    """Run the plan in order, filling ``results``; stop at the first failed step."""
    containers = Containers(plan["image"], docker)

    def phase(steps: list[dict[str, Any]], **options: Any) -> bool:
        for step in steps:
            log = logs / f"{step['name']}.log"
            started = time.monotonic()
            code = containers.run(step, log, **options)
            results[step["name"]].update(
                exit_code=code,
                duration_ms=int((time.monotonic() - started) * 1000),
                log_sha256=sha256_bytes(log.read_bytes()),
            )
            if code != 0:
                return False
        return True

    def fresh_source(label: str) -> str:
        # Each phase starts from the clean commit, so an earlier phase cannot alter the source.
        volume = containers.volume(label)
        containers.fill(volume, source)
        return f"{volume}:/work"

    try:
        deps = containers.volume("deps")
        containers.fill(deps, logs.parent / "empty")
        packages = containers.volume("wheels")
        containers.fill(packages, wheels)
        if not phase(plan["install"], env=_OFFLINE,
                     mounts=[fresh_source("install"), f"{deps}:/deps", f"{packages}:/wheels:ro"]):
            return
        if not phase(plan["steps"], mounts=[fresh_source("checks"), f"{deps}:/deps:ro"]):
            return
        if "codeql" not in plan:
            return
        distribution = codeql_distribution(plan["codeql"]["cli"])
        codeql = containers.volume("codeql")
        containers.fill(codeql, distribution)
        scratch = containers.volume("scratch")
        containers.fill(scratch, logs.parent / "empty")
        phase(
            plan["codeql"]["steps"],
            mounts=[fresh_source("analysis"), f"{deps}:/deps:ro", f"{codeql}:/codeql:ro",
                    f"{scratch}:/scratch"],
            path=f"/codeql:{_PATH}",
        )
    finally:
        containers.close()


def run_local_ci(
    *,
    repo: Path,
    commit: str,
    plan_path: str,
    output: Path,
    signer: Ed25519VerdictSigner,
    runner_id: str,
    docker: tuple[str, ...] = ("docker",),
    pip: tuple[str, ...] = (sys.executable, "-m", "pip"),
) -> dict[str, Any]:
    """Run the plan committed at ``commit`` and write the signed record, pass or fail."""
    require_identifier(runner_id, "runner_id")
    if len(commit) != 40 or set(commit) - set("0123456789abcdef"):
        raise ValueError("commit must be a full lowercase Git SHA")
    output.mkdir(parents=True, exist_ok=True)
    record_path = output / RECORD_NAME
    record_path.unlink(missing_ok=True)  # an earlier pass must not survive an aborted run
    logs = output / "logs"
    logs.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="certforge-local-ci-") as temporary:
        work = Path(temporary)
        source = work / "source"
        tree = checkout(repo, commit, source)
        verify_checkout(source, commit, tree)
        plan_raw = git(source, "show", f"{commit}:{plan_path}")
        plan = parse_plan(plan_raw)
        (work / "empty").mkdir()
        (work / "logs").mkdir()
        results = {
            step["name"]: {"name": step["name"], "argv": step["argv"], "exit_code": None,
                           "duration_ms": None, "log_sha256": None}
            for step in plan_steps(plan)
        }
        started = utc_now()
        error = None
        packages: list[dict[str, str]] = []
        try:
            packages = download(requirements(source, plan["packages"]), work / "wheels",
                                work / "logs" / "download.log", pip)
            execute(plan, source, work / "wheels", work / "logs", docker, results)
            verify_checkout(source, commit, tree)
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as failure:
            error = f"{type(failure).__name__}: {failure}"[:1000]
        finally:
            for log in (work / "logs").iterdir():
                shutil.copyfile(log, logs / log.name)
        passed = error is None and all(row["exit_code"] == 0 for row in results.values())
        payload = {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "evidence_kind": EVIDENCE_KIND,
            "runner_id": runner_id,
            "repository": plan["repository"],
            "commit": commit,
            "tree": tree,
            "plan_digest": sha256_bytes(plan_raw),
            "image": plan["image"],
            "packages": packages,
            "started_at": to_utc_iso(started),
            "ended_at": to_utc_iso(utc_now()),
            "steps": list(results.values()),
            "conclusion": "success" if passed else "failure",
            "error": error,
            "signing_key_id": signer.key_id,
        }
    envelope = asdict(signer.sign_payload(payload))
    partial = output / f"{RECORD_NAME}.partial"
    partial.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(partial, record_path)
    return payload


def gate_sarif(path: Path) -> int:
    """Fail on any CodeQL result of error level or high/critical security severity."""
    runs = json.loads(path.read_bytes())["runs"]
    if not runs:
        raise ValueError("SARIF report has no runs")
    total = 0
    blocking: list[str] = []
    for run in runs:
        if any(not item.get("executionSuccessful", False) for item in run.get("invocations", [])):
            raise ValueError("CodeQL reports an unsuccessful execution")
        tool = run["tool"]
        rules = {
            rule["id"]: rule
            for component in (tool["driver"], *tool.get("extensions", []))
            for rule in component.get("rules", [])
        }
        for result in run["results"]:
            total += 1
            rule_id = result.get("ruleId") or result.get("rule", {}).get("id")
            rule = rules.get(rule_id)
            if rule is None:
                blocking.append(f"{rule_id}: rule metadata is missing")
                continue
            level = result.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            severity = float(rule.get("properties", {}).get("security-severity", 0))
            if level == "error" or severity >= 7.0:
                blocking.append(f"{rule_id}: level={level} security-severity={severity}")
    for line in blocking:
        print(line)
    print(json.dumps({"results": total, "blocking": len(blocking)}))
    return 1 if blocking else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--gate-sarif"] and len(argv) == 2:
        return gate_sarif(Path(argv[1]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--plan", required=True, help="path of the plan inside the repository")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--runner-id", required=True)
    args = parser.parse_args(argv)
    signer = Ed25519VerdictSigner.from_private_pem(args.signing_key.read_bytes())
    payload = run_local_ci(
        repo=args.repo, commit=args.commit, plan_path=args.plan, output=args.output,
        signer=signer, runner_id=args.runner_id,
    )
    print(json.dumps({
        "conclusion": payload["conclusion"],
        "evidence_kind": payload["evidence_kind"],
        "error": payload["error"],
        "key_id": payload["signing_key_id"],
        "record": str(args.output / RECORD_NAME),
    }, sort_keys=True))
    return 0 if payload["conclusion"] == "success" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, TypeError,
            subprocess.SubprocessError) as error:
        print(json.dumps({"conclusion": "failure", "error": type(error).__name__,
                          "detail": str(error)}), file=sys.stderr)
        raise SystemExit(1)
