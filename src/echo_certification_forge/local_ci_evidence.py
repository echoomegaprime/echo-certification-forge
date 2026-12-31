"""Signed evidence of a check run on the owner's own machine: plan format and strict verifier.

This stands in for a hosted CI run only as *who ran the checks*. The list of checks comes from
the plan committed at the certified commit, and anything that does not match it exactly is
refused. It proves less than a hosted run: see docs/LOCAL_CI.md.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .canonical import parse_utc_iso, require_identifier, require_sha256, sha256_bytes, utc_now
from .local_ci_scanners import REVIEWED_PATH, TOOLS, fingerprint, parse_reviewed, tool_digest, tool_steps
from .models import SignedVerdictEnvelope
from .signing import TrustedPublicKeyRegistry

SCHEMA_NAME = "echo.certforge.local-ci-record"
SCHEMA_VERSION = "1.0.0"
EVIDENCE_KIND = "own-machine-run"
REPOSITORY = "echoomegaprime/echo-certification-forge"
PLAN_PATH = "deploy/local-ci/certification-forge.json"
RUNNER_KEYS_PATH = "deploy/local-ci/runner-keys.json"
MAX_AGE = timedelta(hours=24)

_COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9./_:-]*@sha256:[0-9a-f]{64}")
_STEP_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ENVELOPE_FIELDS = {"payload", "signature_b64", "key_id", "public_key_pem"}
_PAYLOAD_FIELDS = {
    "schema_name", "schema_version", "evidence_kind", "runner_id", "repository", "commit",
    "tree", "plan_digest", "image", "packages", "scanners", "started_at", "ended_at", "steps", "conclusion",
    "error", "signing_key_id",
}
_STEP_FIELDS = {"name", "argv", "exit_code", "duration_ms", "log_sha256"}
_FINDING_FIELDS = {"tool", "rule", "file", "line", "line_sha256", "severity"}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    _require(len(value) == len(pairs), "duplicate JSON key")
    return value


def strict_json(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    _require(isinstance(value, dict), "JSON document must be an object")
    return value


def _fields(value: Any, required: set[str], what: str) -> None:
    _require(isinstance(value, dict), f"{what} must be an object")
    unknown = sorted(set(value) - required)
    _require(not unknown, f"{what} has unknown fields: {unknown}")
    missing = sorted(required - set(value))
    _require(not missing, f"{what} is missing fields: {missing}")


def plan_steps(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Every step of a plan, in the order it runs."""
    scanners = plan["scanners"]
    return [*plan["install"], *plan["steps"], *(
        {"name": name, "argv": argv, "timeout_s": scanners["timeout_s"]}
        for tool in TOOLS
        for name, argv in tool_steps(tool, scanners["tools"][tool]["version"])
    )]


def _scanner_plan(scanners: Any) -> None:
    _fields(scanners, {"rules", "timeout_s", "tools"}, "plan scanners")
    _fields(scanners["rules"], {"path", "sha256"}, "plan scanner rules")
    _require(isinstance(scanners["rules"]["path"], str) and bool(scanners["rules"]["path"]),
             "plan scanner rules path is missing")
    require_sha256(str(scanners["rules"]["sha256"]), "plan scanner rules sha256")
    _require(type(scanners["timeout_s"]) is int and scanners["timeout_s"] > 0,
             "plan scanners timeout_s must be a positive integer")
    _fields(scanners["tools"], set(TOOLS), "plan scanner tools")
    for name, tool in scanners["tools"].items():
        _fields(tool, {"version", "sha256"}, f"plan scanner {name}")
        # sha256 is not checked for shape here: an unfilled value fails the run and the verifier.
        _require(all(isinstance(tool[key], str) and tool[key] for key in tool),
                 f"plan scanner {name} needs a version and a sha256")


def parse_plan(raw: bytes) -> dict[str, Any]:
    plan = strict_json(raw)
    _fields(plan, {"schema_version", "repository", "image", "packages", "install", "steps", "scanners"},
            "plan")
    _require(plan["schema_version"] == SCHEMA_VERSION, "unsupported plan schema")
    _require(isinstance(plan["repository"], str) and plan["repository"], "plan repository is missing")
    _require(isinstance(plan["image"], str) and bool(_IMAGE_RE.fullmatch(plan["image"])),
             "plan image must be pinned by digest")
    _fields(plan["packages"], {"extras", "also"}, "plan packages")
    for names in plan["packages"].values():
        _require(isinstance(names, list) and all(isinstance(n, str) and n for n in names),
                 "plan packages entries must be lists of strings")
    _scanner_plan(plan["scanners"])
    for group in (plan["install"], plan["steps"]):
        _require(isinstance(group, list) and group, "plan step lists must be non-empty")
        for step in group:
            _fields(step, {"name", "argv", "timeout_s"}, "plan step")
            _require(isinstance(step["name"], str) and bool(_STEP_NAME_RE.fullmatch(step["name"])),
                     "plan step name is invalid")
            argv = step["argv"]
            _require(isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv),
                     f"plan step {step['name']} argv must be a non-empty list of strings")
            _require(type(step["timeout_s"]) is int and step["timeout_s"] > 0,
                     f"plan step {step['name']} timeout_s must be a positive integer")
    names = [step["name"] for step in plan_steps(plan)]
    _require(len(names) == len(set(names)), "plan step names must be unique")
    return plan


def git(repo: Path, *args: str) -> bytes:
    """Run git with no user or system config, no hooks and no replace refs."""
    completed = subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=600,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_NO_REPLACE_OBJECTS": "1"},
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[-500:]
        raise ValueError(f"git {args[0]} failed: {detail}")
    return completed.stdout


def _verify_scanners(scanners: Any, plan: dict[str, Any], repo: Path, commit: str) -> None:
    pinned = plan["scanners"]
    _fields(scanners, {"rules_sha256", "tools", "findings", "stale_reviewed"}, "local CI scanners")
    rules = git(repo, "show", f"{commit}:{pinned['rules']['path']}")
    _require(scanners["rules_sha256"] == pinned["rules"]["sha256"] == sha256_bytes(rules),
             "local CI scanner rules are not the pinned rules")
    _fields(scanners["tools"], set(TOOLS), "local CI scanner tools")
    for name, tool in scanners["tools"].items():
        _fields(tool, {"version", "sha256", "files"}, f"local CI scanner {name}")
        expected = require_sha256(pinned["tools"][name]["sha256"], f"pinned {name} sha256")
        _require(tool["version"] == pinned["tools"][name]["version"], f"local CI {name} version is not pinned one")
        _require(isinstance(tool["files"], list) and bool(tool["files"]), f"local CI {name} records no files")
        for item in tool["files"]:
            _fields(item, {"file", "sha256"}, f"local CI {name} file")
        _require(tool["sha256"] == expected == tool_digest(tool["files"]),
                 f"local CI {name} files are not the pinned files")

    reviewed = parse_reviewed(strict_json(git(repo, "show", f"{commit}:{REVIEWED_PATH}")))
    _require(isinstance(scanners["findings"], list), "local CI findings must be a list")
    for finding in scanners["findings"]:
        _fields(finding, _FINDING_FIELDS, "local CI finding")
        _require(all(isinstance(finding[key], str) for key in _FINDING_FIELDS - {"line"}),
                 "local CI finding is malformed")
        _require(fingerprint(finding) in reviewed,
                 f"local CI has an unreviewed finding: {finding['tool']} {finding['rule']} {finding['file']}")
    stale = sorted(reviewed - {fingerprint(f) for f in scanners["findings"]})
    _require(scanners["stale_reviewed"] == [list(item) for item in stale],
             "local CI does not report the reviewed entries that no longer match")


def verify_local_ci(
    record: bytes,
    public_key_pem: str,
    *,
    repo: Path,
    source_commit: str,
    release_key_id: str,
    now: datetime | None = None,
) -> str:
    """Return the runner id of a record that passes every check; raise ValueError otherwise.

    The plan and the runner-key allow-list are read from ``source_commit`` in ``repo``, never
    from the working tree and never from anything the record names.
    """
    _require(bool(_COMMIT_RE.fullmatch(source_commit)), "source commit must be a full lowercase Git SHA")
    envelope = strict_json(record)
    _fields(envelope, _ENVELOPE_FIELDS, "local CI record")

    trusted = TrustedPublicKeyRegistry.empty()
    key_id = trusted.add_pem(public_key_pem)
    _require(key_id != release_key_id, "local CI key must differ from the release signing key")
    allowed = strict_json(git(repo, "show", f"{source_commit}:{RUNNER_KEYS_PATH}"))
    _fields(allowed, {"schema_version", "runner_key_ids"}, "runner key list")
    _require(isinstance(allowed["runner_key_ids"], list) and key_id in allowed["runner_key_ids"],
             "local CI key is not on the committed runner allow-list")

    payload = envelope["payload"]
    _require(isinstance(payload, dict), "local CI payload must be an object")
    _require(all(isinstance(envelope[name], str) for name in _ENVELOPE_FIELDS - {"payload"}),
             "local CI signature fields must be strings")
    base64.b64decode(envelope["signature_b64"], validate=True)
    verified, reason = trusted.verify(SignedVerdictEnvelope(
        payload=payload,
        signature_b64=envelope["signature_b64"],
        key_id=envelope["key_id"],
        public_key_pem=envelope["public_key_pem"],
    ))
    _require(verified, f"local CI signature refused: {reason}")

    _fields(payload, _PAYLOAD_FIELDS, "local CI payload")
    _require(payload["schema_name"] == SCHEMA_NAME and payload["schema_version"] == SCHEMA_VERSION,
             "unsupported local CI schema")
    _require(payload["evidence_kind"] == EVIDENCE_KIND, "local CI evidence_kind is wrong")
    runner_id = require_identifier(str(payload["runner_id"]), "runner_id")
    _require(payload["repository"] == REPOSITORY, "local CI ran a different repository")
    _require(payload["commit"] == source_commit, "local CI did not test the exact source commit")
    tree = git(repo, "rev-parse", f"{source_commit}^{{tree}}").decode("ascii").strip()
    _require(payload["tree"] == tree, "local CI tree does not match the source commit")

    plan_raw = git(repo, "show", f"{source_commit}:{PLAN_PATH}")
    plan = parse_plan(plan_raw)
    _require(plan["repository"] == REPOSITORY, "committed plan is for a different repository")
    _require(payload["plan_digest"] == sha256_bytes(plan_raw),
             "local CI plan is not the committed plan")
    _require(isinstance(payload["image"], str) and bool(_IMAGE_RE.fullmatch(payload["image"])),
             "local CI image is not pinned by digest")
    _require(payload["image"] == plan["image"], "local CI image is not the planned image")

    packages = payload["packages"]
    _require(isinstance(packages, list) and packages, "local CI records no installed packages")
    for package in packages:
        _fields(package, {"file", "sha256"}, "local CI package")
        _require(isinstance(package["file"], str) and package["file"].endswith(".whl"),
                 "local CI package is not a wheel file")
        require_sha256(str(package["sha256"]), "local CI package sha256")
    _require(len({p["file"] for p in packages}) == len(packages), "local CI lists a package twice")

    steps = payload["steps"]
    expected = plan_steps(plan)
    _require(isinstance(steps, list), "local CI steps must be a list")
    for step in steps:
        _fields(step, _STEP_FIELDS, "local CI step")
    _require([(s["name"], s["argv"]) for s in steps] == [(s["name"], s["argv"]) for s in expected],
             "local CI steps do not match the committed plan")
    for step in steps:
        name = step["name"]
        _require(type(step["exit_code"]) is int and step["exit_code"] == 0,
                 f"local CI step {name} did not succeed")
        _require(type(step["duration_ms"]) is int and step["duration_ms"] >= 0,
                 f"local CI step {name} has no duration")
        _require(isinstance(step["log_sha256"], str), f"local CI step {name} has no log digest")
        require_sha256(step["log_sha256"], f"local CI step {name} log_sha256")
    _require(payload["conclusion"] == "success" and payload["error"] is None,
             "local CI run is not successful")
    _verify_scanners(payload["scanners"], plan, repo, source_commit)

    started = parse_utc_iso(str(payload["started_at"]))
    ended = parse_utc_iso(str(payload["ended_at"]))
    current = now or utc_now()
    _require(ended >= started, "local CI ended before it started")
    _require(ended <= current, "local CI time is in the future")
    _require(current - started <= MAX_AGE, "local CI record is older than 24 hours")
    return runner_id
