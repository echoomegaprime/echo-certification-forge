"""The four scanners of an own-machine run: their fixed commands, output readers and reviewed list.

Commands live here and not in the plan, so a plan cannot quietly drop a flag. Readers never keep
matched text: a finding is tool, rule, file, line number and a hash of the matched lines.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .canonical import sha256_bytes, sha256_json

TOOLS = ("gitleaks", "trufflehog", "semgrep", "bandit")
PYTHON_TOOLS = ("semgrep", "bandit")
REVIEWED_PATH = "deploy/local-ci/reviewed-findings.json"
# Files a scanned repository could use to hide findings from a scanner. The scan copy renames them.
SUPPRESSION_FILES = (".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".bandit")
RENAMED_SUFFIX = ".repo-file"
GITLEAKS_CONFIG = "[extend]\nuseDefault = true\n"
# Scanners exit 0 when they ran; bandit also uses 1 for "ran and found something".
EXIT_CODES = {"gitleaks": (0,), "trufflehog": (0,), "semgrep": (0,), "bandit": (0, 1)}
_FINGERPRINT = ("tool", "rule", "file", "line_sha256")

_SCAN = {
    "gitleaks": [
        "/tools/gitleaks/gitleaks", "dir", "/work", "--report-format", "json", "--report-path", "-",
        "--redact=100", "--no-banner", "--no-color", "--exit-code", "0", "--ignore-gitleaks-allow",
        "--max-archive-depth", "3", "--config", "/rules/gitleaks.toml", "--gitleaks-ignore-path", "/rules",
    ],
    "trufflehog": [
        "/tools/trufflehog/trufflehog", "filesystem", "/work", "--no-verification", "--no-update",
        "--no-ignore-tag", "--fail-on-scan-errors", "--json",
    ],
    "semgrep": [
        "/scan/semgrep/bin/semgrep", "scan", "--config", "/rules/rules.yml", "--json", "--metrics=off",
        "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--max-target-bytes=0", "/work",
    ],
    "bandit": ["/scan/bandit/bin/bandit", "-r", "/work", "-f", "json", "--ignore-nosec", "-q"],
}


def tool_steps(tool: str, version: str) -> list[tuple[str, list[str]]]:
    """(step name, argv) for one tool, in order; the last one is the scan."""
    steps = []
    if tool in PYTHON_TOOLS:
        program = f"/scan/{tool}/bin/{tool}"
        steps += [
            (f"{tool}-venv", ["python", "-m", "venv", f"/scan/{tool}"]),
            (f"{tool}-install", [f"/scan/{tool}/bin/pip", "install", "--no-index", "--find-links",
                                 f"/tools/{tool}", f"{tool}=={version}"]),
        ]
    else:
        program = f"/tools/{tool}/{tool}"
    flag = "version" if tool == "gitleaks" else "--version"
    return [*steps, (f"{tool}-version", [program, flag]), (f"{tool}-scan", list(_SCAN[tool]))]


def version_reported(version: str, output: str) -> bool:
    return re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", output) is not None


def tool_files(directory: Path) -> list[dict[str, str]]:
    """Every file of one tool folder with its sha256."""
    if not directory.is_dir():
        raise ValueError(f"scanner tool is missing: {directory.name}")
    files = []
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"scanner tool folder holds a link: {directory.name}")
        if path.is_file():
            files.append({"file": path.relative_to(directory).as_posix(),
                          "sha256": sha256_bytes(path.read_bytes())})
    if not files:
        raise ValueError(f"scanner tool is missing: {directory.name}")
    return files


def tool_digest(files: list[dict[str, str]]) -> str:
    """The one value the plan pins for a tool: it covers every file name and content."""
    return sha256_json(files)


def fingerprint(entry: dict[str, Any]) -> tuple[str, ...]:
    return tuple(entry[key] for key in _FINGERPRINT)


def parse_reviewed(raw: dict[str, Any]) -> set[tuple[str, ...]]:
    """Fingerprints of the committed reviewed-findings list; every entry needs a reason and a reviewer."""
    if set(raw) != {"schema_version", "findings"} or not isinstance(raw["findings"], list):
        raise ValueError("reviewed findings list has the wrong shape")
    for entry in raw["findings"]:
        required = {*_FINGERPRINT, "reason", "reviewed_by"}
        if (not isinstance(entry, dict) or set(entry) != required
                or not all(isinstance(v, str) and v.strip() for v in entry.values())
                or entry["tool"] not in TOOLS):
            raise ValueError("each reviewed finding needs tool, rule, file, line_sha256, reason, reviewed_by")
    listed = {fingerprint(entry) for entry in raw["findings"]}
    if len(listed) != len(raw["findings"]):
        raise ValueError("reviewed findings list repeats an entry")
    return listed


def _relative(path: str) -> str:
    if not path.startswith("/work/") or ".." in path.split("/"):
        raise ValueError("scanner reported a file outside the source")
    return path.removeprefix("/work/")


def _finding(source: Path, tool: str, rule: str, path: str, start: int, end: int) -> dict[str, Any]:
    name = _relative(path)
    # An archive member is reported as archive!member: hash the archive.
    real = source / name if (source / name).is_file() else source / name.split("!")[0]
    data = real.read_bytes()
    lines = data.split(b"\n")
    # The matched lines; the whole file when there is no usable line (binary files, archive members),
    # so that any change to it ends the coverage of a reviewed entry.
    matched = data
    if "!" not in name and 1 <= start <= len(lines):
        matched = b"\n".join(lines[start - 1:max(start, end)])
    return {
        "tool": tool, "rule": rule, "file": name.removesuffix(RENAMED_SUFFIX), "line": start,
        "line_sha256": sha256_bytes(matched), "severity": "HIGH",
    }


def read_output(tool: str, output: bytes, errors: bytes, source: Path) -> tuple[int, list[dict[str, Any]]]:
    """Return (amount scanned, HIGH findings). Anything not understood raises ValueError.

    ``source`` is the folder that was mounted at /work. The amount is files for semgrep and
    bandit and bytes for the secret scanners, which report no file count.
    """
    try:
        return _READERS[tool](output, errors, source)
    except (KeyError, TypeError, AttributeError, IndexError, OSError, ValueError) as failure:
        # Name the kind of problem only: scanner output can hold the secret itself.
        detail = str(failure) if type(failure) is ValueError else type(failure).__name__
        raise ValueError(f"{tool} output is unreadable: {detail}") from None


def _gitleaks(output: bytes, errors: bytes, source: Path):
    scanned = re.search(rb"scanned ~(\d+) bytes", errors)
    if scanned is None:
        raise ValueError("no scanned size reported")
    results = json.loads(output)
    if not isinstance(results, list):
        raise ValueError("report is not a list")
    return int(scanned.group(1)), [
        # every secret is HIGH
        _finding(source, "gitleaks", r["RuleID"], r["File"], r["StartLine"], r["EndLine"]) for r in results
    ]


def _trufflehog(output: bytes, errors: bytes, source: Path):
    finished = [
        entry for entry in (json.loads(line) for line in errors.splitlines() if line.startswith(b"{"))
        if entry.get("msg") == "finished scanning"
    ]
    if len(finished) != 1:
        raise ValueError("no finished-scanning line")
    findings = []
    for line in output.splitlines():
        result = json.loads(line)
        where = result["SourceMetadata"]["Data"]["Filesystem"]
        start = where.get("line", 0)
        end = start + result["Raw"].rstrip("\n").count("\n")
        findings.append(_finding(source, "trufflehog", result["DetectorName"], where["file"], start, end))
    return int(finished[0]["bytes"]), findings


def _semgrep(output: bytes, errors: bytes, source: Path):
    report = json.loads(output)
    if report["errors"] or report.get("skipped_rules"):
        raise ValueError("semgrep reports errors or skipped rules")
    findings = [
        _finding(source, "semgrep", r["check_id"], r["path"], r["start"]["line"], r["end"]["line"])
        for r in report["results"]
        if r["extra"]["severity"] in ("ERROR", "HIGH", "CRITICAL")
    ]
    return len(report["paths"]["scanned"]), findings


def _bandit(output: bytes, errors: bytes, source: Path):
    report = json.loads(output)
    if report["errors"]:
        raise ValueError(f"bandit could not scan {len(report['errors'])} files")
    findings = [
        _finding(source, "bandit", r["test_id"], r["filename"], min(r["line_range"]), max(r["line_range"]))
        for r in report["results"]
        if r["issue_severity"] == "HIGH"
    ]
    return len([name for name in report["metrics"] if name != "_totals"]), findings


_READERS = {"gitleaks": _gitleaks, "trufflehog": _trufflehog, "semgrep": _semgrep, "bandit": _bandit}
