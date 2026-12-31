#!/usr/bin/env python3
"""Build all twelve P4 production images from one exact source commit."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROLES = ("runner", "custody", "anchor", "signer", "worker", "verifier")
VARIANTS = ("a", "b")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{32}$")
# The pinned base image of images/*/Dockerfile (python:3.12-alpine, musl, x86_64) in pip's terms.
IMAGE_PYTHON = "3.12"
WHEEL_TARGET = (
    "--python-version", IMAGE_PYTHON,
    "--implementation", "cp",
    "--abi", "cp" + IMAGE_PYTHON.replace(".", ""),
    "--abi", "abi3",
    "--abi", "none",
    "--platform", "musllinux_1_2_x86_64",
    "--platform", "musllinux_1_1_x86_64",
)


def run(command: list[str], *, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def inspect_image(reference: str, *, cwd: Path) -> dict[str, Any]:
    result = run(["docker", "image", "inspect", reference], cwd=cwd)
    document = json.loads(result.stdout)
    if not isinstance(document, list) or len(document) != 1:
        raise RuntimeError(f"unexpected image inspection result: {reference}")
    return document[0]


def package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_requirements(lockfile: Path) -> dict[str, tuple[str, set[str]]]:
    locked: dict[str, tuple[str, set[str]]] = {}
    for line in lockfile.read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        requirement = re.match(r"^([A-Za-z0-9._-]+)==([^\s;]+)\s", line)
        hashes = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", line))
        if requirement is None or not hashes:
            raise RuntimeError(f"requirement is not pinned with a hash: {line}")
        locked[package_name(requirement.group(1))] = (requirement.group(2), hashes)
    if not locked:
        raise RuntimeError(f"no requirements in {lockfile}")
    return locked


def verify_wheels(wheel_dir: Path, lockfile: Path) -> list[dict[str, str]]:
    """Exactly one wheel per locked requirement, each with a hash from the lock file."""
    locked = locked_requirements(lockfile)
    found: dict[str, dict[str, str]] = {}
    for path in sorted(wheel_dir.iterdir()):
        parts = path.name.split("-")
        name = package_name(parts[0])
        version, hashes = locked.get(name, ("", set()))
        if path.suffix != ".whl" or len(parts) < 5 or parts[1] != version or name in found:
            raise RuntimeError(f"unexpected file among the wheels: {path.name}")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest not in hashes:
            raise RuntimeError(f"wheel hash is not in the lock file: {path.name}")
        found[name] = {"file": path.name, "sha256": digest}
    missing = sorted(set(locked) - set(found))
    if missing:
        raise RuntimeError(f"wheels missing: {', '.join(missing)}")
    return [found[name] for name in sorted(found)]


def download_wheels(lockfile: Path, output_dir: Path) -> tuple[Path, list[dict[str, str]]]:
    """Fetch the locked wheels on the host: connections made inside build containers go dead."""
    output_dir.mkdir(parents=True, exist_ok=True)
    wheel_dir = Path(tempfile.mkdtemp(prefix="wheels-", dir=output_dir))
    command = [
        sys.executable,
        "-m",
        "pip",
        "--isolated",
        "download",
        "--no-cache-dir",
        "--disable-pip-version-check",
        "--require-hashes",
        "--no-deps",
        "--only-binary=:all:",
        *WHEEL_TARGET,
        "--dest",
        str(wheel_dir),
        "-r",
        str(lockfile),
    ]
    # The working directory is on sys.path for "-m", so use the new empty folder.
    completed = run(command, cwd=wheel_dir, check=False)
    log_path = output_dir / "build-logs" / "wheels.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(f"wheel download failed; log={log_path}")
    return wheel_dir, verify_wheels(wheel_dir, lockfile)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--tag-prefix", required=True)
    parser.add_argument("--public-metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--roles", nargs="*", choices=ROLES, default=list(ROLES))
    args = parser.parse_args()

    source_root = args.source_root.resolve(strict=True)
    if not COMMIT_RE.fullmatch(args.source_commit):
        raise SystemExit("source commit must be an exact 40-character Git SHA")
    metadata = json.loads(args.public_metadata.read_text(encoding="utf-8"))
    key_id = str(metadata.get("key_id") or "")
    if not KEY_ID_RE.fullmatch(key_id):
        raise SystemExit("public metadata contains no valid Ed25519 key ID")
    if not args.tag_prefix.startswith("p4-"):
        raise SystemExit("tag prefix must begin with p4-")

    wheel_dir, wheels = download_wheels(
        source_root / "images" / "requirements.lock", args.output.resolve().parent
    )
    records: list[dict[str, Any]] = []
    for role in args.roles:
        dockerfile = source_root / "images" / role / "Dockerfile"
        if not dockerfile.is_file():
            raise RuntimeError(f"Dockerfile missing: {dockerfile}")
        policy_id = f"p4.{role}.production.v1"
        for variant in VARIANTS:
            reference = f"echo-certforge-{role}:{args.tag_prefix}-{variant}"
            command = [
                "docker",
                "build",
                "--no-cache",
                "--pull=false",
                "--build-context",
                f"wheels={wheel_dir}",
                "--build-arg",
                f"SOURCE_REVISION={args.source_commit}",
                "--build-arg",
                f"IMAGE_VARIANT={variant}",
                "--build-arg",
                f"ADMISSION_POLICY_ID={policy_id}",
                "--build-arg",
                f"ATTESTATION_KEY_ID={key_id}",
                "-f",
                str(dockerfile.relative_to(source_root)),
                "-t",
                reference,
                ".",
            ]
            started = datetime.now(UTC)
            completed = run(command, cwd=source_root, check=False)
            log_path = args.output.parent / "build-logs" / role / f"{variant}.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
            if completed.returncode != 0:
                raise RuntimeError(f"image build failed: {reference}; log={log_path}")
            image = inspect_image(reference, cwd=source_root)
            labels = ((image.get("Config") or {}).get("Labels") or {})
            expected_labels = {
                "echo.certforge.image.role": role,
                "echo.certforge.image.variant": variant,
                "echo.certforge.admission.policy": policy_id,
                "echo.certforge.attestation.key_id": key_id,
                "org.opencontainers.image.revision": args.source_commit,
            }
            for name, expected in expected_labels.items():
                if labels.get(name) != expected:
                    raise RuntimeError(f"built image label mismatch: {reference}:{name}")
            if (image.get("Config") or {}).get("User") != "65532:65532":
                raise RuntimeError(f"built image user mismatch: {reference}")
            if not ((image.get("Config") or {}).get("Healthcheck") or {}).get("Test"):
                raise RuntimeError(f"built image health command missing: {reference}")
            records.append(
                {
                    "role": role,
                    "variant": variant,
                    "reference": reference,
                    "image_id": image.get("Id"),
                    "repo_digests": image.get("RepoDigests") or [],
                    "created": image.get("Created"),
                    "started_at_utc": started.isoformat().replace("+00:00", "Z"),
                    "completed_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "build_log": str(log_path),
                    "labels": expected_labels,
                }
            )

    output = {
        "schema_version": "1.0.0",
        "source_commit": args.source_commit,
        "tag_prefix": args.tag_prefix,
        "attestation_key_id": key_id,
        "wheels": wheels,
        "record_count": len(records),
        "records": records,
        "passed": len(records) == len(args.roles) * len(VARIANTS),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "record_count": len(records), "passed": output["passed"]}, indent=2))
    return 0 if output["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
