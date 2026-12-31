"""scripts/build_p4_images.py downloads the image wheels on the host and builds offline from them."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("certforge_build_p4_images", ROOT / "scripts" / "build_p4_images.py")
assert SPEC is not None and SPEC.loader is not None
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)

WHEELS = {
    "alpha_pkg-1.0-py3-none-any.whl": b"alpha",
    "beta-2.0-cp312-cp312-musllinux_1_2_x86_64.whl": b"beta",
}


def _lock(tmp_path: Path) -> Path:
    digest = {name: hashlib.sha256(data).hexdigest() for name, data in WHEELS.items()}
    alpha, beta = digest.values()
    path = tmp_path / "requirements.lock"
    path.write_text(
        "# generated\n"
        f"alpha-pkg==1.0 \\\n    --hash=sha256:{'0' * 64} \\\n    --hash=sha256:{alpha}\n    # via beta\n"
        f"beta==2.0 \\\n    --hash=sha256:{beta}\n",
        encoding="utf-8",
    )
    return path


def _pip(monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes], returncode: int = 0) -> list[list[str]]:
    commands: list[list[str]] = []

    def run(command: list[str], *, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        dest = Path(command[command.index("--dest") + 1])
        for name, data in files.items():
            (dest / name).write_bytes(data)
        return subprocess.CompletedProcess(command, returncode, "out", "err")

    monkeypatch.setattr(BUILD, "run", run)
    return commands


def test_download_arguments_and_recorded_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = _lock(tmp_path)
    commands = _pip(monkeypatch, WHEELS)
    wheel_dir, records = BUILD.download_wheels(lock, tmp_path / "out")
    assert commands == [[
        sys.executable, "-m", "pip", "--isolated", "download", "--no-cache-dir", "--disable-pip-version-check",
        "--require-hashes", "--no-deps", "--only-binary=:all:",
        "--python-version", "3.12", "--implementation", "cp",
        "--abi", "cp312", "--abi", "abi3", "--abi", "none",
        "--platform", "musllinux_1_2_x86_64", "--platform", "musllinux_1_1_x86_64",
        "--dest", str(wheel_dir), "-r", str(lock),
    ]]
    assert records == [{"file": name, "sha256": hashlib.sha256(data).hexdigest()} for name, data in WHEELS.items()]


def test_the_wheel_folder_is_new_for_each_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = _lock(tmp_path)
    _pip(monkeypatch, WHEELS)
    first, _ = BUILD.download_wheels(lock, tmp_path / "out")
    (first / "left-over").write_text("x")
    second, _ = BUILD.download_wheels(lock, tmp_path / "out")
    assert first != second and first.parent == second.parent == tmp_path / "out"
    assert sorted(p.name for p in second.iterdir()) == sorted(WHEELS)


@pytest.mark.parametrize("files, returncode, reason", [
    (WHEELS, 1, "wheel download failed"),
    ({"alpha_pkg-1.0-py3-none-any.whl": b"alpha"}, 0, "wheels missing: beta"),
    ({**WHEELS, "beta-2.0-cp312-cp312-musllinux_1_2_x86_64.whl": b"tampered"}, 0, "hash is not in the lock"),
    ({**WHEELS, "beta-2.0.tar.gz": b"beta"}, 0, "unexpected file"),
    ({**WHEELS, "gamma-1.0-py3-none-any.whl": b"gamma"}, 0, "unexpected file"),
    ({"alpha_pkg-9.9-py3-none-any.whl": b"alpha"}, 0, "unexpected file"),
])
def test_download_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes], returncode: int, reason: str
) -> None:
    _pip(monkeypatch, files, returncode)
    with pytest.raises(RuntimeError, match=reason):
        BUILD.download_wheels(_lock(tmp_path), tmp_path / "out")


@pytest.mark.parametrize("text", ["", "alpha-pkg>=1.0 \\\n    --hash=sha256:" + "0" * 64 + "\n", "beta==2.0\n"])
def test_an_unpinned_lock_is_refused(tmp_path: Path, text: str) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_text(text, encoding="utf-8")
    with pytest.raises(RuntimeError):
        BUILD.locked_requirements(lock)


def test_the_real_lock_is_readable_and_the_target_matches_the_base_image() -> None:
    assert len(BUILD.locked_requirements(ROOT / "images" / "requirements.lock")) == 17
    for role in BUILD.ROLES:
        text = (ROOT / "images" / role / "Dockerfile").read_text(encoding="utf-8")
        assert text.startswith(f"FROM python:{BUILD.IMAGE_PYTHON}-alpine@sha256:"), role


def test_every_build_gets_this_runs_wheels_and_build_json_lists_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit, key_id = "a" * 40, "ed25519:" + "b" * 32
    wheel_dir, wheels = tmp_path / "wheels-x", [{"file": "f.whl", "sha256": "c" * 64}]
    builds: list[list[str]] = []
    monkeypatch.setattr(BUILD, "download_wheels", lambda lock, out: (wheel_dir, wheels))
    monkeypatch.setattr(BUILD, "run", lambda command, **_: builds.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))

    def inspect(reference: str, **_: object) -> dict:
        role, variant = reference.removeprefix("echo-certforge-").split(":p4-test-")
        return {"Id": "i", "Config": {"User": "65532:65532", "Healthcheck": {"Test": ["x"]}, "Labels": {
            "echo.certforge.image.role": role, "echo.certforge.image.variant": variant,
            "echo.certforge.admission.policy": f"p4.{role}.production.v1",
            "echo.certforge.attestation.key_id": key_id, "org.opencontainers.image.revision": commit}}}

    monkeypatch.setattr(BUILD, "inspect_image", inspect)
    metadata = tmp_path / "key.json"
    metadata.write_text(json.dumps({"key_id": key_id}))
    monkeypatch.setattr(sys, "argv", [
        "build", "--source-root", str(ROOT), "--source-commit", commit, "--tag-prefix", "p4-test",
        "--public-metadata", str(metadata), "--output", str(tmp_path / "build.json")])
    assert BUILD.main() == 0
    assert len(builds) == 12
    for command in builds:
        assert command[command.index("--build-context") + 1] == f"wheels={wheel_dir}"
    assert json.loads((tmp_path / "build.json").read_text())["wheels"] == wheels
