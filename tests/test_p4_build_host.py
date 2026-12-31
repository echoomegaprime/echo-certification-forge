"""The sealed image records must name the machine that built them."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_seal_refuses_to_guess_the_build_host(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable, str(ROOT / "scripts" / "seal_p4_images.py"),
            "--images", str(tmp_path / "images.json"), "--source-commit", "a" * 40,
            "--base-digest", "sha256:" + "0" * 64, "--trivy", str(tmp_path / "trivy"),
            "--attestation-private-key", str(tmp_path / "key.pem"),
            "--output-dir", str(tmp_path), "--manifest", str(tmp_path / "manifest.json"),
        ],
        text=True, capture_output=True, check=False,
    )
    assert result.returncode == 2
    assert "--build-host-identity" in result.stderr


def test_gate_passes_the_real_host_and_allows_no_override() -> None:
    script = (ROOT / "scripts" / "run_p4_gate.sh").read_text(encoding="utf-8")
    assert '--build-host-identity "${BUILD_HOST_IDENTITY}"' in script
    assert 'BUILD_HOST_IDENTITY="$(hostname -s):${BUILD_HOST_IP}:rootful-docker"' in script
    assert "BUILD_HOST_IDENTITY:-" not in script
