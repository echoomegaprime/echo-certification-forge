"""ops-20260924: the supply-chain pins stay consistent and patched (issue #22 security release).

P4 image sealing fails closed on HIGH vulnerabilities with an available fix. This guards the
fix: one patched base image digest everywhere, the patched cryptography release hash-locked,
and the dispatcher unit decoupled from API restarts.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCHED_BASE = "sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc"
VULNERABLE_BASES = (
    "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df",
    "sha256:4c47124a8391cb7a9f571164147d154777cf012a4ece5f86097130d7a4478111",
)
ROLES = ("runner", "custody", "anchor", "signer", "worker", "verifier")


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_every_role_image_uses_the_patched_base() -> None:
    for role in ROLES:
        dockerfile = _text(f"images/{role}/Dockerfile")
        assert dockerfile.startswith(f"FROM python:3.12-alpine@{PATCHED_BASE}\n"), role
        assert f'org.opencontainers.image.base.digest="{PATCHED_BASE}"' in dockerfile, role
        assert not any(base in dockerfile for base in VULNERABLE_BASES), role
        assert "RUN apk upgrade --no-cache \\\n" in dockerfile, role


def test_sandbox_and_p4_gate_share_the_patched_base() -> None:
    assert f'DEFAULT_IMAGE = "python:3.12-alpine@{PATCHED_BASE}"' in _text(
        "src/echo_certification_forge/sandbox.py")
    assert f'BASE_DIGEST="${{BASE_DIGEST:-{PATCHED_BASE}}}"' in _text("scripts/run_p4_gate.sh")


def test_cryptography_is_the_patched_hash_locked_release() -> None:
    assert "cryptography==50.0.0" in _text("images/requirements.in")
    lock = _text("images/requirements.lock").replace("\r\n", "\n")
    block = re.search(r"^cryptography==(\S+) \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", lock, re.M)
    assert block is not None
    major = int(block.group(1).split(".")[0])
    assert major >= 50
    assert len(re.findall(r"sha256:[0-9a-f]{64}", block.group(2))) >= 20
    assert "cryptography==49" not in lock


def test_dispatcher_wants_but_does_not_require_the_api_service() -> None:
    script = _text("deploy/deploy_forge.sh")
    dispatcher = script[script.index('sudo tee "$DISPATCH_UNIT_PATH"'):]
    unit = dispatcher[: dispatcher.index("[Service]")]
    assert "Wants=$SERVICE.service" in unit
    assert "Requires=$SERVICE.service" not in unit
    assert "After=network.target $SERVICE.service" in unit


def test_source_fetch_credential_helper_is_configurable_with_safe_default() -> None:
    script = _text("deploy/deploy_forge.sh")
    assert ('GIT_CREDENTIAL_HELPER="${CERTFORGE_GIT_CREDENTIAL_HELPER:-store --file='
            '/home/forge/.config/echo/omega_git_creds}"') in script
    assert 'GITC=(-c credential.helper= -c credential.helper="$GIT_CREDENTIAL_HELPER")' in script


def test_deploy_default_manifest_digest_matches_the_enforced_pin() -> None:
    script = _text("deploy/deploy_forge.sh")
    run_worker = _text("src/echo_certification_forge/run_worker.py")
    pinned = re.search(r'_PRODUCTION_MANIFEST_SHA256 = \(\s*"([0-9a-f]{64})"', run_worker)
    default = re.search(r'TRUSTED_MANIFEST_SHA256="\$\{ECHO_CERTFORGE_TRUSTED_MANIFEST_SHA256:-([0-9a-f]{64})\}"',
                        script)
    assert pinned and default and default.group(1) == pinned.group(1)


def test_role_images_install_offline_from_the_wheel_context() -> None:
    for role in ROLES:
        dockerfile = _text(f"images/{role}/Dockerfile")
        install = next(line for line in dockerfile.replace("\\\n", " ").splitlines() if "pip install" in line)
        assert install.startswith("RUN --mount=type=bind,from=wheels,target=/wheels "), role
        for flag in ("--no-index", "--find-links=/wheels", "--require-hashes", "--no-deps", "--no-cache-dir"):
            assert flag in install.split(), (role, flag)
        assert dockerfile.count("pip install") == 1, role
        # A writable or copied mount would put the wheels into an image layer.
        assert "rw" not in install.split()[1], role
        assert "--from=wheels" not in dockerfile, role
        assert not re.search(r"PIP_[A-Z_]*(TIMEOUT|RETRIES)", dockerfile), role
        assert "--retries" not in install and "timeout" not in install, role


def test_role_images_bound_the_one_network_step() -> None:
    for role in ROLES:
        dockerfile = _text(f"images/{role}/Dockerfile").replace("\\\n", " ")
        upgrade = next(line for line in dockerfile.splitlines() if line.startswith("RUN apk "))
        tries = [" ".join(part.split()) for part in upgrade.removeprefix("RUN ").split("||")]
        assert tries == ["apk upgrade --no-cache --timeout 30"] * 3, role
