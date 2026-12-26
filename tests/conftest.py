"""Shared fixtures cho pytest.

Giai đoạn 1: rsa_keypair, ed25519_keypair.
Giai đoạn 2: sample_record (ArtifactRecord mẫu chưa ký).
Giai đoạn 3-4: make_leaf_hashes (factory sinh leaf hash RFC-style cho merkle).
"""
import pytest

from provenance_log import crypto
from provenance_log.record import ArtifactRecord


@pytest.fixture
def rsa_keypair() -> tuple:
    """Cặp khóa RSA-2048 mới (mỗi test 1 cặp)."""
    return crypto.generate_rsa_keypair()


@pytest.fixture
def ed25519_keypair() -> tuple:
    """Cặp khóa Ed25519 mới (mỗi test 1 cặp)."""
    return crypto.generate_ed25519_keypair()


@pytest.fixture
def sample_record() -> ArtifactRecord:
    """ArtifactRecord mẫu CHƯA ký."""
    return ArtifactRecord(
        artifact_id="myapp-1.2.3",
        artifact_hash="sha256:" + "a" * 64,
        builder="ci@team-a",
        source_commit="git:" + "b" * 40,
        build_command="make release",
        timestamp="2026-10-18T12:00:00Z",
    )


@pytest.fixture
def make_leaf_hashes():
    """Factory: sinh n leaf hash RFC-style (đã prefix 0x00) cho test merkle.

    Dùng data b"leaf-<i>" để các leaf khác nhau và deterministic.
    """

    def _make(n: int) -> list[bytes]:
        return [crypto.sha256_digest(b"\x00leaf-" + str(i).encode()) for i in range(n)]

    return _make


@pytest.fixture
def make_log():
    """Factory: build TransparencyLog có n record đã ký (RSA-2048 mặc định)."""

    def _make(n: int, priv_key, algorithm: str = "rsa-pss-sha256"):
        from provenance_log.log import TransparencyLog
        from provenance_log.record import ArtifactRecord, sign_record

        log = TransparencyLog()
        for i in range(n):
            r = ArtifactRecord(
                artifact_id=f"app-{i}",
                artifact_hash=f"sha256:{i:064x}",
                builder="ci",
                source_commit=f"git:{i:040x}",
                build_command="make",
                timestamp=f"2026-10-18T12:00:{i % 60:02d}Z",
            )
            log.append(sign_record(r, priv_key, algorithm))
        return log

    return _make
