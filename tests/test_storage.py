"""Test cho storage.py — JSONL save/load (Giai đoạn 6)."""
import json

import pytest

from provenance_log.record import ArtifactRecord, sign_record, verify_record_signature
from provenance_log.storage import load_log, save_entry, save_log


def _one(priv, i=0):
    return sign_record(
        ArtifactRecord(
            artifact_id=f"app-{i}", artifact_hash=f"sha256:{i:064x}",
            builder="ci", source_commit=f"git:{i:040x}", build_command="make",
            timestamp=f"2026-10-18T12:00:{i % 60:02d}Z",
        ),
        priv, "rsa-pss-sha256",
    )


def test_save_log_creates_file(tmp_path, rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(3, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    assert p.exists()


def test_save_log_line_count(tmp_path, rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(5, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 5


def test_load_log_roundtrip(tmp_path, rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(4, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    loaded = load_log(p)
    assert loaded.latest_size() == 4
    assert loaded.root() == log.root()
    for size in range(0, 5):
        assert loaded.root(size) == log.root(size)


def test_load_log_preserves_leaf_hash(tmp_path, rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(3, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    loaded = load_log(p)
    assert loaded.leaf_hashes == log.leaf_hashes


def test_load_log_preserves_record(tmp_path, rsa_keypair, make_log):
    """Roundtrip giữ nguyên record + chữ ký vẫn verify OK."""
    priv, pub = rsa_keypair
    log = make_log(2, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    loaded = load_log(p)
    e = loaded.get_entry(0)
    assert e.record.artifact_id == "app-0"
    assert verify_record_signature(e.record, pub) is True


def test_save_entry_appends(tmp_path, rsa_keypair):
    """save_entry KHÔNG ghi đè — chỉ append."""
    priv, _ = rsa_keypair
    p = tmp_path / "log.jsonl"
    r = _one(priv, 0)
    save_entry(p, r, 0, 1)
    save_entry(p, r, 1, 2)
    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2


def test_load_nonexistent_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_log(tmp_path / "nope.jsonl")


def test_load_empty_file(tmp_path):
    """File rỗng → log rỗng."""
    p = tmp_path / "empty.jsonl"
    p.write_text("", encoding="utf-8")
    log = load_log(p)
    assert log.latest_size() == 0


def test_load_detects_tampered_leaf_hash(tmp_path, rsa_keypair, make_log):
    """Sửa leaf_hash trong file → load phát hiện (ValueError). Phát hiện sửa đổi ở tầng storage."""
    priv, _ = rsa_keypair
    log = make_log(2, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    # Sửa leaf_hash của dòng thứ 2 (index 1)
    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    d = json.loads(lines[1])
    d["leaf_hash"] = "00" * 32  # fake hash
    lines[1] = json.dumps(d)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_log(p)


def test_save_then_load_full_workflow(tmp_path, rsa_keypair, make_log):
    """End-to-end: save → load → verify inclusion + consistency."""
    from provenance_log.merkle import MerkleTree

    priv, _ = rsa_keypair
    log = make_log(6, priv)
    p = tmp_path / "log.jsonl"
    save_log(p, log)
    loaded = load_log(p)
    # Proof trên loaded log phải verify
    for i in range(6):
        proof = loaded.inclusion_proof(i)
        assert MerkleTree.verify_inclusion(
            loaded.leaf_hashes[i], i, 6, proof, loaded.root()
        ) is True
