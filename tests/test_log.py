"""Test cho log.py — TransparencyLog + checkpoint (Giai đoạn 5)."""
import pytest

from provenance_log import crypto
from provenance_log.log import TransparencyLog, sign_checkpoint, verify_checkpoint
from provenance_log.merkle import MerkleTree
from provenance_log.record import ArtifactRecord, sign_record


# ── Empty / initial ────────────────────────────────────────────────────────


def test_latest_size_initial_zero():
    assert TransparencyLog().latest_size() == 0


def test_empty_log_root():
    """Cây rỗng: root = SHA256(b"") (RFC 6962)."""
    assert TransparencyLog().root() == crypto.sha256_digest(b"")


# ── Append ────────────────────────────────────────────────────────────────


def test_append_increments_size(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(5, priv)
    assert log.latest_size() == 5


def test_append_assigns_index_tree_size(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(4, priv)
    for i, entry in enumerate(log.entries):
        assert entry.index == i
        assert entry.tree_size == i + 1


def test_root_changes_after_append(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(3, priv)
    roots = [log.root(s) for s in range(1, 4)]
    assert roots[0] != roots[1] != roots[2] != roots[0]


def test_root_matches_merkle(rsa_keypair, make_log):
    """log.root() (forest) PHẢI khớp MerkleTree(leaf_hashes).root() (recursive RFC)."""
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    for size in range(0, 11):
        assert log.root(size) == MerkleTree(log.leaf_hashes[:size]).root(), f"size {size}"


def test_root_at_size_returns_old_root(rsa_keypair, make_log):
    """Root ở tree_size cũ không đổi sau khi append thêm."""
    priv, _ = rsa_keypair
    log = make_log(5, priv)
    root_at_3 = log.root(3)
    log2 = make_log(7, priv)  # thêm 2
    # Cùng 5 record đầu → root(3) phải như cũ
    assert log.root(3) == root_at_3
    assert log2.root(3) == root_at_3


def test_get_entry(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(3, priv)
    assert log.get_entry(1).record.artifact_id == "app-1"
    with pytest.raises(ValueError):
        log.get_entry(99)


def test_snapshot_records_root(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(5, priv)
    root3 = log.snapshot(3)
    assert log.get_snapshot(3) == root3
    assert root3 == log.root(3)


def test_append_same_record_changes_root(rsa_keypair):
    """2 record giống nhau → 2 entry, root size 2 khác root size 1."""
    priv, _ = rsa_keypair
    r = sign_record(
        ArtifactRecord("a", "h", "b", "s", "c", "t"), priv, "rsa-pss-sha256"
    )
    log = TransparencyLog()
    log.append(r)
    root1 = log.root()
    log.append(r)
    root2 = log.root()
    assert root1 != root2


# ── Proof delegation ───────────────────────────────────────────────────────


def test_inclusion_proof_via_log(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(7, priv)
    for i in range(7):
        proof = log.inclusion_proof(i)
        assert MerkleTree.verify_inclusion(
            log.leaf_hashes[i], i, 7, proof, log.root()
        ) is True


def test_consistency_proof_via_log(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    for m in range(1, 10):
        proof = log.consistency_proof(m)
        assert MerkleTree.verify_consistency(
            log.root(m), log.root(10), m, 10, proof
        ) is True


# ── Checkpoint ────────────────────────────────────────────────────────────


def test_checkpoint_sign_verify_ok(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    cp = sign_checkpoint(5, log.root(5), priv, timestamp="2026-10-18T12:00:00Z")
    assert verify_checkpoint(cp, pub) is True


def test_checkpoint_tampered_root(rsa_keypair, make_log):
    """Sửa root trong checkpoint → chữ ký sai → verify False."""
    from dataclasses import replace

    priv, pub = rsa_keypair
    log = make_log(5, priv)
    cp = sign_checkpoint(5, log.root(5), priv, timestamp="2026-10-18T12:00:00Z")
    bad_cp = replace(cp, root=bytes(32))
    assert verify_checkpoint(bad_cp, pub) is False


def test_checkpoint_wrong_key(rsa_keypair, make_log):
    """Verify checkpoint bằng key khác → False."""
    priv, _ = rsa_keypair
    _, pub_other = crypto.generate_rsa_keypair()
    log = make_log(3, priv)
    cp = sign_checkpoint(3, log.root(3), priv, timestamp="2026-10-18T12:00:00Z")
    assert verify_checkpoint(cp, pub_other) is False
