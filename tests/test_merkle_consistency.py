"""Test cho MerkleTree — consistency proof (Giai đoạn 4, RFC 6962 §2.1.2)."""
import pytest

from provenance_log import crypto
from provenance_log.merkle import MerkleTree, _is_pow2


# ── Edge cases ────────────────────────────────────────────────────────────


def test_consistency_same_size(make_leaf_hashes):
    """m == n: proof rỗng, verify True (với old_root == new_root)."""
    leaves = make_leaf_hashes(5)
    t = MerkleTree(leaves)
    root = t.root(5)
    assert t.consistency_proof(5, 5) == []
    assert MerkleTree.verify_consistency(root, root, 5, 5, []) is True


def test_consistency_old_zero(make_leaf_hashes):
    """old_size == 0: proof rỗng, verify True (new_root != empty)."""
    leaves = make_leaf_hashes(3)
    t = MerkleTree(leaves)
    assert t.consistency_proof(0, 3) == []
    assert MerkleTree.verify_consistency(crypto.sha256_digest(b""), t.root(3), 0, 3, []) is True


def test_consistency_invalid_size_order(make_leaf_hashes):
    """old_size > new_size → ValueError."""
    leaves = make_leaf_hashes(5)
    t = MerkleTree(leaves)
    with pytest.raises(ValueError):
        t.consistency_proof(5, 3)


# ── Verify OK ─────────────────────────────────────────────────────────────


def test_consistency_grow_by_one(make_leaf_hashes):
    """Mỗi bước append 1 leaf: consistency verify OK liên tục."""
    leaves = make_leaf_hashes(6)
    t = MerkleTree(leaves)
    for m in range(1, 6):
        old_root = t.root(m)
        new_root = t.root(m + 1)
        proof = t.consistency_proof(m, m + 1)
        assert MerkleTree.verify_consistency(old_root, new_root, m, m + 1, proof) is True


def test_consistency_power_of_two(make_leaf_hashes):
    """4 -> 8: verify OK."""
    leaves = make_leaf_hashes(8)
    t = MerkleTree(leaves)
    old_root = t.root(4)
    new_root = t.root(8)
    proof = t.consistency_proof(4, 8)
    assert MerkleTree.verify_consistency(old_root, new_root, 4, 8, proof) is True


def test_consistency_non_power_of_two(make_leaf_hashes):
    """3 -> 7: verify OK."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    old_root = t.root(3)
    new_root = t.root(7)
    proof = t.consistency_proof(3, 7)
    assert MerkleTree.verify_consistency(old_root, new_root, 3, 7, proof) is True


def test_consistency_verify_ok_many_pairs(make_leaf_hashes):
    """Verify OK cho nhiều cặp (m, n) với n=10."""
    leaves = make_leaf_hashes(10)
    t = MerkleTree(leaves)
    for m in range(1, 10):
        old_root = t.root(m)
        new_root = t.root(10)
        proof = t.consistency_proof(m, 10)
        assert MerkleTree.verify_consistency(old_root, new_root, m, 10, proof) is True


# ── RFC 6962 §2.1.3 known vectors ─────────────────────────────────────────


def test_consistency_known_vector_3_to_7(make_leaf_hashes):
    """RFC: PROOF(3, D[7]) = [c, d, g, l]. Kiểm proof đúng cấu trúc + verify OK."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    c = t._subtree_hash(2, 1)  # MTH(d2)
    d = t._subtree_hash(3, 1)  # MTH(d3)
    g = t._subtree_hash(0, 2)  # MTH(d0,d1)
    l = t._subtree_hash(4, 3)  # MTH(d4,d5,d6)
    expected = [c, d, g, l]
    proof = t.consistency_proof(3, 7)
    assert proof == expected, f"proof = {proof}, kỳ vọng [c, d, g, l]"
    old_root = t.root(3)
    new_root = t.root(7)
    assert MerkleTree.verify_consistency(old_root, new_root, 3, 7, proof) is True


def test_consistency_known_vector_4_to_7(make_leaf_hashes):
    """RFC: PROOF(4, D[7]) = [l]. m=4 là power of 2."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    l = t._subtree_hash(4, 3)
    assert _is_pow2(4)
    proof = t.consistency_proof(4, 7)
    assert proof == [l], f"proof = {proof}, kỳ vọng [l]"
    assert MerkleTree.verify_consistency(t.root(4), t.root(7), 4, 7, proof) is True


def test_consistency_known_vector_6_to_7(make_leaf_hashes):
    """RFC: PROOF(6, D[7]) = [i, j, k]."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    i = t._subtree_hash(4, 2)  # MTH(d4,d5)
    j = t._subtree_hash(6, 1)  # MTH(d6)
    k = t._subtree_hash(0, 4)  # MTH(d0..d3)
    proof = t.consistency_proof(6, 7)
    assert proof == [i, j, k], f"proof = {proof}, kỳ vọng [i, j, k]"
    assert MerkleTree.verify_consistency(t.root(6), t.root(7), 6, 7, proof) is True


# ── Tamper / failure ──────────────────────────────────────────────────────


def test_consistency_tampered_proof(make_leaf_hashes):
    """Sửa 1 hash trong proof → verify False."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    proof = t.consistency_proof(3, 7)
    proof_bad = list(proof)
    proof_bad[0] = crypto.sha256_digest(b"tampered")
    assert MerkleTree.verify_consistency(t.root(3), t.root(7), 3, 7, proof_bad) is False


def test_consistency_wrong_old_root(make_leaf_hashes):
    """old_root sai → verify False."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    proof = t.consistency_proof(3, 7)
    fake_old = crypto.sha256_digest(b"fake old")
    assert MerkleTree.verify_consistency(fake_old, t.root(7), 3, 7, proof) is False


def test_consistency_wrong_new_root(make_leaf_hashes):
    """new_root sai → verify False."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    proof = t.consistency_proof(3, 7)
    fake_new = crypto.sha256_digest(b"fake new")
    assert MerkleTree.verify_consistency(t.root(3), fake_new, 3, 7, proof) is False


def test_consistency_wrong_length(make_leaf_hashes):
    """Proof thiếu 1 hash → verify False."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    proof = t.consistency_proof(3, 7)
    assert MerkleTree.verify_consistency(t.root(3), t.root(7), 3, 7, proof[:-1]) is False


def test_consistency_detect_insertion_in_middle(make_leaf_hashes):
    """Nếu 'chèn' 1 entry vào GIỮA log (thay vì append cuối) → consistency FAIL.

    Mô phỏng tấn công: log cũ có m=5 entry, log mới cũng 5 entry nhưng entry ở
    giữa bị đổi. old_root (size 5) khác new_root (size 5) → verify consistency
    (5,5) phát hiện (vì old != new).
    """
    leaves = make_leaf_hashes(5)
    t_old = MerkleTree(leaves)
    # "Chèn/đổi" entry ở giữa: thay leaf[2]
    leaves_mid = list(leaves)
    leaves_mid[2] = crypto.sha256_digest(b"\x00leaf-INJECTED-2")
    t_mid = MerkleTree(leaves_mid)
    # Cùng size nhưng root khác → consistency(5,5) với old_root của t_old phải FAIL
    assert t_old.root(5) != t_mid.root(5)
    assert MerkleTree.verify_consistency(t_old.root(5), t_mid.root(5), 5, 5, []) is False
