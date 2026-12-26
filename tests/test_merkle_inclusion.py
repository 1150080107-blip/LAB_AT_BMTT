"""Test cho MerkleTree — build, root, inclusion proof (Giai đoạn 3, RFC 6962 §2.1.1)."""
import pytest

from provenance_log import crypto
from provenance_log.merkle import (
    LEAF_PREFIX,
    NODE_PREFIX,
    MerkleTree,
    _empty_root,
    _largest_pow2_lt,
    _is_pow2,
)


# ── Helper constants ──────────────────────────────────────────────────────


def test_pow2_helpers():
    assert _largest_pow2_lt(2) == 1
    assert _largest_pow2_lt(3) == 2
    assert _largest_pow2_lt(4) == 2
    assert _largest_pow2_lt(5) == 4
    assert _largest_pow2_lt(7) == 4
    assert _largest_pow2_lt(8) == 4
    assert _is_pow2(1) and _is_pow2(2) and _is_pow2(8)
    assert not _is_pow2(3) and not _is_pow2(0)


def test_prefixes_distinct():
    """Domain separation: 0x00 (leaf) != 0x01 (node)."""
    assert LEAF_PREFIX == b"\x00"
    assert NODE_PREFIX == b"\x01"
    assert LEAF_PREFIX != NODE_PREFIX


# ── Build / root ──────────────────────────────────────────────────────────


def test_empty_tree_root(make_leaf_hashes):
    """Cây rỗng: root = SHA256(b"") (RFC 6962)."""
    t = MerkleTree(make_leaf_hashes(0))
    assert t.root() == _empty_root()
    assert t.root() == crypto.sha256_digest(b"")


def test_single_leaf_root(make_leaf_hashes):
    """1 leaf: root = leaf hash (đã prefix 0x00 bên ngoài, không băm lại)."""
    leaves = make_leaf_hashes(1)
    t = MerkleTree(leaves)
    assert t.root() == leaves[0]


def test_root_stable(make_leaf_hashes):
    """Cùng leaves → cùng root."""
    leaves = make_leaf_hashes(5)
    assert MerkleTree(leaves).root() == MerkleTree(leaves).root()


def test_root_changes_on_leaf_edit(make_leaf_hashes):
    """Sửa 1 leaf → root đổi (tính toàn vẹn)."""
    leaves = make_leaf_hashes(4)
    t1 = MerkleTree(leaves).root()
    leaves2 = list(leaves)
    leaves2[2] = crypto.sha256_digest(b"\x00leaf-TAMPERED-2")
    t2 = MerkleTree(leaves2).root()
    assert t1 != t2


def test_root_two_leaves_manual(make_leaf_hashes):
    """2 leaves: root = SHA256(0x01 || L0 || L1) — kiểm prefix 0x01 được dùng."""
    leaves = make_leaf_hashes(2)
    expected = crypto.sha256_digest(NODE_PREFIX + leaves[0] + leaves[1])
    assert MerkleTree(leaves).root() == expected


def test_root_at_partial_size(make_leaf_hashes):
    """root(size=k) == root của cây chỉ k leaf đầu."""
    leaves = make_leaf_hashes(6)
    t = MerkleTree(leaves)
    assert t.root(3) == MerkleTree(leaves[:3]).root()
    assert t.root(1) == leaves[0]


def test_build_rejects_bad_leaf_length():
    """Leaf không 32 bytes → ValueError."""
    with pytest.raises(ValueError):
        MerkleTree([b"\x00short"])


# ── Inclusion proof ──────────────────────────────────────────────────────


def test_inclusion_proof_single_leaf(make_leaf_hashes):
    """Cây 1 leaf: proof rỗng, leaf hash == root."""
    leaves = make_leaf_hashes(1)
    t = MerkleTree(leaves)
    assert t.inclusion_proof(0, 1) == []
    assert MerkleTree.verify_inclusion(leaves[0], 0, 1, [], t.root()) is True


def test_inclusion_proof_power_of_two(make_leaf_hashes):
    """4 leaves: proof verify OK cho mọi leaf."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    for i in range(4):
        proof = t.inclusion_proof(i, 4)
        assert MerkleTree.verify_inclusion(leaves[i], i, 4, proof, t.root()) is True


def test_inclusion_proof_non_power_of_two_rfc(make_leaf_hashes):
    """7 leaves — khớp RFC 6962 §2.1.3: audit path cho d3 = [c, g, l]."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    # Tính c, g, l theo RFC
    c = t._subtree_hash(2, 1)   # MTH(d2) = leaf hash của leaf 2
    g = t._subtree_hash(0, 2)   # MTH(d0,d1)
    l = t._subtree_hash(4, 3)   # MTH(d4,d5,d6)
    proof_d3 = t.inclusion_proof(3, 7)
    assert proof_d3 == [c, g, l], f"proof d3 = {proof_d3}, kỳ vọng [c, g, l]"
    # Verify
    assert MerkleTree.verify_inclusion(leaves[3], 3, 7, proof_d3, t.root()) is True


def test_inclusion_proof_verify_ok_all_sizes(make_leaf_hashes):
    """Verify OK cho mọi leaf ở nhiều kích thước cây (2,3,5,7,8,10)."""
    for n in (2, 3, 5, 7, 8, 10):
        leaves = make_leaf_hashes(n)
        t = MerkleTree(leaves)
        root = t.root()
        for i in range(n):
            proof = t.inclusion_proof(i, n)
            assert MerkleTree.verify_inclusion(leaves[i], i, n, proof, root) is True


def test_inclusion_proof_wrong_index(make_leaf_hashes):
    """Dùng proof cho index khác → verify False."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    proof = t.inclusion_proof(0, 4)
    assert MerkleTree.verify_inclusion(leaves[1], 0, 4, proof, t.root()) is False


def test_inclusion_proof_tampered_sibling(make_leaf_hashes):
    """Sửa 1 sibling hash trong proof → verify False."""
    leaves = make_leaf_hashes(7)
    t = MerkleTree(leaves)
    proof = t.inclusion_proof(3, 7)
    proof_bad = list(proof)
    proof_bad[1] = crypto.sha256_digest(b"tampered")
    assert MerkleTree.verify_inclusion(leaves[3], 3, 7, proof_bad, t.root()) is False


def test_inclusion_proof_wrong_root(make_leaf_hashes):
    """Root sai → verify False."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    proof = t.inclusion_proof(0, 4)
    fake_root = crypto.sha256_digest(b"fake root")
    assert MerkleTree.verify_inclusion(leaves[0], 0, 4, proof, fake_root) is False


def test_inclusion_proof_wrong_leaf(make_leaf_hashes):
    """Leaf hash sai (không khớp) → verify False."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    proof = t.inclusion_proof(0, 4)
    wrong_leaf = crypto.sha256_digest(b"not in tree")
    assert MerkleTree.verify_inclusion(wrong_leaf, 0, 4, proof, t.root()) is False


def test_inclusion_proof_wrong_length(make_leaf_hashes):
    """Proof sai số phần tử → verify False."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    proof = t.inclusion_proof(0, 4)
    assert MerkleTree.verify_inclusion(leaves[0], 0, 4, proof[:-1], t.root()) is False


def test_inclusion_proof_invalid_index_raises(make_leaf_hashes):
    """index ngoài [0, tree_size) → ValueError."""
    leaves = make_leaf_hashes(4)
    t = MerkleTree(leaves)
    with pytest.raises(ValueError):
        t.inclusion_proof(4, 4)
    with pytest.raises(ValueError):
        t.inclusion_proof(-1, 4)
