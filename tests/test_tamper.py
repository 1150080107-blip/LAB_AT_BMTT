"""Test giả mạo / tamper — 9 tình huống (Giai đoạn 7, yêu cầu #5).

Mỗi test đại diện một kiểu tấn công và mong đợi verifier/phát hiện phát hiện
được (trả False hoặc raise). Đây là phần QUAN TRỌNG NHẤT cho môn ATBMMT.
"""
import base64
import json
from dataclasses import replace

import pytest

from provenance_log import crypto
from provenance_log.log import TransparencyLog, sign_checkpoint
from provenance_log.merkle import MerkleTree
from provenance_log.record import (
    ArtifactRecord,
    record_leaf_hash,
    sign_record,
    verify_record_signature,
)
from provenance_log.verifier import Verifier


def _trusted(log, size, priv, pub):
    """Verifier đã tin root tại size (qua checkpoint hợp lệ)."""
    cp = sign_checkpoint(size, log.root(size), priv, timestamp="2026-10-18T12:00:00Z")
    v = Verifier()
    assert v.add_trusted_checkpoint(cp, pub)
    return v


# 1. Sửa nội dung record (chữ ký sai) → verify_inclusion FAIL
def test_tamper_modify_record_content(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    v = _trusted(log, 5, priv, pub)
    entry = log.get_entry(2)
    proof = log.inclusion_proof(2)
    tampered = replace(entry.record, build_command="rm -rf /")
    assert v.verify_inclusion(
        tampered, 2, 5, proof, log.root(5), public_key=pub
    ) is False


# 2. Thay artifact_hash → leaf hash đổi + chữ ký sai → FAIL
def test_tamper_change_artifact_hash(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    v = _trusted(log, 5, priv, pub)
    entry = log.get_entry(1)
    proof = log.inclusion_proof(1)
    tampered = replace(entry.record, artifact_hash="sha256:" + "f" * 64)
    assert v.verify_inclusion(
        tampered, 1, 5, proof, log.root(5), public_key=pub
    ) is False


# 3. Ký lại record bằng private key khác → chữ ký không khớp pub_key → FAIL
def test_tamper_resign_with_different_key(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    priv_attacker, _ = crypto.generate_rsa_keypair()
    log = make_log(5, priv)
    v = _trusted(log, 5, priv, pub)
    entry = log.get_entry(2)
    proof = log.inclusion_proof(2)
    # Ký lại record (đã xoá chữ ký) bằng key attacker
    resigned = sign_record(
        replace(entry.record, signature=""), priv_attacker, "rsa-pss-sha256"
    )
    assert verify_record_signature(resigned, pub) is False  # chữ ký sai
    assert v.verify_inclusion(
        resigned, 2, 5, proof, log.root(5), public_key=pub
    ) is False


# 4. Hoán đổi 2 entry → root đổi → consistency FAIL
def test_tamper_swap_two_entries(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(6, priv)
    old_root = log.root(6)
    swapped = list(log.leaf_hashes)
    swapped[2], swapped[4] = swapped[4], swapped[2]
    swapped_root = MerkleTree(swapped).root()
    assert swapped_root != old_root
    # Consistency(6,6) giữa 2 root khác nhau → False
    assert MerkleTree.verify_consistency(old_root, swapped_root, 6, 6, []) is False


# 5. Chèn entry vào giữa log (không cuối) → consistency FAIL
def test_tamper_insert_entry_in_middle(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(6, priv)
    old_root_6 = log.root(6)
    injected = crypto.sha256_digest(b"\x00injected-leaf-3")
    leaves_with_insert = log.leaf_hashes[:3] + [injected] + log.leaf_hashes[3:]
    fake_tree = MerkleTree(leaves_with_insert)
    new_root_7 = fake_tree.root()
    # Proof "genuine" cho cây giả (6→7), nhưng old_root thật (size 6) khác → FAIL
    fake_proof = fake_tree.consistency_proof(6, 7)
    assert MerkleTree.verify_consistency(old_root_6, new_root_7, 6, 7, fake_proof) is False


# 6. Sửa root trong checkpoint → chữ ký checkpoint sai → không trust → FAIL
def test_tamper_modify_stored_root(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    cp = sign_checkpoint(5, log.root(5), priv, timestamp="2026-10-18T12:00:00Z")
    tampered_cp = replace(cp, root=bytes(32))  # sửa root, không re-sign
    v = Verifier()
    assert v.add_trusted_checkpoint(tampered_cp, pub) is False  # chữ ký sai
    # Root thật chưa được trust → verify_inclusion False
    entry = log.get_entry(2)
    proof = log.inclusion_proof(2)
    assert v.verify_inclusion(
        entry.record, 2, 5, proof, log.root(5), public_key=pub
    ) is False


# 7. Sửa 1 sibling trong inclusion proof → FAIL
def test_tamper_modify_inclusion_proof_sibling(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(7, priv)
    v = _trusted(log, 7, priv, pub)
    entry = log.get_entry(3)
    proof = log.inclusion_proof(3)
    bad = list(proof)
    bad[1] = crypto.sha256_digest(b"tampered-sibling")
    assert v.verify_inclusion(
        entry.record, 3, 7, bad, log.root(7), public_key=pub
    ) is False


# 8. Consistency proof sai size → FAIL
def test_tamper_consistency_wrong_size(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    # Proof sinh cho (3,10) nhưng verify với old_size=4 (sai) → False
    proof_for_3 = log.consistency_proof(3, 10)
    assert MerkleTree.verify_consistency(
        log.root(4), log.root(10), 4, 10, proof_for_3
    ) is False
    # old_size > new_size → False
    assert MerkleTree.verify_consistency(
        log.root(10), log.root(5), 10, 5, []
    ) is False


# 9. Forgery: root giả + proof giả (khớp root giả) → verifier chặn vì root không trust
def test_forgery_fake_root_and_proof(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    real_log = make_log(5, priv)
    v = _trusted(real_log, 5, priv, pub)  # chỉ tin root thật
    # Attacker tạo cây giả (đổi 1 leaf ở index 0), build proof cho index 2
    fake_leaves = list(real_log.leaf_hashes)
    fake_leaves[0] = crypto.sha256_digest(b"\x00fake-leaf-0")
    fake_tree = MerkleTree(fake_leaves)
    fake_root = fake_tree.root()
    fake_proof = fake_tree.inclusion_proof(2, 5)
    # Merkle proof hợp lệ với fake_root (leaf index 2 không đổi)
    assert MerkleTree.verify_inclusion(
        real_log.leaf_hashes[2], 2, 5, fake_proof, fake_root
    ) is True
    # Nhưng fake_root KHÔNG trong trust anchor → verifier chặn
    entry = real_log.get_entry(2)
    assert v.verify_inclusion(
        entry.record, 2, 5, fake_proof, fake_root, public_key=pub
    ) is False
    assert v.is_trusted_root(fake_root) is False
