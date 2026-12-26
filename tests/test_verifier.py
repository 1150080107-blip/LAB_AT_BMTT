"""Test cho verifier.py — Verifier facade + trust anchor (Giai đoạn 7)."""
import base64
from dataclasses import replace

import pytest

from provenance_log import crypto
from provenance_log.log import sign_checkpoint
from provenance_log.merkle import MerkleTree
from provenance_log.record import ArtifactRecord, sign_record, verify_record_signature
from provenance_log.verifier import Verifier


def _one(priv):
    return sign_record(
        ArtifactRecord("a", "h", "b", "s", "c", "t"), priv, "rsa-pss-sha256"
    )


# ── Record ────────────────────────────────────────────────────────────────


def test_verify_record_ok(rsa_keypair):
    priv, pub = rsa_keypair
    assert Verifier().verify_record(_one(priv), pub) is True


def test_verify_record_bad_signature(rsa_keypair):
    priv, pub = rsa_keypair
    r = _one(priv)
    bad = bytearray(base64.b64decode(r.signature))
    bad[0] ^= 0xFF
    tampered = replace(r, signature=base64.b64encode(bytes(bad)).decode())
    assert Verifier().verify_record(tampered, pub) is False


# ── Trust anchor ──────────────────────────────────────────────────────────


def test_add_and_check_trusted_root():
    v = Verifier()
    root = b"\x01" * 32
    v.add_trusted_root(root)
    assert v.is_trusted_root(root) is True
    assert v.is_trusted_root(b"\x02" * 32) is False


def test_add_trusted_checkpoint_ok(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    cp = sign_checkpoint(5, log.root(5), priv, timestamp="2026-10-18T12:00:00Z")
    v = Verifier()
    assert v.add_trusted_checkpoint(cp, pub) is True
    assert v.is_trusted_root(log.root(5)) is True


def test_add_trusted_checkpoint_bad_sig(rsa_keypair, make_log):
    """Checkpoint ký sai key → không add trust."""
    priv, _ = rsa_keypair
    _, pub_other = crypto.generate_rsa_keypair()
    log = make_log(3, priv)
    cp = sign_checkpoint(3, log.root(3), priv, timestamp="2026-10-18T12:00:00Z")
    v = Verifier()
    assert v.add_trusted_checkpoint(cp, pub_other) is False
    assert v.is_trusted_root(log.root(3)) is False


# ── Inclusion ─────────────────────────────────────────────────────────────


def test_verify_inclusion_ok(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(7, priv)
    v = Verifier()
    v.add_trusted_root(log.root(7))
    entry = log.get_entry(3)
    proof = log.inclusion_proof(3)
    assert v.verify_inclusion(
        entry.record, 3, 7, proof, log.root(7), public_key=pub
    ) is True


def test_verify_inclusion_untrusted_root(rsa_keypair, make_log):
    """Root KHÔNG trong trust anchor → False (chống root giả)."""
    priv, pub = rsa_keypair
    log = make_log(7, priv)
    v = Verifier()  # rỗng trust
    entry = log.get_entry(3)
    proof = log.inclusion_proof(3)
    assert v.verify_inclusion(
        entry.record, 3, 7, proof, log.root(7), public_key=pub
    ) is False


def test_verify_inclusion_bad_proof(rsa_keypair, make_log):
    priv, pub = rsa_keypair
    log = make_log(7, priv)
    v = Verifier()
    v.add_trusted_root(log.root(7))
    entry = log.get_entry(3)
    proof = log.inclusion_proof(3)
    bad = list(proof)
    bad[0] = b"\x00" * 32
    assert v.verify_inclusion(
        entry.record, 3, 7, bad, log.root(7), public_key=pub
    ) is False


def test_verify_inclusion_bad_signature(rsa_keypair, make_log):
    """Record bị sửa → chữ ký sai → verify_inclusion False."""
    priv, pub = rsa_keypair
    log = make_log(7, priv)
    v = Verifier()
    v.add_trusted_root(log.root(7))
    entry = log.get_entry(3)
    proof = log.inclusion_proof(3)
    tampered = replace(entry.record, builder="attacker")
    assert v.verify_inclusion(
        tampered, 3, 7, proof, log.root(7), public_key=pub
    ) is False


# ── Consistency ───────────────────────────────────────────────────────────


def test_verify_consistency_ok(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    v = Verifier()
    for m in range(1, 10):
        proof = log.consistency_proof(m)
        assert v.verify_consistency(
            log.root(m), log.root(10), m, 10, proof
        ) is True


def test_verify_consistency_bad_proof(rsa_keypair, make_log):
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    v = Verifier()
    proof = log.consistency_proof(3)
    bad = list(proof)
    bad[0] = b"\x00" * 32
    assert v.verify_consistency(log.root(3), log.root(10), 3, 10, bad) is False


def test_verify_consistency_require_new_trusted(rsa_keypair, make_log):
    """require_new_trusted=True + new_root chưa trust → False."""
    priv, _ = rsa_keypair
    log = make_log(10, priv)
    v = Verifier()
    proof = log.consistency_proof(5, 10)
    # new_root chưa trong trust anchor → require_new_trusted chặn
    assert v.verify_consistency(
        log.root(5), log.root(10), 5, 10, proof, require_new_trusted=True
    ) is False
    # Sau khi trust new_root → OK
    v.add_trusted_root(log.root(10))
    assert v.verify_consistency(
        log.root(5), log.root(10), 5, 10, proof, require_new_trusted=True
    ) is True


# ── End-to-end flow ────────────────────────────────────────────────────────


def test_full_flow_append_verify(rsa_keypair, make_log):
    """End-to-end: append → checkpoint (trust) → inclusion → consistency."""
    priv, pub = rsa_keypair
    log = make_log(5, priv)
    # Monitor checkpoint ở size 3
    cp3 = sign_checkpoint(3, log.root(3), priv, timestamp="2026-10-18T12:00:00Z")
    v = Verifier()
    assert v.add_trusted_checkpoint(cp3, pub) is True
    # Inclusion: entry 2 tại size 3 (trusted)
    entry = log.get_entry(2)
    proof = log.inclusion_proof(2, 3)
    assert v.verify_inclusion(
        entry.record, 2, 3, proof, log.root(3), public_key=pub
    ) is True
    # Consistency 3 → 5
    proof_c = log.consistency_proof(3, 5)
    assert v.verify_consistency(log.root(3), log.root(5), 3, 5, proof_c) is True
