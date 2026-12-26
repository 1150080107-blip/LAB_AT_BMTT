"""Test cho record.py — ArtifactRecord + canonical serialize + ký/verify (GĐ2)."""
import base64

import pytest

from provenance_log import crypto, record
from provenance_log.record import (
    ArtifactRecord,
    RECORD_FIELDS,
    canonical_serialize,
    record_leaf_hash,
    sign_record,
    verify_record_signature,
)


# ── Dataclass + canonical serialize ───────────────────────────────────────


def test_record_dataclass_fields():
    """Dataclass có đủ 8 field, RECORD_FIELDS có 7 field (không gồm signature)."""
    r = ArtifactRecord(
        artifact_id="a", artifact_hash="h", builder="b",
        source_commit="s", build_command="c", timestamp="t",
    )
    assert hasattr(r, "signature")
    assert hasattr(r, "signature_alg")
    assert "signature" not in RECORD_FIELDS
    assert "signature_alg" in RECORD_FIELDS


def test_canonical_serialize_stable(sample_record):
    """Serialize 2 lần → cùng bytes."""
    b1 = canonical_serialize(sample_record)
    b2 = canonical_serialize(sample_record)
    assert b1 == b2
    assert isinstance(b1, bytes)


def test_canonical_serialize_order_matters(sample_record):
    """Dù tạo dict thứ tự khác, sort_keys cho ra cùng bytes."""
    import json

    # Tạo dict theo thứ tự NGƯỢC lại RECORD_FIELDS và so sánh.
    d_reverse = {f: getattr(sample_record, f) for f in reversed(RECORD_FIELDS)}
    manual = json.dumps(d_reverse, sort_keys=True, separators=(",", ":")).encode()
    assert canonical_serialize(sample_record) == manual


def test_canonical_exclude_signature(sample_record, rsa_keypair):
    """Serialize KHÔNG chứa field signature (chữ ký không tự tham chiếu)."""
    import json

    priv, _ = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    canon = canonical_serialize(signed)
    parsed = json.loads(canon)
    assert "signature" not in parsed  # field signature bị loại khỏi canonical
    # Nhưng signature_alg CÓ mặt (thuộc nội dung ký).
    assert "signature_alg" in parsed
    assert parsed["signature_alg"] == "rsa-pss-sha256"


# ── Leaf hash ─────────────────────────────────────────────────────────────


def test_leaf_hash_32_bytes(sample_record):
    assert len(record_leaf_hash(sample_record)) == 32


def test_leaf_hash_changes_on_field_edit(sample_record):
    """Sửa 1 field bất kỳ → leaf hash đổi."""
    h0 = record_leaf_hash(sample_record)
    for field in ("artifact_id", "artifact_hash", "builder", "source_commit",
                  "build_command", "timestamp"):
        from dataclasses import replace
        modified = replace(sample_record, **{field: getattr(sample_record, field) + "x"})
        assert record_leaf_hash(modified) != h0, f"field {field} không đổi hash"


def test_leaf_hash_ignores_signature(sample_record, rsa_keypair):
    """Leaf hash KHÔNG phụ thuộc field signature (chữ ký không tham gia băm)."""
    from dataclasses import replace
    priv, _ = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    # Thay signature bằng giá trị khác → leaf hash vẫn như bản chưa ký (cùng fields)
    tampered_sig = replace(signed, signature="ZmFrZQ==")
    assert record_leaf_hash(signed) == record_leaf_hash(tampered_sig)
    # Và == leaf hash của bản gốc (vì signature_alg set khi ký... KHÁC sample_record alg="")
    # record_leaf_hash(signed) khác sample_record vì signature_alg đổi "" -> "rsa-pss-sha256"
    assert record_leaf_hash(signed) != record_leaf_hash(sample_record)


# ── Ký / verify ───────────────────────────────────────────────────────────


def test_sign_record_rsa_then_verify_ok(sample_record, rsa_keypair):
    priv, pub = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    assert signed.signature != ""
    assert signed.signature_alg == "rsa-pss-sha256"
    assert verify_record_signature(signed, pub) is True
    # Bản gốc KHÔNG bị mutate
    assert sample_record.signature == ""


def test_sign_record_ed25519_then_verify(sample_record, ed25519_keypair):
    priv, pub = ed25519_keypair
    signed = sign_record(sample_record, priv, "ed25519")
    assert signed.signature_alg == "ed25519"
    assert verify_record_signature(signed, pub) is True


def test_verify_record_wrong_key(sample_record, rsa_keypair):
    """Verify bằng public key khác (không khớp private) → False."""
    priv, _ = rsa_keypair
    _, pub_other = crypto.generate_rsa_keypair()
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    assert verify_record_signature(signed, pub_other) is False


def test_verify_record_tampered_field(sample_record, rsa_keypair):
    """Sửa 1 field sau khi ký → verify False."""
    from dataclasses import replace
    priv, pub = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    tampered = replace(signed, builder="ci@attacker")
    assert verify_record_signature(tampered, pub) is False


def test_verify_record_tampered_signature(sample_record, rsa_keypair):
    """Sửa chữ ký → verify False."""
    from dataclasses import replace
    import base64 as b64
    priv, pub = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    sig_bytes = bytearray(b64.b64decode(signed.signature))
    sig_bytes[0] ^= 0xFF
    tampered = replace(signed, signature=b64.b64encode(bytes(sig_bytes)).decode())
    assert verify_record_signature(tampered, pub) is False


def test_unsigned_record_verify_false(sample_record, rsa_keypair):
    """Record chưa ký → verify False."""
    _, pub = rsa_keypair
    assert verify_record_signature(sample_record, pub) is False


def test_verify_record_wrong_algorithm(sample_record, rsa_keypair):
    """signature_alg không hỗ trợ → verify False."""
    from dataclasses import replace
    priv, pub = rsa_keypair
    signed = sign_record(sample_record, priv, "rsa-pss-sha256")
    bad = replace(signed, signature_alg="unknown-alg")
    assert verify_record_signature(bad, pub) is False


def test_sign_record_unsupported_algorithm(sample_record, rsa_keypair):
    """algorithm không hỗ trợ → ValueError."""
    priv, _ = rsa_keypair
    with pytest.raises(ValueError):
        sign_record(sample_record, priv, "unknown-alg")
