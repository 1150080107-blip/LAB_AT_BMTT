"""record.py — Mô hình dữ liệu 1 bản ghi artifact + ký/xác minh bản ghi.

Giai đoạn 2: ĐÃ TRIỂN KHAI.

Mỗi bản ghi mô tả metadata của một build artifact. Bản ghi được tuần tự hoá
theo dạng **canonical** (JSON, sort_keys, không khoảng trắng) trước khi ký và
trước khi băm — rất quan trọng vì nếu thứ tự field thay đổi, hash sẽ khác, làm
hỏng tính xác minh.

Quy ước băm leaf (theo RFC 6962, có domain separation):

    leaf_hash = SHA256(b'\\x00' || canonical_bytes(record_without_signature))

Byte ``0x00`` cho leaf, ``0x01`` cho internal node (xem ``merkle.py``).
Hai prefix khác nhau chống tấn công *second preimage* giữa leaf và internal
node. **Lưu ý**: ``merkle.py`` NHẬN leaf hash đã có prefix 0x00 (do hàm này
tính), nên ``merkle`` KHÔNG băm lại leaf với 0x00 (chỉ dùng 0x01 cho node).
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, replace

from .crypto import sha256_digest

# Thứ tự field CANONICAL — set cố định (KHÔNG gồm `signature`).
# sort_keys=True trong json.dumps đảm bảo thứ tự output ổn định bất kể thứ tự
# tạo dict, nên set này chủ yếu để kiểm soát field nào được đưa vào.
RECORD_FIELDS = (
    "artifact_id",
    "artifact_hash",
    "builder",
    "source_commit",
    "build_command",
    "timestamp",
    "signature_alg",
)

# Prefix leaf (RFC 6962). PHẢI khớp với merkle.LEAF_PREFIX.
LEAF_PREFIX = b"\x00"

# Các thuật toán chữ ký hỗ trợ.
SUPPORTED_ALGORITHMS = ("rsa-pss-sha256", "ed25519")


@dataclass
class ArtifactRecord:
    """Một bản ghi artifact trong transparency log.

    Attributes (thứ tự cố định — dùng cho canonical serialize):
        artifact_id   : tên + phiên bản (vd. ``"myapp-1.2.3"``).
        artifact_hash : ``"sha256:<64 hex>"`` — SHA-256 của FILE artifact thật.
        builder       : ai/cái gì build (vd. ``"ci@team-a"``).
        source_commit : commit source (vd. ``"git:<40 hex>"``).
        build_command : lệnh build (đơn giản hoá, vd. ``"make release"``).
        timestamp     : ISO 8601 UTC (vd. ``"2026-10-18T12:00:00Z"``).
        signature_alg : ``"rsa-pss-sha256"`` (baseline) hoặc ``"ed25519"``.
        signature     : chữ ký base64 qua các field trên. Rỗng nếu chưa ký.
    """

    artifact_id: str
    artifact_hash: str
    builder: str
    source_commit: str
    build_command: str
    timestamp: str
    signature_alg: str = ""
    signature: str = ""  # base64, rỗng nếu chưa ký


def _canonical_dict(record: ArtifactRecord) -> dict:
    """Dict chỉ gồm các field trong RECORD_FIELDS (KHÔNG gồm signature)."""
    return {f: getattr(record, f) for f in RECORD_FIELDS}


def canonical_serialize(record: ArtifactRecord) -> bytes:
    """Tuần tự hoá canonical: JSON, sort_keys, separators=(',',':').

    Output bytes UTF-8, ổn định: cùng record → cùng bytes, bất kể thứ tự tạo.
    KHÔNG gồm field ``signature`` (để ký/verify không tự tham chiếu).
    """
    return json.dumps(
        _canonical_dict(record), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def record_leaf_hash(record: ArtifactRecord) -> bytes:
    """Leaf hash = ``SHA256(0x00 || canonical_bytes(record))``. Trả 32 bytes.

    Dùng prefix 0x00 (RFC 6962 leaf). ``canonical_serialize`` đã loại trừ
    ``signature``, nên leaf hash không phụ thuộc chữ ký.
    """
    return sha256_digest(LEAF_PREFIX + canonical_serialize(record))


def sign_record(
    record: ArtifactRecord,
    private_key,
    algorithm: str = "rsa-pss-sha256",
) -> ArtifactRecord:
    """Ký bản ghi (trừ ``signature``), trả về BẢN MỚI có chữ ký base64.

    KHÔNG mutate bản ghi gốc. ``algorithm``:
        - ``"rsa-pss-sha256"`` (baseline)
        - ``"ed25519"`` (biến thể)
    Ném ``ValueError`` nếu thuật toán không hỗ trợ.
    """
    from . import crypto

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"algorithm không hỗ trợ: {algorithm!r}. Hỗ trợ: {SUPPORTED_ALGORITHMS}"
        )
    # Set algorithm + clear signature TRƯỚC khi serialize (thuộc nội dung ký).
    to_sign = replace(record, signature_alg=algorithm, signature="")
    canon = canonical_serialize(to_sign)
    if algorithm == "rsa-pss-sha256":
        sig_bytes = crypto.sign_rsa_pss(private_key, canon)
    else:  # ed25519
        sig_bytes = crypto.sign_ed25519(private_key, canon)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    return replace(to_sign, signature=sig_b64)


def verify_record_signature(record: ArtifactRecord, public_key) -> bool:
    """Xác minh chữ ký của bản ghi. Trả về True nếu hợp lệ, False nếu sai.

    Trả False nếu: chưa ký, thuật toán không hỗ trợ, base64 sai, chữ ký sai.
    """
    from . import crypto

    if not record.signature or not record.signature_alg:
        return False
    if record.signature_alg not in SUPPORTED_ALGORITHMS:
        return False
    try:
        sig_bytes = base64.b64decode(record.signature)
    except (ValueError, Exception):  # noqa: BLE001 — base64 sai
        return False
    to_verify = replace(record, signature="")
    canon = canonical_serialize(to_verify)
    if record.signature_alg == "rsa-pss-sha256":
        return crypto.verify_rsa_pss(public_key, canon, sig_bytes)
    # ed25519
    return crypto.verify_ed25519(public_key, canon, sig_bytes)
