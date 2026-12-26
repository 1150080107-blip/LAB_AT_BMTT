"""verifier.py — Facade kiểm tra chữ ký + inclusion + consistency + trust anchor.

Giai đoạn 7: ĐÃ TRIỂN KHAI.

Verifier gom các kiểm tra riêng lẻ thành API duy nhất. **Trust anchor** là
chìa khoá chống giả mạo: verify Merkle proof chỉ chứng minh "leaf thuộc root",
nên root phải đối chiếu với checkpoint đã xác thực chữ ký (monitor). Kẻ tấn
giả tạo "root giả + proof giả khớp root giả" sẽ bị chặn vì root giả không có
trong trust anchor.
"""
from __future__ import annotations

from .log import Checkpoint, verify_checkpoint
from .merkle import MerkleTree
from .record import ArtifactRecord, record_leaf_hash, verify_record_signature


class Verifier:
    """Kiểm tra record + Merkle proof đối với trust anchor."""

    def __init__(self, trusted_roots: list[bytes] | None = None) -> None:
        self._trusted_roots: list[bytes] = [bytes(r) for r in (trusted_roots or [])]

    # ── Trust anchor ────────────────────────────────────────────────────────
    def add_trusted_root(self, root: bytes) -> None:
        self._trusted_roots.append(bytes(root))

    def is_trusted_root(self, root: bytes) -> bool:
        return bytes(root) in self._trusted_roots

    def add_trusted_checkpoint(
        self, checkpoint: Checkpoint, monitor_pub_key
    ) -> bool:
        """Verify chữ ký checkpoint; nếu OK thêm root vào trust anchor.

        Trả True nếu checkpoint hợp lệ và root đã thêm, False nếu chữ ký sai.
        """
        if verify_checkpoint(checkpoint, monitor_pub_key):
            self._trusted_roots.append(bytes(checkpoint.root))
            return True
        return False

    # ── Kiểm tra record ─────────────────────────────────────────────────────
    def verify_record(self, record: ArtifactRecord, public_key) -> bool:
        """Kiểm chữ ký record. Trả True nếu hợp lệ."""
        return verify_record_signature(record, public_key)

    # ── Inclusion ───────────────────────────────────────────────────────────
    def verify_inclusion(
        self,
        record: ArtifactRecord,
        index: int,
        tree_size: int,
        proof: list[bytes],
        root: bytes,
        public_key=None,
    ) -> bool:
        """Kiểm tra đầy đủ (nếu ``public_key`` cho):
            1. chữ ký record (nếu có public_key),
            2. leaf hash của record + inclusion proof → root,
            3. root ∈ trust anchor.

        Trả True chỉ khi TẤT CẢ các bước pass.
        """
        if public_key is not None:
            if not verify_record_signature(record, public_key):
                return False
        leaf_hash = record_leaf_hash(record)
        if not MerkleTree.verify_inclusion(leaf_hash, index, tree_size, proof, root):
            return False
        return self.is_trusted_root(root)

    # ── Consistency ────────────────────────────────────────────────────────
    def verify_consistency(
        self,
        old_root: bytes,
        new_root: bytes,
        old_size: int,
        new_size: int,
        proof: list[bytes],
        require_new_trusted: bool = False,
    ) -> bool:
        """Kiểm consistency proof. Nếu ``require_new_trusted``, cũng yêu cầu
        new_root ∈ trust anchor."""
        if not MerkleTree.verify_consistency(
            old_root, new_root, old_size, new_size, proof
        ):
            return False
        if require_new_trusted and not self.is_trusted_root(new_root):
            return False
        return True
