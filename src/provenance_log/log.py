"""log.py — Append-only transparency log + signed checkpoint.

Giai đoạn 5: ĐÃ TRIỂN KHAI.

Log chỉ cho phép ``append`` (thêm) — KHÔNG sửa, KHÔNG xoá. Mỗi append tính
lại Merkle root và lưu root cho mọi tree_size (để truy vấn root lịch sử O(1)
và sinh consistency proof).

Hiệu suất: dùng cấu trúc "forest" (Merkle mountain range kiểu RFC 6962) để
append O(log n) thay vì rebuild O(n). Root tính từ forest KHỚP với
``MerkleTree(leaf_hashes).root()`` (có test kiểm chứng).

Signed checkpoint (trust anchor): hàm ``sign_checkpoint`` tạo Checkpoint =
(tree_size, root, timestamp, chữ ký monitor). Verifier dùng ``verify_checkpoint``
để xác thực chữ ký rồi mới tin root (chống "root giả + proof giả").
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from .crypto import (
    sha256_digest,
    sign_rsa_pss,
    sign_ed25519,
    verify_rsa_pss,
    verify_ed25519,
)
from .merkle import MerkleTree, NODE_PREFIX
from .record import ArtifactRecord, record_leaf_hash

_EMPTY_ROOT = sha256_digest(b"")


@dataclass
class LogEntry:
    """Một entry trong log: record + metadata vị trí."""

    index: int       # vị trí leaf (0-based)
    tree_size: int   # kích thước cây sau append (= index + 1)
    record: ArtifactRecord
    leaf_hash: bytes  # = record_leaf_hash(record), 32 bytes


@dataclass
class Checkpoint:
    """Signed Tree Head: root tại tree_size + chữ ký của monitor/log.

    Đây là "trust anchor": verifier chỉ tin root có trong các checkpoint đã
    xác thực chữ ký.
    """

    tree_size: int
    root: bytes
    timestamp: str        # ISO 8601 UTC, vd. "2026-10-18T12:00:00Z"
    signature_alg: str = ""
    signature: str = ""   # base64; rỗng nếu chưa ký


def checkpoint_message(checkpoint: Checkpoint) -> bytes:
    """Canonical bytes để ký/verify checkpoint: ``tree_size\\nroot_hex\\ntimestamp``."""
    return (
        f"{checkpoint.tree_size}\n{checkpoint.root.hex()}\n{checkpoint.timestamp}"
    ).encode("utf-8")


def sign_checkpoint(
    tree_size: int,
    root: bytes,
    monitor_priv_key,
    algorithm: str = "rsa-pss-sha256",
    timestamp: Optional[str] = None,
) -> Checkpoint:
    """Tạo Checkpoint đã ký. ``algorithm``: ``"rsa-pss-sha256"`` hoặc ``"ed25519"``."""
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if algorithm not in ("rsa-pss-sha256", "ed25519"):
        raise ValueError(f"algorithm không hỗ trợ: {algorithm!r}")
    cp = Checkpoint(
        tree_size=tree_size, root=root, timestamp=timestamp,
        signature_alg=algorithm, signature="",
    )
    msg = checkpoint_message(cp)
    if algorithm == "rsa-pss-sha256":
        sig = sign_rsa_pss(monitor_priv_key, msg)
    else:
        sig = sign_ed25519(monitor_priv_key, msg)
    cp.signature = base64.b64encode(sig).decode("ascii")
    return cp


def verify_checkpoint(checkpoint: Checkpoint, monitor_pub_key) -> bool:
    """Xác minh chữ ký checkpoint. Trả True nếu hợp lệ."""
    if not checkpoint.signature or not checkpoint.signature_alg:
        return False
    if checkpoint.signature_alg not in ("rsa-pss-sha256", "ed25519"):
        return False
    try:
        sig = base64.b64decode(checkpoint.signature)
    except Exception:  # noqa: BLE001
        return False
    msg = checkpoint_message(checkpoint)
    if checkpoint.signature_alg == "rsa-pss-sha256":
        return verify_rsa_pss(monitor_pub_key, msg, sig)
    return verify_ed25519(monitor_pub_key, msg, sig)


class TransparencyLog:
    """Append-only log quản lý Merkle tree (forest) + checkpoint."""

    def __init__(self) -> None:
        self._entries: list[LogEntry] = []
        self._leaf_hashes: list[bytes] = []
        self._subtrees: list[tuple[bytes, int]] = []  # (hash, size), largest-first
        self._roots: dict[int, bytes] = {0: _EMPTY_ROOT}
        self._snapshots: dict[int, bytes] = {}
        self._tree_cache: dict[int, MerkleTree] = {}

    # ── Append ─────────────────────────────────────────────────────────────
    def append(self, record: ArtifactRecord) -> LogEntry:
        """Thêm bản ghi, trả về LogEntry. Append-only — không sửa/xoá."""
        leaf_hash = record_leaf_hash(record)
        index = len(self._entries)
        entry = LogEntry(
            index=index, tree_size=index + 1, record=record, leaf_hash=leaf_hash
        )
        self._entries.append(entry)
        self._leaf_hashes.append(leaf_hash)
        # Cập nhật forest (Merkle mountain range).
        new_h, new_s = leaf_hash, 1
        while self._subtrees and self._subtrees[-1][1] == new_s:
            left_h, _ = self._subtrees.pop()
            new_h = sha256_digest(NODE_PREFIX + left_h + new_h)
            new_s *= 2
        self._subtrees.append((new_h, new_s))
        self._roots[index + 1] = self._forest_root()
        self._tree_cache.clear()  # cache proof tree không còn hợp lệ
        return entry

    def _forest_root(self) -> bytes:
        """Root từ forest: combine smallest-to-largest (acc = H(01 || larger || acc))."""
        if not self._subtrees:
            return _EMPTY_ROOT
        acc = self._subtrees[-1][0]
        for h, _s in reversed(self._subtrees[:-1]):
            acc = sha256_digest(NODE_PREFIX + h + acc)
        return acc

    # ── Query ───────────────────────────────────────────────────────────────
    def latest_size(self) -> int:
        return len(self._entries)

    def root(self, tree_size: Optional[int] = None) -> bytes:
        """Root tại tree_size (mặc định: hiện tại). O(1) nhờ cache theo size."""
        if tree_size is None:
            tree_size = len(self._entries)
        if tree_size < 0 or tree_size > len(self._entries):
            raise ValueError(f"tree_size {tree_size} ngoài [0, {len(self._entries)}]")
        return self._roots[tree_size]

    def get_entry(self, index: int) -> LogEntry:
        if index < 0 or index >= len(self._entries):
            raise ValueError(f"index {index} ngoài [0, {len(self._entries)})")
        return self._entries[index]

    def snapshot(self, tree_size: int) -> bytes:
        """Lưu root tại tree_size vào snapshots, trả về root."""
        root = self.root(tree_size)
        self._snapshots[tree_size] = root
        return root

    def get_snapshot(self, tree_size: int) -> Optional[bytes]:
        return self._snapshots.get(tree_size)

    @property
    def entries(self) -> list[LogEntry]:
        return list(self._entries)

    @property
    def leaf_hashes(self) -> list[bytes]:
        return list(self._leaf_hashes)

    # ── Proof (delegation to MerkleTree) ────────────────────────────────────
    def _get_tree(self, tree_size: int) -> MerkleTree:
        t = self._tree_cache.get(tree_size)
        if t is None:
            t = MerkleTree(self._leaf_hashes[:tree_size])
            self._tree_cache[tree_size] = t
        return t

    def inclusion_proof(self, index: int, tree_size: Optional[int] = None) -> list[bytes]:
        if tree_size is None:
            tree_size = len(self._entries)
        return self._get_tree(tree_size).inclusion_proof(index, tree_size)

    def consistency_proof(self, old_size: int, new_size: Optional[int] = None) -> list[bytes]:
        if new_size is None:
            new_size = len(self._entries)
        return self._get_tree(new_size).consistency_proof(old_size, new_size)
