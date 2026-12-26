"""storage.py — Lưu/đọc log xuống đĩa (JSONL) để tái lập.

Giai đoạn 6: ĐÃ TRIỂN KHAI.

Định dạng JSON Lines: mỗi dòng 1 entry JSON, độc lập, dễ append. Mỗi dòng:

    {"index": i, "tree_size": i+1, "record": {...8 field...}, "leaf_hash": "<hex>"}

Load tái lập ``TransparencyLog`` bằng cách replay lại append (tính lại
leaf_hash và so với leaf_hash lưu — phát hiện sửa file). Ném ``ValueError``
nếu leaf_hash lưu không khớp leaf_hash tính lại (file bị sửa).
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Union

from .log import TransparencyLog
from .record import ArtifactRecord, record_leaf_hash

PathLike = Union[str, Path]


def _entry_to_dict(index: int, tree_size: int, record: ArtifactRecord, leaf_hash: bytes) -> dict:
    return {
        "index": index,
        "tree_size": tree_size,
        "record": asdict(record),
        "leaf_hash": leaf_hash.hex(),
    }


def _dict_to_entry(d: dict):
    """Trả về (record, index, tree_size, leaf_hash). Không kiểm tra ở đây."""
    record = ArtifactRecord(**d["record"])
    return record, int(d["index"]), int(d["tree_size"]), bytes.fromhex(d["leaf_hash"])


def save_entry(path: PathLike, record: ArtifactRecord, index: int, tree_size: int) -> None:
    """Append 1 entry xuống file JSONL (không ghi đè)."""
    p = Path(path)
    line = json.dumps(_entry_to_dict(index, tree_size, record, record_leaf_hash(record)))
    with p.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def save_log(path: PathLike, log: TransparencyLog) -> None:
    """Lưu toàn bộ log (ghi đè) xuống file JSONL."""
    p = Path(path)
    with p.open("w", encoding="utf-8") as f:
        for entry in log.entries:
            line = json.dumps(
                _entry_to_dict(entry.index, entry.tree_size, entry.record, entry.leaf_hash)
            )
            f.write(line + "\n")


def load_log(path: PathLike) -> TransparencyLog:
    """Đọc log từ file JSONL, tái lập TransparencyLog.

    Replay append và KIỂM TRA leaf_hash lưu khớp leaf_hash tính lại. Ném
    ``ValueError`` nếu file bị sửa (leaf_hash không khớp) hoặc JSON hỏng.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"không tìm thấy file: {p}")
    log = TransparencyLog()
    with p.open("r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                d = json.loads(raw)
            except json.JSONDecodeError as e:
                raise ValueError(f"dòng {lineno} JSON hỏng: {e}") from e
            record, index, tree_size, stored_leaf_hash = _dict_to_entry(d)
            # Replay append: tính lại leaf_hash, so với stored.
            recomputed = record_leaf_hash(record)
            if recomputed != stored_leaf_hash:
                raise ValueError(
                    f"dòng {lineno}: leaf_hash lưu không khớp leaf_hash tính lại "
                    f"(file có thể bị sửa)"
                )
            # tree_size/index phải khớp thứ tự append.
            entry = log.append(record)
            if entry.index != index or entry.tree_size != tree_size:
                raise ValueError(
                    f"dòng {lineno}: index/tree_size không khớp thứ tự log "
                    f"(cho {index}/{tree_size}, thực {entry.index}/{entry.tree_size})"
                )
    return log
