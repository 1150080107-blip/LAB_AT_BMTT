"""merkle.py — Merkle tree: build, root, inclusion proof, consistency proof.

Giai đoạn 3-4: ĐÃ TRIỂN KHAI (inclusion ở GĐ3, consistency ở GĐ4).

Tham chiếu: **RFC 6962** (Certificate Transparency) §2.1. Thuật toán đã được
kiểm chứng khớp với 3 ví dụ trong RFC §2.1.3:
    - PROOF(3, D[7]) = [c, d, g, l]
    - PROOF(4, D[7]) = [l]
    - PROOF(6, D[7]) = [i, j, k]

Quy ước băm (domain separation)
--------------------------------
::

    leaf_hash (ngoài module) = SHA256(0x00 || leaf_data)   # do record.py tính
    node_hash (trong cây)     = SHA256(0x01 || left_hash || right_hash)
    root(rỗng)                = SHA256(b"")                 # RFC 6962

**Quan trọng**: ``MerkleTree`` NHẬN leaf hash đã có prefix 0x00 (do
``record.record_leaf_hash`` tính). Do đó ``_subtree_hash(start, 1)`` trả về
leaf hash NGUYÊN (không băm lại với 0x00) — tránh băm đôi. Prefix 0x01 chỉ áp
cho internal node.

Cây theo kích thước (RFC 6962): với n leaf, k = largest power of 2 < n,
root = SHA256(0x01 || MTH(0:k) || MTH(k:n)).
"""
from __future__ import annotations

from typing import Optional

from .crypto import sha256_digest

# Domain separation prefixes (RFC 6962).
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

_HASH_LEN = 32  # SHA-256 output length


def _largest_pow2_lt(n: int) -> int:
    """Largest power of 2 strictly less than n. Cho n >= 2.

    Ví dụ: 2->1, 3->2, 4->2, 5->4, 6->4, 7->4, 8->4.
    """
    if n < 2:
        raise ValueError(f"_largest_pow2_lt cần n >= 2, nhận {n}")
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _is_pow2(x: int) -> bool:
    return x > 0 and (x & (x - 1)) == 0


def _empty_root() -> bytes:
    """Root của cây rỗng = SHA256(b"") (RFC 6962)."""
    return sha256_digest(b"")


class MerkleTree:
    """Cây Merkle trên danh sách leaf hash (mỗi leaf 32 bytes, đã prefix 0x00).

    Triển khai:
        build(leaf_hashes)               : xây cây (lưu leaf + cache).
        root(tree_size=None)              : root hash 32 bytes.
        inclusion_proof(index, tree_size) : sinh inclusion proof (bottom-up).
        verify_inclusion(...) [static]    : kiểm inclusion proof.
        consistency_proof(old, new)       : sinh consistency proof (RFC 6962 §2.1.2).
        verify_consistency(...) [static]  : kiểm consistency proof.
    """

    def __init__(self, leaf_hashes: Optional[list[bytes]] = None) -> None:
        self._leaves: list[bytes] = []
        self._cache: dict[tuple[int, int], bytes] = {}
        if leaf_hashes:
            self.build(leaf_hashes)

    # ── Build / root ───────────────────────────────────────────────────────
    def build(self, leaf_hashes: list[bytes]) -> None:
        """Lưu danh sách leaf hash. Mỗi leaf phải là 32 bytes (đã prefix 0x00)."""
        for lh in leaf_hashes:
            if not isinstance(lh, (bytes, bytearray)):
                raise TypeError(f"leaf phải là bytes, không phải {type(lh).__name__}")
            if len(lh) != _HASH_LEN:
                raise ValueError(f"leaf phải {_HASH_LEN} bytes, nhận {len(lh)}")
        self._leaves = [bytes(lh) for lh in leaf_hashes]
        self._cache.clear()

    def _subtree_hash(self, start: int, size: int) -> bytes:
        """MTH của leaves[start : start+size]. Có memoize.

        - size 0: SHA256(b"") (rỗng).
        - size 1: leaf hash nguyên (đã prefix 0x00 bên ngoài).
        - size >1: SHA256(0x01 || MTH(left) || MTH(right)).
        """
        if size == 0:
            return _empty_root()
        if size == 1:
            return self._leaves[start]
        key = (start, size)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        k = _largest_pow2_lt(size)
        left = self._subtree_hash(start, k)
        right = self._subtree_hash(start + k, size - k)
        h = sha256_digest(NODE_PREFIX + left + right)
        self._cache[key] = h
        return h

    def root(self, tree_size: Optional[int] = None) -> bytes:
        """Root hash của cây có ``tree_size`` leaf (mặc định: toàn bộ).

        Cây rỗng → SHA256(b""). ``tree_size`` vượt số leaf hiện có → ValueError.
        """
        if tree_size is None:
            tree_size = len(self._leaves)
        if tree_size < 0 or tree_size > len(self._leaves):
            raise ValueError(
                f"tree_size {tree_size} ngoài [0, {len(self._leaves)}]"
            )
        return self._subtree_hash(0, tree_size)

    # ── Inclusion proof (GĐ3) ──────────────────────────────────────────────
    def inclusion_proof(self, index: int, tree_size: int) -> list[bytes]:
        """Sinh inclusion (audit) proof cho leaf ``index`` trong cây size ``tree_size``.

        Trả về danh sách sibling hash, thứ tự **bottom-up** (từ lá lên root),
        khớp RFC 6962 §2.1.1. Proof rỗng cho cây 1 leaf.
        """
        if tree_size < 1 or index < 0 or index >= tree_size:
            raise ValueError(f"index {index} không hợp lệ cho tree_size {tree_size}")
        if tree_size > len(self._leaves):
            raise ValueError(f"tree_size {tree_size} > số leaf {len(self._leaves)}")
        path: list[bytes] = []
        self._prove_inclusion(index, 0, tree_size, path)
        return path

    def _prove_inclusion(self, idx: int, start: int, size: int, path: list[bytes]) -> None:
        """Đệ quy sinh audit path. Append sibling theo thứ tự bottom-up
        (recurse TRƯỚC, append SAU)."""
        if size == 1:
            return
        k = _largest_pow2_lt(size)
        if idx < k:
            # leaf ở left subtree; sibling = right subtree root
            self._prove_inclusion(idx, start, k, path)
            path.append(self._subtree_hash(start + k, size - k))
        else:
            # leaf ở right subtree; sibling = left subtree root
            self._prove_inclusion(idx - k, start + k, size - k, path)
            path.append(self._subtree_hash(start, k))

    @staticmethod
    def verify_inclusion(
        leaf_hash: bytes,
        index: int,
        tree_size: int,
        proof: list[bytes],
        root: bytes,
    ) -> bool:
        """Kiểm inclusion proof. Trả True nếu tái lập được ``root`` từ leaf+proof.

        Không cần cây — chỉ dùng leaf_hash, index, tree_size, proof, root.
        Quyết định left/right tại mỗi tầng dựa trên (index, tree_size).
        """
        if tree_size < 1 or index < 0 or index >= tree_size:
            return False
        if not isinstance(leaf_hash, (bytes, bytearray)) or len(leaf_hash) != _HASH_LEN:
            return False
        if not isinstance(root, (bytes, bytearray)) or len(root) != _HASH_LEN:
            return False
        # Tính chuỗi quyết định left/right (top-down).
        decisions: list[bool] = []
        idx, size = index, tree_size
        while size > 1:
            k = _largest_pow2_lt(size)
            if idx < k:
                decisions.append(True)   # left
                size = k
            else:
                decisions.append(False)  # right
                idx -= k
                size -= k
        if len(proof) != len(decisions):
            return False
        # Áp proof bottom-up: reverse decisions cho khớp thứ tự proof (bottom-up).
        computed = bytes(leaf_hash)
        for sibling, is_left in zip(proof, reversed(decisions)):
            if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != _HASH_LEN:
                return False
            if is_left:
                computed = sha256_digest(NODE_PREFIX + computed + bytes(sibling))
            else:
                computed = sha256_digest(NODE_PREFIX + bytes(sibling) + computed)
        return computed == bytes(root)

    # ── Consistency proof (GĐ4) ────────────────────────────────────────────
    def consistency_proof(self, old_size: int, new_size: int) -> list[bytes]:
        """Sinh consistency proof cho old_size -> new_size (RFC 6962 §2.1.2).

        Trả danh sách subtree hash. Rỗng nếu old_size == new_size hoặc old_size == 0.
        Ném ValueError nếu old_size > new_size hoặc âm.
        """
        if old_size < 0 or new_size < 0:
            raise ValueError("size không âm")
        if old_size > new_size:
            raise ValueError(f"old_size {old_size} > new_size {new_size}")
        if new_size > len(self._leaves):
            raise ValueError(f"new_size {new_size} > số leaf {len(self._leaves)}")
        if old_size == 0 or old_size == new_size:
            return []
        proof: list[bytes] = []
        self._subproof(old_size, new_size, 0, True, proof)
        return proof

    def _subproof(
        self, m: int, n: int, offset: int, b: bool, out: list[bytes]
    ) -> None:
        """RFC 6962 §2.1.2 SUBPROOF. Append subtree hash vào ``out`` theo thứ tự
        innermost-first (khớp verify).

        - m == n, b=True  : không append (old root đã cho bên ngoài).
        - m == n, b=False : append MTH(subtree) (= old root của subproblem).
        - m <= k          : SUBPROOF(m, k, b) : MTH(D[k:n])  → append right root CUỐI.
        - m >  k          : SUBPROOF(m-k, n-k, False) : MTH(D[0:k]) → append left root CUỐI.
        """
        if m == n:
            if not b:
                out.append(self._subtree_hash(offset, n))
            return
        k = _largest_pow2_lt(n)
        if m <= k:
            self._subproof(m, k, offset, b, out)
            out.append(self._subtree_hash(offset + k, n - k))
        else:
            self._subproof(m - k, n - k, offset + k, False, out)
            out.append(self._subtree_hash(offset, k))

    @staticmethod
    def verify_consistency(
        old_root: bytes,
        new_root: bytes,
        old_size: int,
        new_size: int,
        proof: list[bytes],
    ) -> bool:
        """Kiểm consistency proof. Trả True nếu proof tái lập được cả old+new root.

        Thuật toán đệ quy _reconstruct mirror _subproof: tại mỗi tầng, dùng
        subtree hash trong proof để tái lập old_root và new_root của subproblem.
        B check: old_root tái lập == old_root cho, new_root tái lập == new_root cho,
        và dùng hết proof (consumed == len(proof)).
        """
        if new_size < 1 or old_size < 0 or old_size > new_size:
            return False
        if old_size == 0:
            # old rỗng: proof phải reconstruct new_root (frontier của new tree).
            # Tiện: kiểm new_root != rỗng và proof khớp bằng cách rebuild frontier.
            # Đơn giản hoá: với old_size==0, consistency là trivially true nếu
            # new_root khác rỗng; ta không yêu cầu proof (log giao proof=[]).
            return bytes(new_root) != _empty_root() and len(proof) == 0
        if old_size == new_size:
            return len(proof) == 0 and bytes(old_root) == bytes(new_root)
        # 0 < old_size < new_size
        if (not isinstance(old_root, (bytes, bytearray))) or len(old_root) != _HASH_LEN:
            return False
        if (not isinstance(new_root, (bytes, bytearray))) or len(new_root) != _HASH_LEN:
            return False
        try:
            old_calc, new_calc, consumed = MerkleTree._reconstruct(
                old_size, new_size, proof, 0, True, bytes(old_root)
            )
        except _ProofError:
            return False
        return (
            consumed == len(proof)
            and old_calc == bytes(old_root)
            and new_calc == bytes(new_root)
        )

    @staticmethod
    def _reconstruct(
        m: int, n: int, path: list[bytes], idx: int, b: bool, given_old: bytes
    ) -> tuple[bytes, bytes, int]:
        """Tái lập (old_root, new_root) cho subproblem (m,n) dùng path[idx:].

        Trả (old_root, new_root, next_idx). Ném _ProofError nếu path sai cấu trúc.
        ``given_old`` chỉ dùng tại base case b=True (old root cho bên ngoài).
        """
        if idx >= len(path) and not (m == n and b):
            raise _ProofError("proof quá ngắn")
        if m == n:
            if b:
                root = given_old
            else:
                root = bytes(path[idx])
                idx += 1
            return root, root, idx
        k = _largest_pow2_lt(n)
        if m <= k:
            # path = subpath(m,k,b) ++ [MTH(D[k:n])]
            old_sub, new_sub_left, idx = MerkleTree._reconstruct(
                m, k, path, idx, b, given_old
            )
            if idx >= len(path):
                raise _ProofError("thiếu right subtree hash")
            right_hash = bytes(path[idx])
            idx += 1
            new_root = sha256_digest(NODE_PREFIX + new_sub_left + right_hash)
            return old_sub, new_root, idx
        else:
            # path = subpath(m-k,n-k,False) ++ [MTH(D[0:k])]
            old_sub, new_sub_right, idx = MerkleTree._reconstruct(
                m - k, n - k, path, idx, False, given_old
            )
            if idx >= len(path):
                raise _ProofError("thiếu left subtree hash")
            left_hash = bytes(path[idx])
            idx += 1
            new_root = sha256_digest(NODE_PREFIX + left_hash + new_sub_right)
            old_root = sha256_digest(NODE_PREFIX + left_hash + old_sub)
            return old_root, new_root, idx


class _ProofError(Exception):
    """Lỗi cấu trúc proof trong khi verify."""
