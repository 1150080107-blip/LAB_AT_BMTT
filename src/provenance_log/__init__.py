"""Provenance Transparency Log — DT109 course project (ATBMMT).

Append-only transparency log for software build artifacts using a Merkle tree
(RFC 6962-style) and digital signatures (RSA-2048 baseline / Ed25519 variant).

Giai đoạn 0: skeleton only. Module implementations begin in Stage 1+.
Mỗi module có docstring giải thích trách nhiệm + giai đoạn triển khai.
"""

__version__ = "0.0.1"
__all__ = ["crypto", "record", "merkle", "log", "verifier", "storage"]
