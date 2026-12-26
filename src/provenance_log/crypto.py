"""crypto.py — Các nguyên tố mật mã: SHA-256 + chữ ký số (RSA-2048, Ed25519).

Giai đoạn 1: ĐÃ TRIỂN KHAI.

Lý do chọn thư viện
-------------------
- ``hashlib`` (thư viện chuẩn Python): SHA-256. Không cần cài thêm.
- ``cryptography`` (PyCA, pin 43.0.1): RSA-2048 với PSS và Ed25519. Đây là
  thư viện chuẩn *de-facto* của Python, dùng binding tới OpenSSL — an toàn
  hơn nhiều so với tự cài đặt RSA. **KHÔNG tự viết thuật toán crypto** (rủi ro
  bảo mật, không phù hợp cho đồ án môn bảo mật).

Quy ước
-------
- SHA-256 luôn trả về **32 bytes raw** (không phải hex). Hàm hex có riêng.
- Chữ ký RSA dùng **PSS** (Probabilistic Signature Scheme) với SHA-256 —
  an toàn hơn PKCS#1 v1.5 trước các tấn công Bleichenbacher. Salt = MAX_LENGTH
  (theo RFC 8017).
- Ed25519 (biến thể): chữ ký 64 bytes, deterministic, nhanh hơn và nhỏ hơn
  RSA-2048 (256 bytes).

So sánh RSA-2048 vs Ed25519 (sẽ đo ở Giai đoạn 9-10):
- Kích thước chữ ký: 256 bytes (RSA-PSS) vs 64 bytes (Ed25519).
- Tính deterministic: RSA-PSS ngẫu nhiên (salt), Ed25519 deterministic.
- Thời gian ký/verify: sẽ đo thực tế.

Lưu ý an toàn: các hàm ``verify_*`` trả về ``bool`` (bắt ``InvalidSignature``)
thay vì raise, để dễ dùng trong kiểm thử và verifier. KHÔNG in ra hoặc ghi
log chữ ký/dữ liệu nhạy cảm.
"""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

# Public exponent 65537 (0x010001) — chuẩn de-facto, an toàn (không dùng 3).
_RSA_PUBLIC_EXPONENT = 65537


# ── SHA-256 ───────────────────────────────────────────────────────────────
def sha256_digest(data: bytes) -> bytes:
    """Tính SHA-256 của ``data``, trả về 32 bytes raw.

    Deterministic: cùng input → cùng output. Ném ``TypeError`` nếu ``data``
    không phải ``bytes``/``bytearray`` (chống nhầm str).
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(
            f"data phải là bytes/bytearray, không phải {type(data).__name__}"
        )
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Tính SHA-256, trả về chuỗi hex 64 ký tự thường."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(
            f"data phải là bytes/bytearray, không phải {type(data).__name__}"
        )
    return hashlib.sha256(data).hexdigest()


# ── RSA-2048 (baseline) ───────────────────────────────────────────────────
def generate_rsa_keypair(
    key_size: int = 2048,
) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Sinh cặp khóa RSA (mặc định 2048 bit). Trả về (private, public).

    Ném ``ValueError`` nếu ``key_size < 2048`` (không cho phép khóa yếu).
    """
    if key_size < 2048:
        raise ValueError(f"key_size quá nhỏ: {key_size} (tối thiểu 2048)")
    private = rsa.generate_private_key(
        public_exponent=_RSA_PUBLIC_EXPONENT, key_size=key_size
    )
    return private, private.public_key()


def _rsa_pss_padding() -> padding.PSS:
    """Padding PSS dùng chung cho sign + verify (phải giống nhau)."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def sign_rsa_pss(private_key: RSAPrivateKey, data: bytes) -> bytes:
    """Ký ``data`` bằng RSA-PSS với SHA-256. Trả về chữ ký bytes (256 bytes)."""
    return private_key.sign(data, _rsa_pss_padding(), hashes.SHA256())


def verify_rsa_pss(public_key: RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """Xác minh chữ ký RSA-PSS. Trả về True nếu hợp lệ, False nếu sai.

    Bắt ``InvalidSignature`` thay vì raise — dễ dùng trong verifier/kiểm thử.
    """
    try:
        public_key.verify(signature, data, _rsa_pss_padding(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ── Ed25519 (biến thể) ─────────────────────────────────────────────────────
def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Sinh cặp khóa Ed25519. Trả về (private, public)."""
    private = ed25519.Ed25519PrivateKey.generate()
    return private, private.public_key()


def sign_ed25519(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    """Ký ``data`` bằng Ed25519. Trả về chữ ký 64 bytes. Deterministic."""
    return private_key.sign(data)


def verify_ed25519(
    public_key: Ed25519PublicKey, data: bytes, signature: bytes
) -> bool:
    """Xác minh chữ ký Ed25519. Trả về True nếu hợp lệ, False nếu sai."""
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


# ── Tuần tự hoá khóa ──────────────────────────────────────────────────────
def serialize_public_key(public_key) -> bytes:
    """Xuất public key ra bytes PEM (SubjectPublicKeyInfo).

    Dùng để lưu/phát tán public key (vd. public key của builder). Luôn trả về
    bytes UTF-8 bắt đầu bằng ``-----BEGIN PUBLIC KEY-----``.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes):
    """Đọc public key từ bytes PEM. Trả về key object (RSA hoặc Ed25519).

    Hàm tự nhận diện loại key (SubjectPublicKeyInfo có OID thuật toán).
    """
    if not isinstance(pem_bytes, (bytes, bytearray)):
        raise TypeError(
            f"pem_bytes phải là bytes, không phải {type(pem_bytes).__name__}"
        )
    return serialization.load_pem_public_key(bytes(pem_bytes))
