"""Test cho crypto.py — SHA-256, RSA-2048 (PSS), Ed25519 (Giai đoạn 1).

Triển khai thật. Các test này chạy thật, không skip. Mỗi test dùng fixture
``rsa_keypair`` / ``ed25519_keypair`` từ ``conftest.py`` (sinh cặp khóa mới).
"""
import pytest

from provenance_log import crypto

# ── SHA-256 ──────────────────────────────────────────────────────────────


def test_sha256_deterministic():
    """Cùng input → cùng 32 bytes."""
    assert crypto.sha256_digest(b"hello") == crypto.sha256_digest(b"hello")


def test_sha256_returns_32_bytes():
    """Output luôn 32 bytes bất kể input rỗng hay dài."""
    assert len(crypto.sha256_digest(b"")) == 32
    assert len(crypto.sha256_digest(b"x" * 1000)) == 32


def test_sha256_hex_length():
    """Hex output 64 ký tự."""
    h = crypto.sha256_hex(b"abc")
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


def test_sha256_known_vectors():
    """Vector NIST chính thức (chống regress thuật toán băm)."""
    # SHA-256("") = e3b0c442...
    assert crypto.sha256_hex(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    # SHA-256("abc") = ba7816bf...
    assert crypto.sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    # SHA-256("abcdbcdecdef...nopq") = 248d6a61...
    msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    assert crypto.sha256_hex(msg) == (
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    )


def test_sha256_rejects_non_bytes():
    """Truyền str thay vì bytes → TypeError (chống nhầm lẫn encoding)."""
    with pytest.raises(TypeError):
        crypto.sha256_digest("not bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        crypto.sha256_hex("not bytes")  # type: ignore[arg-type]


# ── RSA-2048 ─────────────────────────────────────────────────────────────


def test_rsa_keypair_size(rsa_keypair):
    """Khóa sinh ra đúng 2048 bit."""
    priv, pub = rsa_keypair
    assert pub.key_size == 2048
    assert priv.key_size == 2048


def test_rsa_sign_verify_ok(rsa_keypair):
    """Ký đúng → verify True."""
    priv, pub = rsa_keypair
    data = b"message to sign"
    sig = crypto.sign_rsa_pss(priv, data)
    assert isinstance(sig, bytes)
    assert crypto.verify_rsa_pss(pub, data, sig) is True


def test_rsa_signature_size(rsa_keypair):
    """RSA-2048 chữ ký luôn 256 bytes (= modulus size). Quan trọng cho thực nghiệm."""
    priv, _ = rsa_keypair
    sig = crypto.sign_rsa_pss(priv, b"hello")
    assert len(sig) == 256  # 2048 bits / 8


def test_rsa_verify_wrong_data(rsa_keypair):
    """Sửa data sau khi ký → verify False."""
    priv, pub = rsa_keypair
    sig = crypto.sign_rsa_pss(priv, b"original data")
    assert crypto.verify_rsa_pss(pub, b"modified data", sig) is False


def test_rsa_verify_wrong_signature(rsa_keypair):
    """Sửa 1 byte chữ ký → verify False."""
    priv, pub = rsa_keypair
    sig = crypto.sign_rsa_pss(priv, b"data")
    bad = bytearray(sig)
    bad[0] ^= 0xFF
    assert crypto.verify_rsa_pss(pub, b"data", bytes(bad)) is False


def test_rsa_verify_wrong_key():
    """Verify bằng public key khác (không khớp private key ký) → False."""
    priv1, _ = crypto.generate_rsa_keypair()
    _, pub2 = crypto.generate_rsa_keypair()
    sig = crypto.sign_rsa_pss(priv1, b"data")
    assert crypto.verify_rsa_pss(pub2, b"data", sig) is False


def test_rsa_signatures_nondeterministic(rsa_keypair):
    """PSS dùng salt ngẫu nhiên → 2 chữ ký của cùng data KHÁC nhau (cả 2 verify OK).

    Đây là khác biệt quan trọng với Ed25519 (deterministic).
    """
    priv, pub = rsa_keypair
    s1 = crypto.sign_rsa_pss(priv, b"data")
    s2 = crypto.sign_rsa_pss(priv, b"data")
    assert s1 != s2
    assert crypto.verify_rsa_pss(pub, b"data", s1) is True
    assert crypto.verify_rsa_pss(pub, b"data", s2) is True


def test_rsa_rejects_small_key():
    """key_size < 2048 → ValueError (không cho phép khóa yếu)."""
    with pytest.raises(ValueError):
        crypto.generate_rsa_keypair(key_size=1024)


# ── Ed25519 ──────────────────────────────────────────────────────────────


def test_ed25519_keypair(ed25519_keypair):
    """Sinh được cặp khóa."""
    priv, pub = ed25519_keypair
    assert priv is not None
    assert pub is not None


def test_ed25519_sign_verify_ok(ed25519_keypair):
    """Ký đúng → verify True."""
    priv, pub = ed25519_keypair
    sig = crypto.sign_ed25519(priv, b"hello")
    assert crypto.verify_ed25519(pub, b"hello", sig) is True


def test_ed25519_signature_size(ed25519_keypair):
    """Ed25519 chữ ký luôn 64 bytes (nhỏ hơn RSA-2048 nhiều)."""
    priv, _ = ed25519_keypair
    sig = crypto.sign_ed25519(priv, b"hello")
    assert len(sig) == 64


def test_ed25519_tamper_data(ed25519_keypair):
    """Sửa data → verify False."""
    priv, pub = ed25519_keypair
    sig = crypto.sign_ed25519(priv, b"original")
    assert crypto.verify_ed25519(pub, b"tampered", sig) is False


def test_ed25519_tamper_signature(ed25519_keypair):
    """Sửa 1 byte chữ ký → verify False."""
    priv, pub = ed25519_keypair
    sig = crypto.sign_ed25519(priv, b"data")
    bad = bytearray(sig)
    bad[0] ^= 0xFF
    assert crypto.verify_ed25519(pub, b"data", bytes(bad)) is False


def test_ed25519_wrong_key():
    """Verify bằng key khác → False."""
    priv1, _ = crypto.generate_ed25519_keypair()
    _, pub2 = crypto.generate_ed25519_keypair()
    sig = crypto.sign_ed25519(priv1, b"data")
    assert crypto.verify_ed25519(pub2, b"data", sig) is False


def test_ed25519_deterministic():
    """Ed25519 DETERMINISTIC: cùng key + data → cùng sig (khác RSA-PSS)."""
    priv, pub = crypto.generate_ed25519_keypair()
    s1 = crypto.sign_ed25519(priv, b"data")
    s2 = crypto.sign_ed25519(priv, b"data")
    assert s1 == s2
    assert crypto.verify_ed25519(pub, b"data", s1) is True


# ── Serialize / load public key ──────────────────────────────────────────


def test_serialize_load_public_key_roundtrip_rsa(rsa_keypair):
    """Round-trip PEM của RSA public key: serialize → load → verify OK."""
    priv, pub = rsa_keypair
    pem = crypto.serialize_public_key(pub)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    loaded_pub = crypto.load_public_key(pem)
    sig = crypto.sign_rsa_pss(priv, b"roundtrip msg")
    assert crypto.verify_rsa_pss(loaded_pub, b"roundtrip msg", sig) is True


def test_serialize_load_public_key_roundtrip_ed25519(ed25519_keypair):
    """Round-trip PEM của Ed25519 public key: serialize → load → verify OK."""
    priv, pub = ed25519_keypair
    pem = crypto.serialize_public_key(pub)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    loaded_pub = crypto.load_public_key(pem)
    sig = crypto.sign_ed25519(priv, b"roundtrip msg")
    assert crypto.verify_ed25519(loaded_pub, b"roundtrip msg", sig) is True


def test_load_public_key_rejects_non_bytes():
    """load_public_key với str → TypeError."""
    with pytest.raises(TypeError):
        crypto.load_public_key("not bytes")  # type: ignore[arg-type]
