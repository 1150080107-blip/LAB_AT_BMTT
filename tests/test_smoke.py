"""Smoke test: kiểm tra package import được và thư viện đã cài (Giai đoạn 0).

Đây là test duy nhất PASS ở Giai đoạn 0. Mục đích: xác nhận cấu trúc package
đúng và các dependency (cryptography, PyYAML) đã cài. Các test chức năng nằm
ở file khác và đang bị skip (chờ triển khai).
"""
import importlib

import pytest


@pytest.mark.smoke
def test_import_top_package():
    """Import được package ``provenance_log`` và đọc được phiên bản."""
    import provenance_log

    assert provenance_log.__version__ == "0.0.1"


@pytest.mark.smoke
def test_import_all_modules():
    """Import được 6 module con (crypto, record, merkle, log, verifier, storage).

    Nếu test này FAIL với ModuleNotFoundError cho ``cryptography``, nghĩa là
    bạn chưa cài ``requirements.txt`` hoặc chưa kích hoạt ``.venv``.
    """
    modules = [
        "provenance_log.crypto",
        "provenance_log.record",
        "provenance_log.merkle",
        "provenance_log.log",
        "provenance_log.verifier",
        "provenance_log.storage",
    ]
    for name in modules:
        mod = importlib.import_module(name)
        assert mod is not None, f"Không import được {name}"


@pytest.mark.smoke
def test_cryptography_available():
    """Thư viện ``cryptography`` đã cài (cần cho Giai đoạn 1)."""
    import cryptography

    assert cryptography.__version__


@pytest.mark.smoke
def test_yaml_available():
    """Thư viện ``PyYAML`` đã cài (cần cho đọc config)."""
    import yaml

    assert yaml.__version__
