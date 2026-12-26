"""Shared utilities for experiments (Giai đoạn 8-10).

NGUYÊN TẮC: KHÔNG tự tạo số liệu. Mọi số trong data/results/ phải sinh từ
chạy thật. Timing dùng time.perf_counter (độ phân giải cao).
"""
from __future__ import annotations

import csv
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Make `src/` importable when running as `python -m experiments.X` (pytest dùng
# pythonpath trong pyproject.toml, nhưng `python -m` thì không).
_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from provenance_log import crypto
from provenance_log.log import TransparencyLog
from provenance_log.record import ArtifactRecord, sign_record

PROJECT_ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = PROJECT_ROOT / "data" / "input"
ARTIFACTS_DIR = INPUT_DIR / "artifacts"
RESULTS_DIR = PROJECT_ROOT / "data" / "results"
LOGS_DIR = PROJECT_ROOT / "logs"

ALGORITHMS = ("rsa-pss-sha256", "ed25519")


def setup_logging(name: str = "experiments") -> Path:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = LOGS_DIR / f"{name}_{ts}.log"
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            handlers=[
                logging.FileHandler(log_path, encoding="utf-8"),
                logging.StreamHandler(),
            ],
        )
    logging.info("Log file: %s", log_path)
    return log_path


def gen_keypair(algorithm: str):
    if algorithm == "rsa-pss-sha256":
        return crypto.generate_rsa_keypair()
    return crypto.generate_ed25519_keypair()


def sign_with(priv, algorithm: str, data: bytes) -> bytes:
    if algorithm == "rsa-pss-sha256":
        return crypto.sign_rsa_pss(priv, data)
    return crypto.sign_ed25519(priv, data)


def verify_with(pub, algorithm: str, data: bytes, sig: bytes) -> bool:
    if algorithm == "rsa-pss-sha256":
        return crypto.verify_rsa_pss(pub, data, sig)
    return crypto.verify_ed25519(pub, data, sig)


def alg_short(algorithm: str) -> str:
    return "rsa" if algorithm == "rsa-pss-sha256" else "ed25519"


def read_manifest(n: int) -> list[str]:
    """Đọc danh sách sha256 từ manifest_<n>.csv (sinh bởi gen_input)."""
    path = INPUT_DIR / f"manifest_{n}.csv"
    if not path.exists():
        raise FileNotFoundError(
            f"manifest không có: {path}. Chạy: python -m experiments.gen_input --n {n}"
        )
    shas: list[str] = []
    with path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            shas.append(row["sha256"])
    if len(shas) < n:
        raise ValueError(f"manifest có {len(shas)} entry, cần >= {n}")
    return shas[:n]


def build_log(n: int, shas: list[str], priv, algorithm: str) -> TransparencyLog:
    """Xây log có n record đã ký (dùng sha256 từ manifest)."""
    log = TransparencyLog()
    for i in range(n):
        r = ArtifactRecord(
            artifact_id=f"app-{i}",
            artifact_hash=f"sha256:{shas[i]}",
            builder="ci",
            source_commit=f"git:{i:040x}",
            build_command="make",
            timestamp="2026-10-18T12:00:00Z",
        )
        log.append(sign_record(r, priv, algorithm))
    return log


def time_fn(fn, *args, **kwargs):
    """Trả (result, seconds)."""
    t0 = time.perf_counter()
    result = fn(*args, **kwargs)
    return result, time.perf_counter() - t0


def append_csv(path: Path, row: dict, fieldnames: list[str]) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    exists = path.exists()
    with path.open("a", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if not exists:
            w.writeheader()
        w.writerow(row)


def write_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def reset_csv(path: Path) -> None:
    """Xoá file kết quả (để chạy lại không cộng dồn)."""
    if path.exists():
        path.unlink()


def sample_indices(n: int, k: int = 20) -> list[int]:
    """k index đều trong [0, n) (deterministic)."""
    if n <= 1:
        return [0] if n == 1 else []
    if n <= k:
        return list(range(n))
    return [round(i * (n - 1) / (k - 1)) for i in range(k)]


def sample_sizes(n: int) -> list[int]:
    """Sample old_size cho consistency proof: đều trong [1, n)."""
    if n <= 4:
        return [i for i in range(1, n)]
    return sorted({1, n // 4, n // 2, 3 * n // 4, n - 1})
