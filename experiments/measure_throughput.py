"""Measure append throughput + sign time + signature size (Giai đoạn 9, chỉ số #4 + so sánh chữ ký)."""
import argparse
import time

from .common import RESULTS_DIR, append_csv
from provenance_log.crypto import sha256_digest
from provenance_log.log import TransparencyLog
from provenance_log.record import ArtifactRecord, sign_record, record_leaf_hash

FIELDS = ["algorithm", "n", "append_seconds", "entries_per_second",
          "sign_seconds", "sign_per_record_seconds", "signature_bytes"]
CSV_PATH = RESULTS_DIR / "throughput.csv"


def measure(n: int, shas: list[str], priv, algorithm: str) -> list[dict]:
    # Tách riêng sign time và append time: đo sign trước (tạo records), rồi append.
    records = []
    t0 = time.perf_counter()
    for i in range(n):
        r = ArtifactRecord(
            artifact_id=f"app-{i}", artifact_hash=f"sha256:{shas[i]}",
            builder="ci", source_commit=f"git:{i:040x}", build_command="make",
            timestamp="2026-10-18T12:00:00Z",
        )
        records.append(sign_record(r, priv, algorithm))
    sign_total = time.perf_counter() - t0

    log = TransparencyLog()
    t0 = time.perf_counter()
    for r in records:
        log.append(r)
    append_total = time.perf_counter() - t0

    eps = n / append_total if append_total > 0 else float("inf")
    # Kích thước chữ ký (lấy từ record đầu, base64 decode)
    import base64
    sig_bytes = len(base64.b64decode(records[0].signature))

    rows = [{
        "algorithm": algorithm, "n": n,
        "append_seconds": append_total,
        "entries_per_second": eps,
        "sign_seconds": sign_total,
        "sign_per_record_seconds": sign_total / n,
        "signature_bytes": sig_bytes,
    }]
    return rows


def main():
    from .common import gen_keypair, read_manifest

    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--algorithm", default="rsa-pss-sha256")
    args = p.parse_args()
    priv, _ = gen_keypair(args.algorithm)
    shas = read_manifest(args.n)
    rows = measure(args.n, shas, priv, args.algorithm)
    for r in rows:
        append_csv(CSV_PATH, r, FIELDS)
    print(f"wrote {len(rows)} rows to {CSV_PATH}: {rows[0]}")


if __name__ == "__main__":
    main()
