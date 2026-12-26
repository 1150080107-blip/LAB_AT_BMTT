"""Measure verification time: inclusion, consistency, signature (Giai đoạn 9, chỉ số #2)."""
import argparse
import time

from .common import RESULTS_DIR, append_csv
from provenance_log.merkle import MerkleTree
from provenance_log.record import verify_record_signature

FIELDS = ["algorithm", "n", "operation", "seconds_per_op"]
CSV_PATH = RESULTS_DIR / "verify_time.csv"


def measure(log, n: int, algorithm: str, pub, repetitions: int = 20) -> list[dict]:
    rows = []
    idx = max(0, n // 2)
    root = log.root(n)

    # 1. Inclusion verify (Merkle only)
    leaf = log.leaf_hashes[idx]
    proof = log.inclusion_proof(idx, n)
    t0 = time.perf_counter()
    for _ in range(repetitions):
        MerkleTree.verify_inclusion(leaf, idx, n, proof, root)
    inc = (time.perf_counter() - t0) / repetitions
    rows.append({"algorithm": algorithm, "n": n, "operation": "inclusion_verify",
                 "seconds_per_op": inc})

    # 2. Consistency verify
    old = max(1, n // 2)
    cproof = log.consistency_proof(old, n)
    old_root = log.root(old)
    t0 = time.perf_counter()
    for _ in range(repetitions):
        MerkleTree.verify_consistency(old_root, root, old, n, cproof)
    cons = (time.perf_counter() - t0) / repetitions
    rows.append({"algorithm": algorithm, "n": n, "operation": "consistency_verify",
                 "seconds_per_op": cons})

    # 3. Signature verify (RSA vs Ed25519 — so sánh chính)
    sample_record = log.get_entry(idx).record
    t0 = time.perf_counter()
    for _ in range(repetitions):
        verify_record_signature(sample_record, pub)
    sv = (time.perf_counter() - t0) / repetitions
    rows.append({"algorithm": algorithm, "n": n, "operation": "signature_verify",
                 "seconds_per_op": sv})
    return rows


def main():
    from .common import build_log, gen_keypair, read_manifest

    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--algorithm", default="rsa-pss-sha256")
    args = p.parse_args()
    priv, pub = gen_keypair(args.algorithm)
    shas = read_manifest(args.n)
    log = build_log(args.n, shas, priv, args.algorithm)
    rows = measure(log, args.n, args.algorithm, pub)
    for r in rows:
        append_csv(CSV_PATH, r, FIELDS)
    print(f"wrote {len(rows)} rows to {CSV_PATH}")


if __name__ == "__main__":
    main()
