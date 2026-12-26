"""Measure inclusion + consistency proof size (Giai đoạn 9, chỉ số #1)."""
import argparse

from .common import RESULTS_DIR, append_csv, sample_indices, sample_sizes

FIELDS = ["algorithm", "n", "proof_type", "param", "num_hashes", "byte_size"]
CSV_PATH = RESULTS_DIR / "proof_size.csv"


def measure(log, n: int, algorithm: str) -> list[dict]:
    rows = []
    # Inclusion: sample index
    for idx in sample_indices(n, 20):
        proof = log.inclusion_proof(idx, n)
        rows.append({
            "algorithm": algorithm, "n": n, "proof_type": "inclusion",
            "param": idx, "num_hashes": len(proof), "byte_size": len(proof) * 32,
        })
    # Consistency: sample old_size
    for old in sample_sizes(n):
        proof = log.consistency_proof(old, n)
        rows.append({
            "algorithm": algorithm, "n": n, "proof_type": "consistency",
            "param": old, "num_hashes": len(proof), "byte_size": len(proof) * 32,
        })
    return rows


def main():
    from .common import build_log, gen_keypair, read_manifest

    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--algorithm", default="rsa-pss-sha256")
    args = p.parse_args()
    priv, _ = gen_keypair(args.algorithm)
    shas = read_manifest(args.n)
    log = build_log(args.n, shas, priv, args.algorithm)
    rows = measure(log, args.n, args.algorithm)
    for r in rows:
        append_csv(CSV_PATH, r, FIELDS)
    print(f"wrote {len(rows)} rows to {CSV_PATH}")


if __name__ == "__main__":
    main()
