"""Measure tamper detection: cho mỗi kiểu tấn công, đo thời gian + xác nhận phát hiện (Giai đoạn 9, chỉ số #3).

Mỗi kịch bản: dựng tấn công, gọi verify, ghi (detected, seconds).
detected=True nghĩa là verify trả False (phát hiện được). Kỳ vọng 100% detected.
"""
import argparse
import time
from dataclasses import replace

from .common import RESULTS_DIR, append_csv
from provenance_log import crypto
from provenance_log.log import sign_checkpoint
from provenance_log.merkle import MerkleTree
from provenance_log.verifier import Verifier

FIELDS = ["algorithm", "n", "tamper_type", "detected", "seconds"]
CSV_PATH = RESULTS_DIR / "tamper_detection.csv"


def _trusted(log, size, priv, pub, algorithm):
    cp = sign_checkpoint(size, log.root(size), priv, algorithm=algorithm,
                         timestamp="2026-10-18T12:00:00Z")
    v = Verifier()
    v.add_trusted_checkpoint(cp, pub)
    return v


def measure(log, n: int, algorithm: str, priv, pub) -> list[dict]:
    rows = []
    idx = max(0, n // 2)
    entry = log.get_entry(idx)
    root = log.root(n)
    proof = log.inclusion_proof(idx, n)

    def _time_it(detected_fn):
        t0 = time.perf_counter()
        detected = detected_fn()  # True nếu phát hiện (verify False)
        return detected, time.perf_counter() - t0

    # 1. modify record content
    v = _trusted(log, n, priv, pub, algorithm)
    tampered = replace(entry.record, build_command="rm -rf /")
    det, s = _time_it(lambda: not v.verify_inclusion(tampered, idx, n, proof, root, public_key=pub))
    rows.append(_row(algorithm, n, "modify_record_content", det, s))

    # 2. change artifact_hash
    tampered = replace(entry.record, artifact_hash="sha256:" + "f" * 64)
    det, s = _time_it(lambda: not v.verify_inclusion(tampered, idx, n, proof, root, public_key=pub))
    rows.append(_row(algorithm, n, "change_artifact_hash", det, s))

    # 3. resign with different key
    priv_attacker, _ = crypto.generate_rsa_keypair() if algorithm == "rsa-pss-sha256" else crypto.generate_ed25519_keypair()
    resigned = sign_record_replace(entry.record, priv_attacker, algorithm)
    det, s = _time_it(lambda: not v.verify_inclusion(resigned, idx, n, proof, root, public_key=pub))
    rows.append(_row(algorithm, n, "resign_different_key", det, s))

    # 4. swap two entries (root changes)
    swapped = list(log.leaf_hashes)
    if n >= 2:
        swapped[0], swapped[-1] = swapped[-1], swapped[0]
    swapped_root = MerkleTree(swapped).root() if n >= 2 else root
    det, s = _time_it(lambda: swapped_root != root)
    rows.append(_row(algorithm, n, "swap_entries", det, s))

    # 5. modify proof sibling
    bad = list(proof)
    if len(bad) > 0:
        bad[0] = crypto.sha256_digest(b"tampered")
    det, s = _time_it(lambda: not v.verify_inclusion(entry.record, idx, n, bad, root, public_key=pub))
    rows.append(_row(algorithm, n, "modify_proof_sibling", det, s))

    # 6. forgery: fake root + fake proof (root not trusted)
    fake_leaves = list(log.leaf_hashes)
    if n >= 1:
        fake_leaves[0] = crypto.sha256_digest(b"\x00fake")
    fake_tree = MerkleTree(fake_leaves)
    fake_root = fake_tree.root()
    fake_proof = fake_tree.inclusion_proof(idx, n)
    det, s = _time_it(lambda: not v.verify_inclusion(entry.record, idx, n, fake_proof, fake_root, public_key=pub))
    rows.append(_row(algorithm, n, "forgery_fake_root", det, s))

    return rows


def sign_record_replace(record, priv, algorithm):
    from provenance_log.record import sign_record
    return sign_record(replace(record, signature=""), priv, algorithm)


def _row(algorithm, n, tamper_type, detected, seconds):
    return {"algorithm": algorithm, "n": n, "tamper_type": tamper_type,
            "detected": bool(detected), "seconds": seconds}


def main():
    from .common import build_log, gen_keypair, read_manifest

    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--algorithm", default="rsa-pss-sha256")
    args = p.parse_args()
    priv, pub = gen_keypair(args.algorithm)
    shas = read_manifest(args.n)
    log = build_log(args.n, shas, priv, args.algorithm)
    rows = measure(log, args.n, args.algorithm, priv, pub)
    for r in rows:
        append_csv(CSV_PATH, r, FIELDS)
    print(f"wrote {len(rows)} rows to {CSV_PATH}")
    for r in rows:
        print(f"  {r['tamper_type']}: detected={r['detected']}, {r['seconds']*1000:.3f} ms")


if __name__ == "__main__":
    main()
