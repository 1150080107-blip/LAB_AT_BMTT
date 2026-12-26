"""variant.py — Chạy thực nghiệm cho biến thể (Ed25519) tại 1 scale.

Cách chạy:
    python -m experiments.variant --n 100
"""
import argparse

from .run_all import run_scale
from .common import setup_logging


def main():
    p = argparse.ArgumentParser(description="Biến thể (Ed25519) tại 1 scale.")
    p.add_argument("--n", type=int, required=True)
    p.add_argument("--repetitions", type=int, default=20)
    args = p.parse_args()
    setup_logging("variant")
    s = run_scale(args.n, "ed25519", repetitions=args.repetitions)
    print("=== variant summary ===")
    import json
    print(json.dumps(s, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
