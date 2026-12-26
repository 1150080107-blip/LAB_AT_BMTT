"""Generate deterministic artifact files + manifest (Giai đoạn 9).

Tạo n artifact (256 bytes mỗi file, nội dung deterministic theo (seed, i))
và một manifest CSV: index, filename, sha256, size. SHA-256 tính từ nội dung
file THẬT (đúng yêu cầu "dùng tệp mẫu thật và tính SHA-256 từ nội dung tệp").

Cách chạy:
    python -m experiments.gen_input --n 100
    python -m experiments.gen_input --n 1000
    python -m experiments.gen_input --n 10000 --no-files   # chỉ manifest (nhanh)
"""
import argparse
import csv
import hashlib

from .common import ARTIFACTS_DIR, INPUT_DIR


def generate(n: int, seed: int = 42, write_files: bool = True):
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    manifest_path = INPUT_DIR / f"manifest_{n}.csv"
    with manifest_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["index", "filename", "sha256", "size"])
        for i in range(n):
            # 256 bytes deterministic, unique per (seed, i)
            digest = hashlib.sha256(f"artifact-{seed}-{i}".encode()).digest()
            content = digest * 8  # 32 * 8 = 256 bytes
            sha = hashlib.sha256(content).hexdigest()
            fname = f"artifact_{i:06d}.bin"
            if write_files:
                (ARTIFACTS_DIR / fname).write_bytes(content)
            w.writerow([i, fname, sha, len(content)])
    return manifest_path


def main():
    p = argparse.ArgumentParser(description="Sinh artifact + manifest tái lập được.")
    p.add_argument("--n", type=int, required=True)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--no-files", action="store_true",
                   help="Chỉ ghi manifest, không ghi file artifact (nhanh hơn).")
    args = p.parse_args()
    m = generate(args.n, args.seed, write_files=not args.no_files)
    print(f"OK: {args.n} artifacts, manifest={m}, files={'no' if args.no_files else 'yes'}")


if __name__ == "__main__":
    main()
