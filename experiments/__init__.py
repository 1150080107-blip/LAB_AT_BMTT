"""Thư mục experiments — scripts thực nghiệm (Giai đoạn 8-10). ĐÃ TRIỂN KHAI.

Các script:
- ``common.py``                  : tiện ích chung (manifest, build log, timing, CSV).
- ``gen_input.py``               : sinh artifact + manifest tái lập (seed=42).
- ``measure_proof_size.py``      : đo kích thước inclusion/consistency proof.
- ``measure_verify_time.py``     : đo thời gian verify (inclusion/consistency/signature).
- ``measure_throughput.py``      : đo throughput append + thời gian ký + kích thước chữ ký.
- ``measure_tamper_detection.py``: đo khả năng + thời gian phát hiện 6 loại tấn công.
- ``baseline.py``                : chạy RSA-2048 tại 1 scale.
- ``variant.py``                 : chạy Ed25519 tại 1 scale.
- ``run_all.py``                 : orchestrator (3 scale × 2 thuật toán → CSV + summary.json).

Cách chạy:
    python -m experiments.gen_input --n 100
    python -m experiments.run_all --scales 100 1000 10000 --reset

NGUYÊN TẮC: KHÔNG tự tạo số liệu. Mọi số trong data/results/ phải sinh từ chạy thật.
"""
