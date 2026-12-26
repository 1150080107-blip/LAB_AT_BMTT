# DT109 — Xác thực provenance phần mềm bằng transparency log kiểu blockchain

Đồ án môn **An toàn bảo mật mạng máy tính (ATBMMT)**. Dự án xây dựng một
**append-only transparency log** cho các *build artifacts* phần mềm, dùng
**Merkle tree** theo kiểu **RFC 6962** (Certificate Transparency) và **chữ ký
số** (RSA-2048 PSS làm baseline, Ed25519 làm biến thể) để kiểm tra tính xác
thực và toàn vẹn.

> **Trạng thái: ĐÃ HOÀN THÀNH Giai đoạn 0–10 + bổ sung giữa kì.**
> Bổ sung giữa kì: phân tích bài báo (DOI 10.1093/cybsec/tyaf005), RQ/giả
> thuyết, threat model, **3 lần chạy độc lập + mean/std/CI**.
> Toàn bộ 123 test PASS (chạy thật). Số liệu thực nghiệm là chạy thật, không tự
> tạo.

---

## Yêu cầu môi trường

- **Python**: 3.11 trở lên (đã thử trên 3.13.2, Windows, qua `py` launcher).
- **pip**: bản mới.
- **Hệ điều hành**: Windows (PowerShell). Linux/macOS: đổi `.\.venv\Scripts\`
  thành `./.venv/bin/`.

## Cài đặt từ đầu

Mở PowerShell trong thư mục `ATBMMT\`:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
# (Nếu lỗi Execution Policy: Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned)
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

| Thư viện | Phiên bản | Mục đích |
|---|---|---|
| `cryptography` | 43.0.1 | RSA-2048 (PSS), Ed25519, tuần tự hoá khóa |
| `PyYAML` | 6.0.2 | Đọc `config/default.yaml` |
| `pytest` | 8.3.3 | Chạy test |
| `pytest-cov` | 5.0.0 | Đo coverage (tuỳ chọn) |

> SHA-256 dùng `hashlib` (thư viện chuẩn). **KHÔNG** tự cài đặt crypto.
> **Windows**: `python` không có trên PATH toàn cục (chỉ `py`). Phải kích hoạt
> `.venv` trước khi dùng `python`, hoặc gọi `.\.venv\Scripts\python.exe`. Không
> chạy `py -m pytest` (trúng Python toàn cục thiếu `cryptography`).

## Cấu trúc thư mục

```
ATBMMT/
├── README.md, requirements.txt, pyproject.toml, .gitignore
├── config/default.yaml
├── src/provenance_log/   # 6 module lõi: crypto, record, merkle, log, verifier, storage
├── tests/                 # 123 test (smoke + unit + integration + 9 tamper)
├── experiments/           # gen_input + 4 measure + baseline + variant + run_all (--runs)
├── data/
│   ├── input/             # artifact + manifest (seed=42)
│   └── results/           # CSV/JSON (chạy thật): proof_size, verify_time, throughput,
│                          #   tamper_detection, summary, summary_runs, summary_stats
├── logs/                  # log chạy
└── docs/
    ├── design.md
    ├── research_questions.md   # RQ + giả thuyết + đối tượng đánh giá
    ├── threat_model.md          # threat model + trust boundary + statement an toàn
    ├── paper_analysis.md        # phân tích bài báo DOI 10.1093/cybsec/tyaf005
    └── assumptions.md
```

## Chạy kiểm thử

```powershell
python -m pytest -v                       # 123 test
python -m pytest tests/test_tamper.py -v   # 9 tình huống giả mạo
```

Kết quả: **123 passed, 0 failed**.

## Chạy thực nghiệm

```powershell
# Sinh artifact + manifest (seed=42, tái lập):
python -m experiments.gen_input --n 100
python -m experiments.gen_input --n 1000
python -m experiments.gen_input --n 10000 --no-files   # chỉ manifest (nhanh)

# Chạy 3 lần độc lập (yêu cầu "≥3 lần chạy") + tính mean/std/CI:
python -m experiments.run_all --scales 100 1000 10000 --runs 3 --reset --no-files

# Hoặc 1 lần:
python -m experiments.run_all --scales 100 1000 10000 --reset
# Hoặc riêng 1 biến thể: python -m experiments.baseline --n 1000 / --variant
```

Kết quả trong `data/results/`: `proof_size.csv`, `verify_time.csv`,
`throughput.csv`, `tamper_detection.csv`, `summary.json`, `summary_runs.csv`
(per-run), `summary_stats.csv` (mean/std/min/max/CI95).

## Kết quả thực nghiệm (chạy thật, máy này)

### Bảng 1 lần chạy đại diện (`summary.json`)

| n | thuật toán | ký/rec | chữ ký | throughput | inclusion proof | tamper |
|---:|---|---:|---:|---:|---:|---:|
| 100 | RSA-2048 | 0.34 ms | 256 B | ~89k/s | 219 B | 6/6 |
| 100 | Ed25519 | 0.05 ms | 64 B | ~110k/s | 219 B | 6/6 |
| 10000 | RSA-2048 | 0.34 ms | 256 B | ~70k/s | 429 B | 6/6 |
| 10000 | Ed25519 | 0.06 ms | 64 B | ~70k/s | 429 B | 6/6 |

### Độ ổn định (3 lần chạy độc lập, `summary_stats.csv`)

**Metric ổn định (std = 0 trên 3 lần)** — kết luận chắc:

| metric | n=100 | n=1000 | n=10000 | nhận xét |
|---|---:|---:|---:|---|
| inclusion proof (B) | 219.2 | 316.8 | 428.8 | O(log n) ✓ |
| consistency proof (B) | 224.0 | 307.2 | 390.4 | O(log n) ✓ |
| chữ ký RSA (B) | 256 | 256 | 256 | cố định ✓ |
| chữ ký Ed25519 (B) | 64 | 64 | 64 | cố định ✓ |
| tamper detected (tỷ lệ) | 1.00 | 1.00 | 1.00 | 100% ✓ (H3) |

**Metric có phương sai (timing)** — kết luận định tính, CI rộng do máy chung + chỉ 3 lần:
- `entries_per_second`, `sign/verify_seconds`, `build_log_seconds`: std lớn,
  CI 95% rộng (vd. n=10000 RSA build_log mean 11.7s ± 1.1s, CI95 [8.9, 14.5]).
- **Kết luận chắc**: Ed25519 ký nhanh hơn RSA rõ ràng (sign_per_record: 0.22 ms
  Ed25519 vs 1.12 ms RSA ở n=10000, không chồng CI).
- **Chưa kết luận chắc** về verify chữ ký (RSA vs Ed25519): CI chồng lấn ở vài
  tổ hợp → cần nhiều lần chạy hơn.

## Trạng thái chức năng

| # | Chức năng | Trạng thái |
|---|---|---|
| 1 | Cấu trúc + scaffold | ✅ |
| 2 | SHA-256 + RSA-2048/Ed25519 | ✅ 23 test |
| 3 | Record + ký/verify | ✅ 15 test |
| 4 | Merkle + inclusion proof (RFC 6962) | ✅ 19 test |
| 5 | Consistency proof (RFC 6962) | ✅ 15 test (khớp 3 ví dụ RFC) |
| 6 | Append-only log + signed checkpoint | ✅ 15 test |
| 7 | Storage JSONL (phát hiện sửa file) | ✅ 10 test |
| 8 | Verifier + 9 tình huống giả mạo | ✅ 13 + 9 test |
| 9 | Baseline (RSA) + variant (Ed25519) | ✅ |
| 10 | Thực nghiệm + số liệu thật | ✅ |
| 11 | README + design + assumptions | ✅ |
| 12 | **Phân tích bài báo** (DOI 10.1093/cybsec/tyaf005, ≥5 hạn chế) | ✅ `docs/paper_analysis.md` |
| 13 | **RQ + giả thuyết + đối tượng đánh giá** | ✅ `docs/research_questions.md` |
| 14 | **Threat model + statement an toàn/đạo đức** | ✅ `docs/threat_model.md` |
| 15 | **≥3 lần chạy + mean/std/CI** (độ ổn định) | ✅ `summary_runs.csv`, `summary_stats.csv` |

**Tổng test: 123 passed, 0 failed** (chạy thật).

## Tái lập

- Thư viện pin trong `requirements.txt`; đầu vào sinh bằng `seed=42` (`gen_input.py`).
- Kết quả: `data/results/*.csv`, `summary.json`, `summary_runs.csv`, `summary_stats.csv`.
- Log: `logs/run_all_*.log`.
- Tái lập: `python -m experiments.run_all --scales 100 1000 10000 --runs 3 --reset --no-files`.
  Metric cấu trúc (proof size, chữ ký, tamper) ổn định; timing phụ thuộc máy.

## Giới hạn (minh bạch)

- Nguyên triển khai **giáo dục** của RFC 6962, không phải sản xuất (thiếu
  gossip, monitor phân tán, lưu trữ phân tán).
- **Không** tuyên bố "bảo mật tuyệt đối" hay "tốt hơn bài báo". Cơ chế tamper-
  evidence đã được 9/9 test + 36/36 thực nghiệm + 100% trên 3 lần chạy kiểm chứng.
- Bài báo nền là **định tính** (phỏng vấn) → ánh xạ kết quả là khái niệm, không
  số-đối-số (xem `docs/paper_analysis.md`).
- Timing có phương sai; 3 lần chạy đủ để khẳng định metric cấu trúc, chưa đủ cho
  CI chặt của timing.

## Phạm vi giữa kì (chưa làm, dành cho cuối kì)

- Báo cáo 20-30 trang, slide/video, demo đóng gói, ablation đầy đủ, full env
  lock (pip freeze hash) — đây là hạng mục cuối kì, chưa làm theo yêu cầu
  "mức bình thường" của bài giữa kì.
