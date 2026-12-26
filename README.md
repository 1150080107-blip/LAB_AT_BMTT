# DT109 — Xác thực provenance phần mềm bằng transparency log kiểu blockchain

Báo cáo giữa kỳ môn **An toàn Bảo mật Mạng máy tính (ATBMMT)**.

Đề tài xây dựng một hệ thống transparency log cho build artifact phần mềm, dùng Merkle tree theo chuẩn RFC 6962 và chữ ký số để kiểm tra xem artifact có bị ai chỉnh sửa sau khi build hay không.

**Sinh viên**: Lê Thị Hoài My — MSSV: 1150080107 — Lớp: 11CNPM2

**GitHub**: https://github.com/1150080107-blip/LAB_AT_BMTT

---

## Tóm tắt nhanh

- Hệ thống gồm 6 module Python, có 123 test tự động, tất cả đều pass.
- Thực nghiệm đo 6 chỉ số trên 3 quy mô (100, 1000, 10000 bản ghi), chạy 3 lần độc lập.
- Phát hiện 100% các kiểu tấn công giả mạo trên 9 kịch bản khác nhau.
- So sánh hai thuật toán chữ ký RSA-2048 và Ed25519 với số liệu thực tế.

---

## Yêu cầu

- Python 3.11 trở lên (đã thử trên Python 3.13.2, Windows)
- Hệ điều hành: Windows (PowerShell). Nếu dùng Linux/macOS thì đổi `.\.venv\Scripts\` thành `./.venv/bin/`

---

## Cài đặt

Mở PowerShell trong thư mục project rồi chạy từng lệnh:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Nếu bước 2 báo lỗi Execution Policy thì chạy thêm lệnh này trước:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Thư viện cần thiết (đã pin phiên bản trong requirements.txt):

| Thư viện | Phiên bản | Dùng để làm gì |
|---|---|---|
| cryptography | 43.0.1 | RSA-2048, Ed25519, chữ ký số |
| PyYAML | 6.0.2 | Đọc file cấu hình |
| pytest | 8.3.3 | Chạy test |
| pytest-cov | 5.0.0 | Đo coverage |

---

## Chạy test

```powershell
python -m pytest -v
```

Kết quả mong đợi: **123 passed, 0 failed**

Nếu muốn chỉ chạy phần test giả mạo:

```powershell
python -m pytest tests/test_tamper.py -v
```

---

## Chạy thực nghiệm

Bước 1 — Sinh dữ liệu đầu vào (seed=42, chạy lại sẽ ra cùng dữ liệu):

```powershell
python -m experiments.gen_input --n 100
python -m experiments.gen_input --n 1000
python -m experiments.gen_input --n 10000 --no-files
```

Bước 2 — Chạy toàn bộ thực nghiệm 3 lần:

```powershell
python -m experiments.run_all --scales 100 1000 10000 --runs 3 --reset --no-files
```

Kết quả lưu trong `data/results/` gồm các file CSV và JSON.

---

## Chạy demo

```powershell
python demo.py
```

Demo này tạo 1 file artifact thật, tính SHA-256, ký bằng RSA-2048, append vào log, verify và thử giả mạo. Kết quả sẽ thấy `VERIFY PASSED` và `VERIFY FAILED — TAMPER DETECTED`.

---

## Cấu trúc thư mục

```
ATBMMT/
├── src/provenance_log/     # 6 module chính
│   ├── crypto.py           # SHA-256, RSA-2048, Ed25519
│   ├── record.py           # ArtifactRecord, ký/verify bản ghi
│   ├── merkle.py           # Merkle tree, inclusion proof, consistency proof
│   ├── log.py              # Append-only log, signed checkpoint
│   ├── verifier.py         # Kiểm tra chữ ký + proof + trust anchor
│   └── storage.py          # Lưu/đọc JSONL
├── tests/                  # 123 test tự động
├── experiments/            # Script đo lường hiệu suất
├── data/
│   ├── input/              # Dữ liệu artifact (seed=42)
│   └── results/            # Kết quả thực nghiệm CSV/JSON
├── docs/                   # Tài liệu phân tích bài báo, RQ, threat model
├── config/default.yaml     # Cấu hình hệ thống
├── demo.py                 # Script demo
└── requirements.txt        # Thư viện + phiên bản
```

---

## Kết quả thực nghiệm chính

| n | Thuật toán | Chữ ký | Ký/bản ghi | Proof (inclusion) | Tamper |
|---:|---|---:|---:|---:|---:|
| 100 | RSA-2048 | 256 B | 0.34 ms | 219 B | 6/6 |
| 100 | Ed25519 | 64 B | 0.05 ms | 219 B | 6/6 |
| 10000 | RSA-2048 | 256 B | 1.12 ms | 429 B | 6/6 |
| 10000 | Ed25519 | 64 B | 0.22 ms | 429 B | 6/6 |

Proof size tăng theo O(log n) — khớp lý thuyết RFC 6962.
Ed25519 chữ ký nhỏ hơn RSA 4 lần, ký nhanh hơn khoảng 5 lần.
Tamper detection đạt 100% trên 3 lần chạy độc lập.

---

## Tài liệu tham khảo chính

- Bài báo nền: Assal et al. (2025), "Software Security in Practice: Knowledge and Motivation", Journal of Cybersecurity. DOI: 10.1093/cybsec/tyaf005
- Chuẩn kỹ thuật: RFC 6962 — Certificate Transparency

---

## Lưu ý khi chạy trên Windows

Trên máy này `python` không có trên PATH toàn cục, chỉ có `py`. Sau khi kích hoạt `.venv` thì dùng `python` bình thường được. Nếu chưa kích hoạt thì dùng `.\.venv\Scripts\python.exe` thay cho `python`.
