# Giả định và mục cần xác nhận với giảng viên

## Giả định đã chốt (theo xác nhận của sinh viên)

1. **Artifact**: dùng tệp mẫu thật và tính SHA-256 từ nội dung tệp.
2. **Baseline**: append-only transparency log, Merkle tree theo RFC 6962,
   chữ ký RSA-2048 (PSS).
3. **Biến thể**: thay RSA bằng Ed25519, giữ nguyên các thành phần khác.
4. **Chức năng bắt buộc**: ký & xác minh bản ghi, append-only log, Merkle
   root, inclusion proof, consistency proof, signed checkpoint, kiểm thử
   giả mạo.
5. **Thực nghiệm**: bắt đầu 100 bản ghi, tăng lên 1.000 và 10.000 nếu ổn.
   KHÔNG tự tạo số liệu.
6. **Chỉ số**: kích thước proof, thời gian xác minh, phát hiện sửa đổi,
   throughput; thêm thời gian ký/verify chữ ký và kích thước chữ ký khi so
   RSA vs Ed25519.
7. **Công cụ**: Python, `hashlib`, `cryptography`, `pytest`.
8. **Lưu trữ**: cấu hình (`config/`), log chạy (`logs/`), kết quả CSV/JSON
   (`data/results/`), README hướng dẫn tái lập.

## Giả định kỹ thuật bổ sung (cần lưu ý)

- **Trust anchor**: giả định monitor phát hành "signed checkpoint" (root đã
  ký). Verifier đối chiếu root với trust anchor. Đây là cơ chế chống "root giả
  + proof giả". Sẽ triển khai đơn giản hoá ở Giai đoạn 7.
- **Môi trường**: Python 3.13.2 trên Windows + PowerShell (qua `py` launcher).
  Dùng venv `.venv` để cô lập. Trên Linux/macOS cần đổi `.\.venv\Scripts\`
  thành `./.venv/bin/`.
- **SHA-256**: dùng `hashlib` (stdlib, không tự cài đặt thuật toán băm).
- **Chữ ký**: dùng `cryptography` (binding OpenSSL) — không tự cài đặt RSA/Ed25519.
  Tự viết crypto nguyên thuỷ là rủi ro bảo mật, không phù hợp cho đồ án môn
  bảo mật.

## ĐANG CHỜ GIẢNG VIÊN XÁC NHẬN

1. **Tên bài báo** để viết `docs/paper_analysis.md` (yêu cầu #10: phân tích
   ≥5 hạn chế hoặc vấn đề tái lập của bài báo được giảng viên chỉ định).
   → Cần: tên bài + tác giả (hoặc file PDF). Chưa viết nội dung phân tích cho
   đến khi có thông tin này (không bịa hạn chế).
