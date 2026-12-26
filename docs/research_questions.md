# Câu hỏi nghiên cứu, giả thuyết, đối tượng đánh giá (phạm vi đồ án)

## Bối cảnh

Đồ án xây nguyên mẫu transparency log kiểu blockchain (RFC 6962) cho build
artifact, verify inclusion/consistency proof. Đây là phần kỹ thuật, bổ sung cho
bài báo nền (xem `paper_analysis.md`, phía "người").

## Câu hỏi nghiên cứu (RQ)

- **RQ1**: Có thể xây append-only transparency log cho build artifact bằng Merkle
  tree (RFC 6962) với inclusion proof **hiệu quả** (kích thước/thời gian O(log n))
  không?
- **RQ2**: Đổi chữ ký RSA-2048 sang Ed25519 ảnh hưởng thế nào tới kích thước chữ
  ký, thời gian ký/verify, throughput?
- **RQ3**: Hệ thống phát hiện được những kiểu sửa đổi/giả mạo log nào, với chi phí
  (thời gian) bao nhiêu, ở các quy mô khác nhau?

## Giả thuyết

- **H1** (proof scale): inclusion/consistency proof có kích thước O(log n) → tăng
  chậm theo số entry (kỳ vọng 100→~220 B, 10000→~430 B).
- **H2** (chữ ký): Ed25519 cho chữ ký **nhỏ hơn** (64 vs 256 B) và **ký nhanh
  hơn** RSA-2048; verify có thể **không** nhanh hơn (phụ thuộc thư viện).
- **H3** (tamper): mọi kiểu sửa đổi record/proof/root, hoán đổi/chèn entry, ký
  sai key đều bị phát hiện (tỷ lệ 100%).

## Đối tượng đánh giá

- **Hệ thống**: nguyên mẫu transparency log (Python, 6 module).
- **Biến thể**: baseline RSA-2048 PSS vs variant Ed25519.
- **Quy mô**: n = 100, 1000, 10000 (seed = 42, cố định).
- **Chỉ số**: kích thước proof, thời gian verify (inclusion/consistency/chữ ký),
  phát hiện sửa đổi (tỷ lệ + thời gian), throughput, kích thước + thời gian chữ ký.
- **Đối tượng KHÔNG đánh giá**: production readiness, gossip/monitor phân tán,
  tích hợp CI/CD thật, hiệu năng trên phần cứng chuyên dụng.

## Tiêu chí thành công

- Inclusion + consistency proof verify đúng, khớp RFC 6962 (có test vector).
- 100% phát hiện trên 9 kịch bản giả mạo.
- Đo được 6 chỉ số ở 3 scale; chạy ≥3 lần để đánh giá độ ổn định.

## Kiểm định giả thuyết

- H1: đối chiếu proof size thực đo với O(log n) qua 3 scale.
- H2: so sánh RSA vs Ed25519 (cùng n); dùng ≥3 lần chạy + mean/std/CI.
- H3: tỷ lệ detected đếm trực tiếp (9 kịch bản × ≥3 lần chạy).
