# Threat model + trust boundary + statement an toàn/đạo đức

Mức giữa kì. Phù hợp với `verifier.py` (trust anchor).

## Tài sản (assets)

- Provenance của build artifact: record metadata, `artifact_hash`, chữ ký.
- Merkle root (trust anchor) + checkpoint đã ký.
- File log JSONL.

## Tín chủ / vai trò

- **Builder**: ký record (giữ private key).
- **Log operator**: append entry, phát hành checkpoint.
- **Monitor**: ký checkpoint (giữ trust-anchor key).
- **Verifier**: verify với checkpoint + public key.
- **Attacker**: sửa log, giả root, đổi record/proof, ký sai key, chèn/hoán đổi entry.

## Ranh giới tin cậy (trust boundary)

- **Tin**: public key của monitor (trust anchor) + public key của builder.
- **Không tin**: log operator (hành vi sai → phát hiện qua consistency proof);
  root chưa kiểm tra trust anchor; bất kỳ root nào verifier nhận.
- **Giả định**: monitor **không** bị xâm phạm; private key builder/monitor được
  bảo quản an toàn.

## Tấn công mô hình → cơ chế phát hiện

| Tấn công | Cơ chế phát hiện |
|---|---|
| Sửa nội dung record | Chữ ký record sai |
| Đổi `artifact_hash` | leaf hash đổi → inclusion proof không khớp |
| Ký lại bằng key khác | verify chữ ký sai |
| Hoán đổi 2 entry | root đổi → consistency proof FAIL |
| Chèn entry vào giữa log | root đổi → consistency proof FAIL |
| Sửa root lưu (checkpoint) | chữ ký checkpoint sai → root không vào trust anchor |
| Sửa sibling trong inclusion proof | inclusion verify FAIL |
| Root giả + proof giả khớp root giả | root không trong trust anchor → FAIL |

## Hạn chế của threat model (minh bạch)

- **Không** chống monitor bị xâm phạm (single trust anchor).
- **Không** chống builder ký đúng chữ ký nhưng ghi nội dung sai sự thật (builder
  malicious-but-valid-signature).
- **Không** có gossip → split-view (log cho 2 người 2 root khác nhau) **không**
  phát hiện.
- **Không** chống DOS / tranh chấp tài nguyên.

## Statement an toàn / đạo đức (ràng buộc của đề tài)

- **Dữ liệu**: chỉ dữ liệu tổng hợp (artifact giả, seed = 42) + bài báo công
  khai. **Không** dùng dữ liệu thật/nhạy cảm.
- **Môi trường**: máy cục bộ của sinh viên / máy ảo do nhóm sở hữu. **Không**
  quét hoặc tấn công hệ thống thật.
- **Test giả mạo**: chỉ thực hiện trên log do chính đồ án tạo ra. **Không** tấn
  công hệ thống bên ngoài.
- **Crypto**: dùng thư viện chuẩn (`cryptography`), **không** tự viết thuật toán
  crypto.
- **Dữ liệu cá nhân**: **không** thu thập, **không** đăng tải.
- **Làm sạch secret**: file log/manifest chỉ chứa hash công khai; **không** có
  private key trong repo (keypair sinh runtime trong test, không lưu đĩa).
