# Tài liệu thiết kế (design.md)

> **Giai đoạn 0**: bản tóm tắt ngắn. Sẽ mở rộng ở Giai đoạn 11.

## Mục tiêu

Xác thực provenance phần mềm bằng transparency log kiểu blockchain:
append-only log cho build artifacts, Merkle tree (RFC 6962) cho inclusion/
consistency proof, chữ ký số cho nguồn gốc.

## Kiến trúc (6 module)

| Module | Trách nhiệm | Giai đoạn |
|---|---|---|
| `crypto` | SHA-256 + RSA-2048/Ed25519 | 1 |
| `record` | ArtifactRecord + ký/verify | 2 |
| `merkle` | Merkle tree + 2 loại proof | 3-4 |
| `log` | Append-only log + checkpoint | 5 |
| `storage` | JSONL save/load | 6 |
| `verifier` | Facade kiểm tra + trust anchor | 7 |

## Baseline vs Biến thể

- **Baseline**: RFC 6962 + RSA-2048 (PSS).
- **Biến thể**: thay RSA bằng Ed25519 (giữ các thành phần khác).
  Lý do: Ed25519 là chuẩn thực tế hiện đại (Sigstore/Cosign dùng). So sánh
  sẽ cho số liệu về kích thước chữ ký (256 vs 64 bytes) và thời gian ký/verify.

## Quy ước băm (RFC 6962)

```
leaf_hash = SHA256(0x00 || canonical_bytes(record))
node_hash = SHA256(0x01 || left_hash || right_hash)
```

Domain separation (0x00 leaf, 0x01 node) chống second preimage attack giữa
leaf và internal node.

## Trust anchor

Verify Merkle proof chỉ chứng minh "leaf thuộc root". Để chống giả mạo hoàn
toàn, root phải đối chiếu với signed checkpoint (monitor key). Đây là cơ chế
chống kịch bản "kẻ tấn công tạo root giả + proof giả khớp root giả".

## Chỉ số thực nghiệm (yêu cầu #7 + chốt phương án)

1. Kích thước proof (inclusion + consistency).
2. Thời gian xác minh (proof).
3. Phát hiện sửa đổi (tỷ lệ phát hiện theo loại tamper).
4. Throughput append (entry/giây).
5. Thời gian ký/xác minh chữ ký (RSA vs Ed25519).
6. Kích thước chữ ký (RSA vs Ed25519).

Quy mô: 100 → 1.000 → 10.000 bản ghi. Seed cố định = 42.
