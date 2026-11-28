# examples

Các tệp cho thực nghiệm Oracle 19c mô tả ở Chương 3 của báo cáo (`SYSTEM.NHANVIEN`, tệp dữ liệu `SYSTEM01.DBF`).

| tệp | mục đích |
|---|---|
| `nhanvien_config.json` | cấu trúc bảng cho các script carving; điền `data_object_id` (bảng và chỉ mục) lấy từ `dba_objects` |
| `nhanvien_baseline.csv` | 10 bản ghi được nạp trước khi bật kiểm toán (để không bị báo là INSERT bị che giấu) |

```bash
python scripts/03_detect_updated_records.py --config examples/nhanvien_config.json --datafile evidence/SYSTEM01.DBF \
    --audit-log evidence/audit.csv --baseline examples/nhanvien_baseline.csv --replay-log --use-index
```
Không commit tệp dữ liệu thật, ảnh bộ nhớ, bản xuất nhật ký kiểm toán hoặc script chứa mật khẩu.
