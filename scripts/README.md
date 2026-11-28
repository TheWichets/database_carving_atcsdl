# scripts

Toàn bộ mã Python của `dbcarve` (Python 3.8+, chỉ dùng thư viện chuẩn). Chạy từ thư mục gốc của repo, ví dụ
`python scripts/01_detect_deleted_records.py ...`.

## Các script phát hiện (01–05)

Cả năm script đều nhận các tham số chung sau:

| tham số | ý nghĩa |
|---|---|
| `--config` | tệp JSON mô tả bảng, chỉ mục và layout khối (bắt buộc) |
| `--datafile` | **bản sao** tệp dữ liệu Oracle `.DBF` (bắt buộc) |
| `--audit-log` | nhật ký kiểm toán xuất từ `DBA_AUDIT_TRAIL` (CSV có cột `SQL_TEXT`) hoặc tệp `.sql` (bắt buộc) |
| `--json FILE` | ghi thêm toàn bộ kết quả ra tệp JSON |
| `--no-scan-free` | không quét chữ ký trong vùng trống của khối (chỉ đọc các hàng có trong row directory) |

Các lệnh trong nhật ký có `RETURNCODE` khác 0 (thất bại) được bỏ qua tự động vì không làm thay đổi dữ liệu.

| script | thuật toán (Wagner 2017) | phát hiện | tham số riêng |
|---|---|---|---|
| `01_detect_deleted_records.py` | Thuật toán 1 | **DELETE** bị che giấu: bản ghi đã xóa (cờ D hoặc còn trong vùng trống) không khớp `WHERE` của lệnh DELETE nào trong nhật ký | – |
| `02_detect_inserted_records.py` | Thuật toán 2 | **INSERT** bị che giấu: bản ghi hoạt động không có lệnh INSERT/baseline tương ứng; báo thêm byte dư của bản ghi bị ghi đè | `--baseline CSV`, `--replay-log` |
| `03_detect_updated_records.py` | Thuật toán 3 | **UPDATE** bị che giấu: ghép bản ghi cũ/mới (cùng khóa hoặc cùng ROWID), liệt kê cột thay đổi | `--baseline CSV`, `--replay-log`, `--use-index` |
| `04_index_overwritten_records.py` | Mục "Indexes" | bản ghi đã bị ghi đè nhưng còn dấu vết trong chỉ mục, dựng lại thành bản ghi một phần như `(9, ?, ?, ?, ?, 12000000)` | – (cần mục `indexes` trong cấu hình) |
| `05_detect_readonly_queries.py` | Thuật toán 4 | **SELECT** bị che giấu: mẫu quét toàn bộ bảng và trang chỉ mục trong bộ đệm của ảnh RAM | `--memory-dump FILE` (bắt buộc), `--tail-min N` (mặc định 4), `--full-threshold X` (mặc định 0.9) |

Ý nghĩa các tham số riêng:
- `--baseline`: CSV (dòng đầu là tên cột) chứa các bản ghi hợp lệ có từ trước khi bật kiểm toán. Không có tệp này, các bản ghi đó bị báo là INSERT bị che giấu.
- `--replay-log`: phát lại INSERT/UPDATE/DELETE trong nhật ký lên trên baseline để tạo bảng *kỳ vọng*, rồi so với dữ liệu thật. (Phần mở rộng, không có trong bài báo gốc.)
- `--use-index`: bổ sung bản ghi một phần dựng từ mục chỉ mục cũ, cần cho UPDATE tại chỗ vì Oracle chỉ giữ giá trị cũ trong undo.
- `--tail-min`, `--full-threshold`: ngưỡng heuristic nhận diện quét toàn bộ bảng trong script 05.

Thứ tự khuyến nghị: `inspect_block.py` (kiểm chứng layout) → 01 → 02 → 03 → 04 → 05.

### Cách đọc kết quả
Mỗi bản ghi được in kèm `BLOCK`, `SLOT` (chính là hai thành phần cuối của ROWID) và trạng thái:
`active` (đang hoạt động), `deleted` (có cờ xóa), `unallocated` (tìm thấy bằng quét chữ ký trong vùng trống),
`partial` (dựng một phần từ chỉ mục, cột chưa biết hiển thị là `?`). Mục "UNATTRIBUTED / UNACCOUNTED" là bằng chứng nhật ký đã bị can thiệp;
mục "INDETERMINATE" nghĩa là một lệnh trong nhật ký (dùng biến bind, hàm) không đánh giá được nên chưa kết luận.

## Module dùng chung

| tệp | vai trò |
|---|---|
| `oracle_blocks.py` | đọc khối Oracle: header, row directory, hàng, kiểu `NUMBER`/`DATE`/`VARCHAR2`, quét chữ ký vùng trống, byte dư, mục chỉ mục (`carve_table`, `carve_index`) |
| `sqllog.py` | nạp nhật ký kiểm toán, phân tích SELECT/INSERT/UPDATE/DELETE, đánh giá điều kiện `WHERE` ba trị (đúng / sai / không xác định) |
| `algos.py` | Thuật toán 1–4, ghép UPDATE, dựng bản ghi một phần từ chỉ mục |
| `common_cli.py` | nạp cấu hình, tham số dòng lệnh chung, in bảng kết quả, đọc baseline |

## Công cụ phụ trợ

| script | cách dùng | mục đích |
|---|---|---|
| `inspect_block.py` | `python scripts/inspect_block.py <DBF> <số khối>` | in header, row directory và hexdump của một khối để **đối chiếu với** `ALTER SYSTEM DUMP DATAFILE`; chạy đầu tiên trên tệp thật |
| `make_demo_data.py` | `python scripts/make_demo_data.py demo` | sinh tệp dữ liệu giả lập, ảnh RAM, nhật ký, baseline và cấu hình trong thư mục `demo/` để thử mà không cần Oracle |
| `dump_process_memory.py` | `sudo python3 scripts/dump_process_memory.py <pid> <file>` | (Linux, root) ghi bộ nhớ đọc được của một tiến trình Oracle ra tệp cho script 05; tùy chọn `--max-region-mb` |

## Tệp cấu hình (JSON)

```json
{
  "charset": "utf-8",
  "table": {
    "owner": "SYSTEM", "name": "NHANVIEN", "data_object_id": 73037, "key_column": "ID_NHANVIEN",
    "columns": [ {"name": "ID_NHANVIEN", "type": "NUMBER"},
                 {"name": "HO", "type": "VARCHAR2", "max_len": 50}, ... ]
  },
  "indexes": [ {"name": "PK_NHANVIEN", "columns": ["ID_NHANVIEN"], "data_object_id": 73038} ],
  "layout": { "block_size": 8192 }
}
```
- Kiểu cột hỗ trợ: `VARCHAR2`, `CHAR`, `NUMBER`, `DATE`. Thứ tự cột phải đúng thứ tự trong bảng.
- `data_object_id` lấy từ `dba_objects`; nên điền để chỉ quét đúng đoạn dữ liệu (đặc biệt khi bảng nằm trong tablespace `SYSTEM`).
- `layout` cho phép ghi đè các offset của khối nếu không khớp với kết quả `inspect_block.py` (xem docstring đầu `oracle_blocks.py`).

## Lưu ý
- Cấu trúc khối dữ liệu Oracle không được công bố; hãy kiểm chứng layout trên tệp của bạn trước khi tin vào kết quả.
- Chưa xử lý hàng bị phân mảnh (chained/migrated), LOB, nén, TDE.
- Kết quả là bằng chứng về sự không nhất quán giữa nhật ký và lưu trữ, không xác định người thực hiện.
