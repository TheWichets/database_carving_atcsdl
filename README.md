# database_carving_atcsdl
Tập hợp các python script dùng để carve Oracles data file và RAM cache phục vụ cho báo cáo môn an toàn CSDL

## Vấn đề

Người dùng có đặc quyền (ví dụ DBA) có thể tắt kiểm toán, thực hiện `DELETE` / `UPDATE` / `INSERT`, rồi bật lại.
Khi đó nhật ký kiểm toán không còn gì, nhưng *dữ liệu lưu trữ* vẫn còn dấu vết: bản ghi bị xóa chỉ bị đánh dấu, các mục chỉ mục cũ
tồn tại lâu hơn bản ghi, và các trang đã truy vấn vẫn nằm trong bộ đệm. `dbcarve` tìm các dấu vết đó mà không phụ thuộc vào DBMS
hay nhật ký của nó.


## Các công cụ

| Script | Tham chiếu bài báo | Phát hiện |
|---|---|---|
| `01_detect_deleted_records.py` | Thuật toán 1 | **DELETE** bị che giấu: bản ghi đã xóa mà không lệnh DELETE nào trong nhật ký giải thích được |
| `02_detect_inserted_records.py` | Thuật toán 2 | **INSERT** bị che giấu: bản ghi hoạt động không có INSERT tương ứng, kèm dấu vết ghi đè |
| `03_detect_updated_records.py` | Thuật toán 3 | **UPDATE** bị che giấu: cặp bản ghi cũ/mới và các cột đã thay đổi |
| `04_index_overwritten_records.py` | Mục "Indexes" | Bản ghi bị ghi đè được dựng lại từ mục chỉ mục cũ, ví dụ `(2500, 1, ?)` |
| `05_detect_readonly_queries.py` | Thuật toán 4, Thí nghiệm 5-6 | **SELECT** bị che giấu: mẫu quét toàn bộ bảng và các trang chỉ mục trong RAM |

Các module dùng chung: `oracle_blocks.py` (carving khối/hàng/chỉ mục), `sqllog.py` (bộ phân tích SQL của nhật ký và đánh giá
mệnh đề `WHERE` ba trị), `algos.py` (các thuật toán), `common_cli.py`.

## Yêu cầu

Python 3.8 trở lên, chỉ dùng thư viện chuẩn.

## Cấu trúc dự án

```
scripts/     01_…05_*.py các công cụ phát hiện, oracle_blocks.py sqllog.py algos.py common_cli.py,
             make_demo_data.py, inspect_block.py, dump_process_memory.py
docker/      CSDL Oracle để thử nghiệm (compose, SQL khởi tạo, SQL tấn công + xuất bằng chứng, run_experiment.sh)
examples/    cấu hình, baseline và script tấn công cho thực nghiệm Chương 3
tests/       kiểm thử đầu-cuối (python -m unittest discover -s tests -v)
docs/        tài liệu báo cáo
.github/     workflow CI
```

## Hạn chế (cần đọc)

- **Oracle không công bố cấu trúc khối dữ liệu.** Các offset theo cấu trúc khối 8 KB được mô tả phổ biến và có thể cấu hình
  (mục `"layout"` trong tệp cấu hình). Bộ demo chỉ kiểm chứng *logic*. Hãy so sánh `scripts/inspect_block.py` với
  `ALTER SYSTEM DUMP DATAFILE n BLOCK m` trên tệp của bạn trước khi tin vào kết quả.
- Phải cung cấp cấu trúc bảng. Chưa xử lý hàng bị phân mảnh (chained), LOB, nén và TDE.
- `UPDATE` tại chỗ chỉ để lại bản ghi cũ trong undo; dấu vết thấy được là các byte dư hoặc mục chỉ mục cũ.
- Script 05: quét bảng lớn bằng direct-path bỏ qua bộ đệm; xóa bộ đệm và thời gian làm mất dấu vết; với bảng rất nhỏ, quét toàn bộ
  bảng và truy cập chỉ mục để lại dấu vết giống nhau. Các ngưỡng chỉ là heuristic.
- Kết quả là bằng chứng về sự không nhất quán, không chứng minh được ai thực hiện, và một số tấn công không phát hiện được
  khi các byte cũ đã bị ghi đè.
- `--replay-log` và việc loại trùng bản ghi một phần theo khối là phần mở rộng, không thuộc bài báo gốc.

## Tài liệu tham khảo

- J. Wagner, A. Rasin, B. Glavic, K. Heart, J. Furst, L. Bressan, J. Grier. *Carving database storage to detect and trace
  security breaches.* Digital Investigation 22 (2017) S127–S136.
- J. Wagner, A. Rasin, J. Grier. *Database image content explorer: carving data that does not officially exist.*
  Digital Investigation 18 (2016) S97–S107.