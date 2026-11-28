# docker

Môi trường thử nghiệm Oracle Database **19c** cho thực nghiệm Chương 3 (`SYSTEM.NHANVIEN`, PDB `ORCLPDB1`, kiểm toán truyền thống).

## 1. Build image (một lần)
Oracle không phát hành sẵn image 19c; hãy build từ script của Oracle (trên Windows dùng WSL 2):
```bash
git clone https://github.com/oracle/docker-images.git
cd docker-images/OracleDatabase/SingleInstance/dockerfiles
# tải LINUX.X64_193000_db_home.zip từ oracle.com vào thư mục ./19.3.0/
./buildContainerImage.sh -v 19.3.0 -e -o "--build-arg BASE_IMAGE=oraclelinux:8 --ulimit nofile=65536:65536"      # -e = Enterprise Edition -> tag oracle/database:19.3.0-ee
docker images | grep oracle/database
```

## 2. Khởi động
```bash
cd dbcarve/docker
cp .env.example .env            # đặt ORACLE_PASSWORD
docker compose up -d
docker compose logs -f oracle   # chờ "DATABASE IS READY TO USE!" (10-20 phút lần đầu)
docker ps                       # STATUS chuyển thành (healthy)
```
`init/01_setup.sql` chạy một lần sau khi tạo CSDL: đặt `AUDIT_TRAIL=DB,EXTENDED` (tham số tĩnh), tạo `USER1`,
`SYSTEM.NHANVIEN` với 10 bản ghi nền và hai chỉ mục.

default password

```bash
docker exec -i oracle19c sqlplus "sys/Oracle_123@//localhost:1521/ORCLCDB as sysdba" @/opt/oracle/scripts/setup/setup.sql # Default password là Oracle_123
```
## 3. Khởi động lại một lần để bật kiểm toán
```bash
docker restart oracle19c        # chờ healthy trở lại
docker exec -it oracle19c sqlplus system/Oracle_123@//localhost:1521/ORCLPDB1
```
```sql
SHOW PARAMETER audit_trail;            -- DB, EXTENDED
SELECT COUNT(*) FROM system.nhanvien;  -- 10
```

## 4. Chạy thực nghiệm
Git Bash/WSL/Linux: `./run_experiment.sh`. Trên PowerShell thường:
```powershell
docker exec -i oracle19c sqlplus -s system/Oracle_123@//localhost:1521/ORCLPDB1 "@/sql/attack.sql"
docker exec -i oracle19c sqlplus -s system/Oracle_123@//localhost:1521/ORCLPDB1 "@/sql/export_evidence.sql"
docker exec -it oracle19c sqlplus -s system/Oracle_123@//localhost:1521/ORCLPDB1
#   SELECT file_name FROM dba_data_files WHERE tablespace_name='SYSTEM';
docker cp oracle19c:<file_name> evidence\SYSTEM01.DBF
```
Kết quả trong `docker/evidence/`: `audit.csv`, `object_ids.csv`, `rowids.csv`, `SYSTEM01.DBF`.

## 5. Chạy carving
Điền các object id vào `examples/nhanvien_config.json`, rồi từ thư mục gốc của repo:
```
python scripts/inspect_block.py docker/evidence/SYSTEM01.DBF <blk lấy từ rowids.csv>   # kiểm chứng cấu trúc khối trước
python scripts/03_detect_updated_records.py --config examples/nhanvien_config.json \
    --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv \
    --baseline examples/nhanvien_baseline.csv --replay-log --use-index
```

## Dump RAM (script 05)
Máy chủ Linux, quyền root: `docker top oracle19c -eo pid,comm | grep ora_dbw`, sau đó
`sudo python3 scripts/dump_process_memory.py <pid> docker/evidence/memory.dump`. Docker Desktop trên Windows/macOS chạy Oracle trong
máy ảo, nên cần thực hiện bên trong máy ảo đó.

## Xử lý sự cố
- Script khởi tạo chỉ chạy ở lần khởi động đầu với volume trống. Sau khi sửa: `docker compose down -v && docker compose up -d` (xóa CSDL).
- `/evidence` phải ghi được bởi user `oracle` trong container (uid 54321): trên Linux chạy `chmod 777 docker/evidence`.
- Container thoát ngay khi khởi động: cấp cho Docker/WSL ít nhất 4 GB RAM (`%UserProfile%\.wslconfig`).
- `ORA-01017`: mật khẩu khác với `.env`. Cổng bị chiếm: đổi `ORACLE_PORT`.
- `docker/.env` và `docker/evidence/` bị git bỏ qua. Chưa kiểm thử với container thật: hãy báo lỗi nếu có ở lần khởi động đầu tiên.

## Reset Experiment to pre-init
```bash
cd ~/Documents/dbcarve/database_carving_atcsdl/docker
docker exec -i oracle19c sqlplus -s / as sysdba <<'SQL'
ALTER SYSTEM RESET audit_trail SCOPE=SPFILE SID='*';
ALTER SESSION SET CONTAINER = ORCLPDB1;
BEGIN EXECUTE IMMEDIATE 'DROP TABLE system.nhanvien PURGE'; EXCEPTION WHEN OTHERS THEN NULL; END;
/
BEGIN EXECUTE IMMEDIATE 'DROP USER user1 CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;
/
DELETE FROM sys.aud$;
COMMIT;
EXIT
SQL
sudo rm -rf evidence/*
docker restart oracle19c
```