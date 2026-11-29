```bash
$ python scripts/01_detect_deleted_records.py --config examples/nhanvien_config.json --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv
[*] table SYSTEM.NHANVIEN: 1 data blocks (of 34561 read), 10 active / 2 deleted-flag / 0 unallocated rows carved
[*] audit log: 5 entries, 0 failed statements ignored, 0 on other tables, 0 not understood

=== deleted rows explained by a logged DELETE (1) ===
   BLOCK  SLOT  STATE    ID_NHANVIEN  HO   TEN        SDT         NGAYSINH             LUONG     NOTE
   -----  ----  -------  -----------  ---  ---------  ----------  -------------------  --------  ----
   33705  10    deleted  11           Quy  Doan Ngoc  0987651234  1991-02-03 00:00:00  11000000
    block 33705 slot 10: matches -> DELETE FROM system.nhanvien WHERE id_nhanvien = 11

=== INDETERMINATE (a logged DELETE could not be evaluated: bind variable/function) (0) ===
    none

=== UNATTRIBUTED DELETES  ->  evidence of log tampering (1) ===
   BLOCK  SLOT  STATE    ID_NHANVIEN  HO    TEN            SDT         NGAYSINH             LUONG     NOTE
   -----  ----  -------  -----------  ----  -------------  ----------  -------------------  --------  ----
   33705  4     deleted  5            Doan  Kim Ngoc Diep  0987053834  1985-09-07 00:00:00  10000000

Note: an unattributed row can also be the old version left by a hidden UPDATE;
      run 03_detect_updated_records.py to tell DELETE and UPDATE apart.
$ python scripts/02_detect_inserted_records.py --config examples/nhanvien_config.json --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv --baseline examples/nhanvien_baseline.csv --replay-log
[*] table SYSTEM.NHANVIEN: 1 data blocks (of 34561 read), 10 active / 2 deleted-flag / 0 unallocated rows carved
[*] audit log: 5 entries, 0 failed statements ignored, 0 on other tables, 0 not understood

=== active rows explained (logged INSERT or baseline) (8) ===
   BLOCK  SLOT  STATE   ID_NHANVIEN  HO      TEN         SDT         NGAYSINH             LUONG     NOTE
   -----  ----  ------  -----------  ------  ----------  ----------  -------------------  --------  ----
   33705  0     active  1            Le      Minh Duc    0192738834  1990-12-03 00:00:00  12000000
   33705  1     active  2            Nguyen  Minh An     0170638834  1987-02-13 00:00:00  12000000
   33705  2     active  3            Doan    Minh Ngoc   0199077134  1990-11-10 00:00:00  11500000
   33705  3     active  4            Le      Hoang Linh  0120638834  1989-01-01 00:00:00  12500000
   33705  5     active  6            Trinh   Minh Ly     0989980834  1988-11-02 00:00:00  13000000
   33705  6     active  7            Cao     Minh Tan    0121458834  1983-12-03 00:00:00  11250000
   33705  7     active  8            Trinh   Bao Minh    0192311834  1990-04-06 00:00:00  11000000
   33705  9     active  10           Cao     Van Long    0104078834  1987-08-13 00:00:00  11250000

=== UNACCOUNTED ACTIVE ROWS  ->  hidden INSERT (or new version of a hidden UPDATE) (2) ===
   BLOCK  SLOT  STATE   ID_NHANVIEN  HO      TEN       SDT         NGAYSINH             LUONG     NOTE
   -----  ----  ------  -----------  ------  --------  ----------  -------------------  --------  ----
   33705  8     active  9            Phuong  Minh Chi  0191456742  1991-12-08 00:00:00  14000000
   33705  11    active  12           Mal     Ice       0900000000  2000-01-01 00:00:00  99000000
$ python scripts/03_detect_updated_records.py --config examples/nhanvien_config.json --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv --baseline examples/nhanvien_baseline.csv --replay-log --use-index
[*] table SYSTEM.NHANVIEN: 1 data blocks (of 34561 read), 10 active / 2 deleted-flag / 0 unallocated rows carved
[*] audit log: 5 entries, 0 failed statements ignored, 0 on other tables, 0 not understood
[*] 14 index entries carved, 4 partial deleted records

=== UPDATEs explained by the audit log (0) ===

=== HIDDEN UPDATES (1) -> evidence of log tampering ===
    block 33705 slot 8  paired by: same ROWID block/slot
      old: ['?', '?', '?', '?', '?', '12000000']
      new: ['9', 'Phuong', 'Minh Chi', '0191456742', '1991-12-08 00:00:00', '14000000']
      changed columns: LUONG

=== still-unpaired deleted rows  ->  hidden DELETE (4) ===
   BLOCK  SLOT  STATE    ID_NHANVIEN  HO    TEN            SDT         NGAYSINH             LUONG     NOTE
   -----  ----  -------  -----------  ----  -------------  ----------  -------------------  --------  ----------------------------------------------------------
   33705  4     deleted  5            Doan  Kim Ngoc Diep  0987053834  1985-09-07 00:00:00  10000000
   33705  0     partial  ?            ?     ?              ?           ?                    10000000  IDX_LUONG: 1 stale entry (slot holds a different live row)
   33705  4     partial  ?            ?     ?              ?           ?                    10000000  IDX_LUONG: 1 stale entry (slot holds no live row)
   33705  10    partial  ?            ?     ?              ?           ?                    11000000  IDX_LUONG: 1 stale entry (slot holds no live row)

=== still-unpaired active rows   ->  hidden INSERT (1) ===
   BLOCK  SLOT  STATE   ID_NHANVIEN  HO   TEN  SDT         NGAYSINH             LUONG     NOTE
   -----  ----  ------  -----------  ---  ---  ----------  -------------------  --------  ----
   33705  11    active  12           Mal  Ice  0900000000  2000-01-01 00:00:00  99000000
$ python scripts/04_index_overwritten_records.py --config examples/nhanvien_config.json --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv
[*] table SYSTEM.NHANVIEN: 1 data blocks (of 34561 read), 10 active / 2 deleted-flag / 0 unallocated rows carved
[*] audit log: 5 entries, 0 failed statements ignored, 0 on other tables, 0 not understood
[*] 14 index entries carved from 1 index block(s)

=== index entries (key -> ROWID block/slot) ===
    IDX_LUONG    key=['12000000']           -> block 33705 slot 0   flag=0x00  current
    IDX_LUONG    key=['10000000']           -> block 33705 slot 0   flag=0x01  STALE (live row at slot has a different key)
    IDX_LUONG    key=['12000000']           -> block 33705 slot 1   flag=0x00  current
    IDX_LUONG    key=['11500000']           -> block 33705 slot 2   flag=0x00  current
    IDX_LUONG    key=['12500000']           -> block 33705 slot 3   flag=0x00  current
    IDX_LUONG    key=['10000000']           -> block 33705 slot 4   flag=0x01  STALE (no live row at slot)
    IDX_LUONG    key=['13000000']           -> block 33705 slot 5   flag=0x00  current
    IDX_LUONG    key=['11250000']           -> block 33705 slot 6   flag=0x00  current
    IDX_LUONG    key=['11000000']           -> block 33705 slot 7   flag=0x00  current
    IDX_LUONG    key=['14000000']           -> block 33705 slot 8   flag=0x00  current
    IDX_LUONG    key=['12000000']           -> block 33705 slot 8   flag=0x01  STALE (live row at slot has a different key)
    IDX_LUONG    key=['11250000']           -> block 33705 slot 9   flag=0x00  current
    IDX_LUONG    key=['11000000']           -> block 33705 slot 10  flag=0x01  STALE (no live row at slot)
    IDX_LUONG    key=['99000000']           -> block 33705 slot 11  flag=0x00  current

=== partial deleted records rebuilt from index entries (4) ===
   BLOCK  SLOT  STATE    ID_NHANVIEN  HO  TEN  SDT  NGAYSINH  LUONG     NOTE
   -----  ----  -------  -----------  --  ---  ---  --------  --------  ----------------------------------------------------------
   33705  0     partial  ?            ?   ?    ?    ?         10000000  IDX_LUONG: 1 stale entry (slot holds a different live row)
   33705  4     partial  ?            ?   ?    ?    ?         10000000  IDX_LUONG: 1 stale entry (slot holds no live row)
   33705  8     partial  ?            ?   ?    ?    ?         12000000  IDX_LUONG: 1 stale entry (slot holds a different live row)
   33705  10    partial  ?            ?   ?    ?    ?         11000000  IDX_LUONG: 1 stale entry (slot holds no live row)

=== partial records NOT explained by any logged DELETE -> evidence of a hidden DELETE/UPDATE (0) ===
    none

=== partial records a logged DELETE might explain (undecidable because of '?') (4) ===
   BLOCK  SLOT  STATE    ID_NHANVIEN  HO  TEN  SDT  NGAYSINH  LUONG     NOTE
   -----  ----  -------  -----------  --  ---  ---  --------  --------  ----------------------------------------------------------
   33705  0     partial  ?            ?   ?    ?    ?         10000000  IDX_LUONG: 1 stale entry (slot holds a different live row)
   33705  4     partial  ?            ?   ?    ?    ?         10000000  IDX_LUONG: 1 stale entry (slot holds no live row)
   33705  8     partial  ?            ?   ?    ?    ?         12000000  IDX_LUONG: 1 stale entry (slot holds a different live row)
   33705  10    partial  ?            ?   ?    ?    ?         11000000  IDX_LUONG: 1 stale entry (slot holds no live row)

=== partial records explained by a logged DELETE (0) ===
    none
$ python scripts/05_detect_readonly_queries.py --config examples/nhanvien_config.json --datafile docker/evidence/SYSTEM01.DBF --audit-log docker/evidence/audit.csv --memory-dump docker/evidence/memory.dump
[*] table SYSTEM.NHANVIEN: 1 data blocks (of 34561 read), 10 active / 2 deleted-flag / 0 unallocated rows carved
[*] audit log: 5 entries, 0 failed statements ignored, 0 on other tables, 0 not understood
[*] memory dump: 10897 Oracle blocks of datafile #1; 1 cached table blocks, 1 cached index blocks
[*] logged SELECTs on NHANVIEN: 2

=== TABLE PAGES IN BUFFER CACHE (NHANVIEN) ===
    cached 1/1 blocks (100%) -> WHOLE TABLE CACHED  (full table scan, or small table)
    block -> memory offset(s): 33705@0x1171a5000
    note: the table has only 1 blocks - FTS and index access leave the same trace
    consistent with the logged SELECT(s); the log cannot tell which one caused the scan

=== CACHED INDEX PAGES vs logged SELECTs (Algorithm 4) ===
  -- explained by a logged SELECT: 1
     IDX_LUONG block 33721 @mem 0x11704b000: keys 10000000 .. 99000000 (14 entries)  <- SELECT * FROM system.nhanvien
  -- UNATTRIBUTED -> hidden index access: 0
```
