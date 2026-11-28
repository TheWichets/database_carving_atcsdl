#!/usr/bin/env python3
"""
make_demo_data.py - builds a SYNTHETIC Oracle-style datafile, RAM dump and audit log that mimic the
NHANVIEN attack of the report (Audit OFF, then UPDATE / DELETE / INSERT). It exists to test the
carving scripts without an Oracle server. The blocks follow the layout documented in
oracle_blocks.py, so it validates the *logic* of the scripts; it does NOT prove that the layout
constants match your Oracle build - check that with scripts/inspect_block.py on a real datafile.

  python scripts/make_demo_data.py demo/
"""
import csv, json, os, random, struct, sys
from array import array
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_blocks import encode_number

BS, FILE_NO = 8192, 4
T_OBJ, IX_LUONG_OBJ, IX_MANV_OBJ = 90001, 90002, 90003


def finalize(b: bytearray, file_no, block_no, seq=1):
    b[0], b[1] = 0x06, 0xA2
    struct.pack_into("<I", b, 4, (file_no << 22) | block_no)
    struct.pack_into("<I", b, 8, 0x00A1B2C3 + block_no)           # scn base
    struct.pack_into("<H", b, 12, 0)
    b[14], b[15] = seq, 0
    b[16:18] = b"\x00\x00"
    b[BS - 4:BS - 2] = b[8:10]
    b[BS - 2], b[BS - 1] = 0x06, seq
    x = 0
    for w in array("H", bytes(b)):
        x ^= w
    struct.pack_into("<H", b, 16, x)                              # checksum: xor of all words = 0
    return bytes(b)


def col(v):
    if v is None: return b"\xff"
    raw = v.encode() if isinstance(v, str) else encode_number(v)
    return bytes([len(raw)]) + raw


def row_bytes(vals):
    return bytes([0x2C, 1, len(vals)]) + b"".join(col(v) for v in vals)


class TableBlock:
    ITC = 2
    def __init__(self, block_no, obj=T_OBJ):
        self.no, self.obj = block_no, obj
        self.b = bytearray(BS)
        self.kd = 52 + 24 * self.ITC
        self.dir, self.top = [], BS - 4
    def add(self, vals, slot=None):
        rb = row_bytes(vals); start = self.top - len(rb)
        self.b[start:start + len(rb)] = rb
        self.top = start
        off = start - self.kd
        if slot is None: self.dir.append(off); return len(self.dir) - 1
        self.dir[slot] = off; return slot
    def start(self, slot): return self.kd + self.dir[slot]
    def mark_deleted(self, slot): self.b[self.start(slot)] |= 0x10
    def free_slot(self, slot): self.dir[slot] = 0xFFFF
    def overwrite(self, slot, vals):                               # same start offset, may be shorter
        rb = row_bytes(vals); s = self.start(slot)
        self.b[s:s + len(rb)] = rb
    def reuse_slot(self, slot, vals, at_start):                    # new row reusing a freed slot
        rb = row_bytes(vals); self.b[at_start:at_start + len(rb)] = rb
        self.dir[slot] = at_start - self.kd
    def bytes(self):
        b = self.b
        struct.pack_into("<I", b, 20, 1); struct.pack_into("<I", b, 24, self.obj); b[36] = self.ITC
        k, nrow = self.kd, len(self.dir)
        b[k], b[k + 1] = 0x02, 1
        struct.pack_into("<H", b, k + 2, nrow); struct.pack_into("<h", b, k + 4, -1)
        fsbo = 14 + 4 + 2 * nrow
        struct.pack_into("<H", b, k + 6, fsbo)
        struct.pack_into("<H", b, k + 8, self.top - k)
        struct.pack_into("<HH", b, k + 10, self.top - k - fsbo, self.top - k - fsbo)
        struct.pack_into("<HH", b, k + 14, nrow, 0)
        for i, o in enumerate(self.dir):
            struct.pack_into("<H", b, k + 18 + 2 * i, o)
        return finalize(b, FILE_NO, self.no)


def index_block(block_no, obj, entries):
    """entries: (key_bytes_list, block, slot, flag)"""
    b = bytearray(BS)
    struct.pack_into("<I", b, 20, 2); struct.pack_into("<I", b, 24, obj); b[36] = 2
    p = 140
    for keys, blk, slot, flag in entries:
        e = bytes([flag, 1]) + b"".join(bytes([len(k)]) + k for k in keys) + b"\x06" \
            + ((FILE_NO << 22 | blk).to_bytes(4, "big")) + slot.to_bytes(2, "big")
        b[p:p + len(e)] = e; p += len(e)
    return finalize(b, FILE_NO, block_no)


def main(out):
    os.makedirs(out, exist_ok=True)
    base = [  # MANV, HOTEN, PHONGBAN, CHUCVU, LUONG
        ("NV001", "TRAN VAN AN", "KY THUAT", "TRUONG PHONG", 12000000),
        ("NV002", "NGUYEN THI MAI", "NHAN SU", "CHUYEN VIEN", 15000000),
        ("NV003", "PHAM QUOC HUNG", "TAI CHINH", "KE TOAN TRUONG", 30000000),
        ("NV004", "LE MINH TUAN", "KY THUAT", "KY SU", 45200000),
        ("NV005", "HOANG THI LAN", "NHAN SU", "NHAN VIEN", 18000000),
        ("NV006", "VU DUC THANG", "KINH DOANH", "NHAN VIEN", 22000000),
        ("NV007", "BUI THI HOA", "TAI CHINH", "KE TOAN", 25000000),
        ("NV008", "DANG VAN LONG", "KY THUAT", "KY SU", 17000000),
        ("NV009", "LE THI NGOC HA PHUONG", "KINH DOANH", "QUAN LY", 28000000),
        ("NV010", "NGO THANH SON", "KY THUAT", "NHAN VIEN", 9000000),
    ]
    fillers = [(f"NV1{i:02d}", f"FILLER {i}", "KHO", "NHAN VIEN", 5000000 + i * 100000) for i in range(10)]

    blk = TableBlock(10)
    for r in base: blk.add(r)
    stale = []                                                    # (key LUONG, block, slot) of stale idx entries
    stale_m = []
    live_idx = [(r[4], 10, i, r[0]) for i, r in enumerate(base)]  # luong, blk, slot, manv
    # ---- operations after the baseline snapshot ------------------------------------------------
    # [logged] UPDATE NV002 PHONGBAN 'NHAN SU' -> 'KE TOAN' (same length, in place)
    r = list(base[1]); r[2] = "KE TOAN"; blk.overwrite(1, r)
    # [logged] DELETE NV008: row keeps its data, flag D set
    blk.mark_deleted(7)
    # [HIDDEN] DELETE NV003: flag D set
    blk.mark_deleted(2)
    # [HIDDEN] DELETE NV007: slot freed from the directory, bytes stay in the heap
    blk.free_slot(6)
    # [HIDDEN] UPDATE NV004 LUONG 45200000 -> 55000000 (in place, 1 byte shorter -> residue 0x15)
    r = list(base[3]); r[4] = 55000000; blk.overwrite(3, r)
    stale.append((45200000, 10, 3)); live_idx[3] = (55000000, 10, 3, "NV004")
    # [HIDDEN] INSERT NV011
    s11 = blk.add(("NV011", "TRINH VAN KHOA", "KY THUAT", "NHAN VIEN", 11000000))
    live_idx.append((11000000, 10, s11, "NV011"))
    # [HIDDEN] DELETE NV009 (slot freed), then [logged] INSERT NV013 reuses slot 8 over the old bytes
    old9 = blk.start(8); blk.free_slot(8)
    blk.reuse_slot(8, ("NV013", "DO VAN AN", "KHO", "THU KHO", 8000000), old9)
    stale.append((28000000, 10, 8)); stale_m.append(("NV009", 10, 8))
    live_idx[8] = (8000000, 10, 8, "NV013")
    # [logged] INSERT NV012
    s12 = blk.add(("NV012", "LAM TANG THANH", "NHAN SU", "QUAN LY", 7000000))
    live_idx.append((7000000, 10, s12, "NV012"))
    # deleted rows no longer have a live index entry, only the stale (flag 0x08) one
    live_idx = [e for e in live_idx if not (e[1] == 10 and e[2] in (2, 6, 7))]
    # stale entries of the deletes
    stale += [(30000000, 10, 2), (25000000, 10, 6), (17000000, 10, 7)]
    stale_m += [("NV003", 10, 2), ("NV007", 10, 6), ("NV008", 10, 7)]

    blocks = {10: blk.bytes()}
    for i in range(5):
        fb = TableBlock(11 + i)
        for r in fillers[2 * i:2 * i + 2]: fb.add(r)
        blocks[11 + i] = fb.bytes()
        for s, r in enumerate(fillers[2 * i:2 * i + 2]): live_idx.append((r[4], 11 + i, s, r[0]))
    # ---- index leaf blocks -----------------------------------------------------------------------
    ent = [([encode_number(k)], b_, s, 0x00) for k, b_, s, _ in live_idx] + \
          [([encode_number(k)], b_, s, 0x08) for k, b_, s in stale]
    ent.sort(key=lambda e: e[0][0])
    blocks[20] = index_block(20, IX_LUONG_OBJ, [e for e in ent if e[0][0] < encode_number(20000000)])
    blocks[21] = index_block(21, IX_LUONG_OBJ, [e for e in ent if e[0][0] >= encode_number(20000000)])
    mn = [([m.encode()], b_, s, 0x00) for _, b_, s, m in live_idx] + [([m.encode()], b_, s, 0x08) for m, b_, s in stale_m]
    mn.sort(key=lambda e: e[0][0])
    blocks[22] = index_block(22, IX_MANV_OBJ, mn)

    with open(os.path.join(out, "forensic01.dbf"), "wb") as f:
        for n in range(24):
            f.write(blocks.get(n, bytes(BS)))
    # ---- RAM dump: noise + cached blocks at unaligned offsets -------------------------------------
    rnd = random.Random(7)
    mem = bytearray(rnd.randbytes(300_001))
    for n in (10, 11, 12, 13, 14, 15, 20, 21):                  # whole table + both LUONG index pages
        mem += rnd.randbytes(rnd.randint(1000, 5000)) + blocks[n]
    mem += rnd.randbytes(70_000)
    open(os.path.join(out, "memory.dump"), "wb").write(bytes(mem))
    # ---- audit log (what Oracle recorded; the HIDDEN operations are absent) ----------------------
    rows = [
        ("2025-06-10 09:01:10", "USER1", "UPDATE", "NHANVIEN", 0, "UPDATE SYSTEM.NHANVIEN SET PHONGBAN='KE TOAN' WHERE MANV='NV002'"),
        ("2025-06-10 09:02:00", "USER1", "DELETE", "NHANVIEN", 0, "DELETE SYSTEM.NHANVIEN WHERE MANV='NV008'"),
        ("2025-06-10 09:02:30", "USER1", "DELETE", "NHANVIEN", 1031, "DELETE SYSTEM.NHANVIEN WHERE MANV='NV003'"),
        ("2025-06-10 09:03:10", "USER1", "INSERT", "NHANVIEN", 0, "INSERT INTO SYSTEM.NHANVIEN VALUES ('NV013','DO VAN AN','KHO','THU KHO',8000000)"),
        ("2025-06-10 09:03:40", "USER1", "INSERT", "NHANVIEN", 0, "INSERT INTO SYSTEM.NHANVIEN VALUES ('NV012','LAM TANG THANH','NHAN SU','QUAN LY',7000000)"),
        ("2025-06-10 09:04:00", "USER1", "SELECT", "NHANVIEN", 0, "SELECT * FROM SYSTEM.NHANVIEN WHERE LUONG < 15000000"),
    ]
    with open(os.path.join(out, "audit.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["TS", "USERNAME", "ACTION_NAME", "OBJ_NAME", "RETURNCODE", "SQL_TEXT"]); w.writerows(rows)
    with open(os.path.join(out, "baseline.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["MANV", "HOTEN", "PHONGBAN", "CHUCVU", "LUONG"]); w.writerows(base + fillers)
    cfg = {"charset": "utf-8",
           "table": {"owner": "SYSTEM", "name": "NHANVIEN", "data_object_id": T_OBJ, "key_column": "MANV",
                     "columns": [{"name": "MANV", "type": "VARCHAR2", "max_len": 5}, {"name": "HOTEN", "type": "VARCHAR2", "max_len": 50},
                                 {"name": "PHONGBAN", "type": "VARCHAR2", "max_len": 30}, {"name": "CHUCVU", "type": "VARCHAR2", "max_len": 30},
                                 {"name": "LUONG", "type": "NUMBER"}]},
           "indexes": [{"name": "PK_NHANVIEN", "columns": ["MANV"], "data_object_id": IX_MANV_OBJ},
                       {"name": "IDX_LUONG", "columns": ["LUONG"], "data_object_id": IX_LUONG_OBJ}],
           "layout": {"block_size": 8192}}
    with open(os.path.join(out, "config.json"), "w") as f:
        json.dump(cfg, f, indent=2)
    print("demo data written to", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "demo")
