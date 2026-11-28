"""
oracle_blocks.py - low-level Oracle datafile / block / row / index-entry carving.

Everything here works on a *copy* of an Oracle datafile (.DBF) or on a RAM snapshot,
completely outside the DBMS (the "independent" property in Wagner et al. 2017).

IMPORTANT - about the on-disk layout
------------------------------------
Oracle does not publish its block format. The offsets below follow the commonly
documented layout of an 8 KB data block (Oracle 11g-19c/26ai, little-endian):

  0   kcbh   cache header (20 bytes): type(1)=0x06, frmt(1)=0xA2, spare(2), rdba(4),
             scn_base(4), scn_wrap(2), seq(1), flg(1), chkval(2), spare(2)
  20  ktbbh  transaction header: seg type(4; 1=table, 2=index), data object id(4 @24),
             ... itc = number of ITL slots (1 byte @36), ITL slots (24 bytes each)
  ~92 kdbh   data header: flag, ntab, nrow(2), frre(2), fsbo(2), fseo(2), avsp(2), tosp(2)
             then table directory (ntab*4 bytes), then row directory (nrow * 2 bytes)
  rows       grow from the END of the block downwards; row address = kdbh + row-dir offset
  last 4     tail: scn_base low 2 bytes, type, seq   (used here to validate a block)

Row piece: [flag byte][lock byte][column count] then per column [len][bytes]
  flag bits: 0x80 K, 0x40 C, 0x20 H(head), 0x10 D(DELETED), 0x08 F(first), 0x04 L(last),
             0x02 P, 0x01 N      ->  normal row = 0x2C, deleted row = 0x3C
  len 0xFF = NULL, 0xFE = 2-byte length follows.

Every constant can be overridden through the "layout" section of the JSON config, and
scripts/inspect_block.py lets you compare against `ALTER SYSTEM DUMP DATAFILE n BLOCK m`.
"""
from __future__ import annotations

import struct
from array import array
from functools import reduce
from operator import xor
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, localcontext
from typing import Iterator, List, Optional, Sequence, Tuple


class _Unknown:
    """Value of a column that could not be recovered (written '?' in the paper)."""
    def __repr__(self):
        return "?"
    __str__ = __repr__


UNKNOWN = _Unknown()


# --------------------------------------------------------------------------- config objects
@dataclass
class Layout:
    block_size: int = 8192
    block_type: int = 0x06
    frmts: Tuple[int, ...] = (0xA2,)
    seg_type_off: int = 20
    obj_id_off: int = 24
    itc_off: int = 36
    kdbh_base: int = 44          # kdbh offset = kdbh_base + itl_size * itc  (=92 for itc=2, seen on a real 19c block)
    itl_size: int = 24
    index_scan_start: int = 90   # where index-entry scanning starts inside an index block
    index_rowid_big_endian: bool = True

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "Layout":
        d = dict(d or {})
        if "frmts" in d:
            d["frmts"] = tuple(int(x) for x in d["frmts"])
        return cls(**d)


@dataclass
class ColumnDef:
    name: str
    type: str = "VARCHAR2"
    max_len: int = 4000


@dataclass
class IndexDef:
    name: str
    columns: List[str]
    obj_id: Optional[int] = None


@dataclass
class Schema:
    table: str
    columns: List[ColumnDef]
    owner: str = ""
    obj_id: Optional[int] = None
    indexes: List[IndexDef] = field(default_factory=list)
    key_column: Optional[str] = None
    charset: str = "utf-8"

    @property
    def names(self) -> List[str]:
        return [c.name.upper() for c in self.columns]

    def col_index(self, name: str) -> int:
        return self.names.index(name.upper())


# --------------------------------------------------------------------------- data types
def decode_number(raw: bytes) -> Optional[Decimal]:
    """Oracle NUMBER -> Decimal. Base-100 mantissa, exponent in first byte."""
    if not raw or len(raw) > 21:
        return None
    if raw == b"\x80":
        return Decimal(0)
    e = raw[0]
    if e & 0x80:
        exp, digs, neg = e - 0xC1, [b - 1 for b in raw[1:]], False
    else:
        exp = (~e & 0xFF) - 0xC1
        mant = raw[1:]
        if mant and mant[-1] == 0x66:
            mant = mant[:-1]
        digs, neg = [101 - b for b in mant], True
    if not digs or any(d < 0 or d > 99 for d in digs):
        return None
    with localcontext() as ctx:
        ctx.prec = 60
        val = Decimal(0)
        for i, d in enumerate(digs):
            val += Decimal(d) * (Decimal(100) ** (exp - i))
    return -val if neg else val


def encode_number(v) -> bytes:
    """Inverse of decode_number (used only by the demo-data generator)."""
    v = Decimal(v)
    if v == 0:
        return b"\x80"
    neg, v = v < 0, abs(v)
    _, digits, e10 = v.as_tuple()
    n = int("".join(map(str, digits)))
    if e10 % 2:
        n, e10 = n * 10, e10 - 1
    s = str(n)
    if len(s) % 2:
        s = "0" + s
    pairs = [int(s[i:i + 2]) for i in range(0, len(s), 2)]
    exp = len(pairs) - 1 + e10 // 2
    while pairs and pairs[-1] == 0:
        pairs.pop()
    if not neg:
        return bytes([0xC1 + exp]) + bytes(p + 1 for p in pairs)
    return bytes([(~(0xC1 + exp)) & 0xFF]) + bytes(101 - p for p in pairs) + b"\x66"


def decode_date(raw: bytes) -> Optional[str]:
    if len(raw) != 7:
        return None
    try:
        return datetime(( raw[0] - 100) * 100 + (raw[1] - 100), raw[2], raw[3],
                        raw[4] - 1, raw[5] - 1, raw[6] - 1).isoformat(sep=" ")
    except ValueError:
        return None


def fmt_num(v: Decimal) -> str:
    return format(v.normalize(), "f")


def decode_column(raw: bytes, ctype: str, charset: str = "utf-8"):
    """Return (value, ok). ok=False means the bytes are not plausible for the type."""
    t = ctype.upper()
    if t in ("VARCHAR2", "VARCHAR", "CHAR", "NVARCHAR2", "NCHAR"):
        try:
            s = raw.decode(charset)
        except UnicodeDecodeError:
            return None, False
        return (s, True) if s.isprintable() else (None, False)
    if t in ("NUMBER", "INTEGER", "INT", "FLOAT"):
        v = decode_number(raw)
        return (v, v is not None)
    if t == "DATE":
        v = decode_date(raw)
        return (v, v is not None)
    return raw.hex(), True


# --------------------------------------------------------------------------- block level
def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def s16(b, o): return struct.unpack_from("<h", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]


@dataclass
class BlockHeader:
    btype: int
    frmt: int
    rdba: int
    scn_base: int
    seq: int
    tail_ok: bool
    valid: bool
    chk_ok: bool = False

    @property
    def file_no(self): return self.rdba >> 22
    @property
    def block_no(self): return self.rdba & 0x3FFFFF


def block_header(b: bytes, L: Layout) -> Optional[BlockHeader]:
    """A block is accepted when type/format bytes match AND (the cache tail check OR the block
    checksum) holds. On a real 19c datafile the checksum held while my tail rule did not, so either is accepted."""
    if len(b) < L.block_size:
        return None
    btype, frmt = b[0], b[1]
    tail_ok = (b[-4:-2] == b[8:10]) and b[-2] == btype and b[-1] == b[14]
    base_ok = btype == L.block_type and frmt in L.frmts
    chk = checksum_ok(b) if base_ok and not tail_ok else tail_ok
    return BlockHeader(btype, frmt, u32(b, 4), u32(b, 8), b[14], tail_ok,
                       base_ok and (tail_ok or chk), chk_ok=chk)


def checksum_ok(b: bytes) -> bool:
    """Oracle block checksum: XOR of all 16-bit words of the block is 0.
    (Valid for blocks read from a datafile; cached RAM copies may legitimately differ.)"""
    return reduce(xor, array("H", bytes(b)), 0) == 0


def seg_info(b: bytes, L: Layout) -> Tuple[int, int, int]:
    """(segment type: 1=table 2=index, data object id, itc)"""
    return u32(b, L.seg_type_off) & 0xFF, u32(b, L.obj_id_off), b[L.itc_off]


@dataclass
class Kdbh:
    off: int
    ntab: int
    nrow: int
    fsbo: int
    fseo: int
    avsp: int
    directory: List[int]      # raw row-directory offsets (0xFFFF = slot freed)

    @property
    def dir_end(self): return self.off + 14 + 4 * self.ntab + 2 * self.nrow


def _try_kdbh(b: bytes, off: int, L: Layout) -> Optional[Kdbh]:
    bs = L.block_size
    if off + 14 > bs - 4:
        return None
    ntab, nrow = b[off + 1], u16(b, off + 2)
    fsbo, fseo, avsp = u16(b, off + 6), u16(b, off + 8), u16(b, off + 10)
    if not (1 <= ntab <= 2) or nrow > 1500:
        return None
    dstart = off + 14 + 4 * ntab
    if dstart + 2 * nrow > bs - 4:
        return None
    if fsbo < 14 + 4 * ntab or fseo < fsbo or off + fseo > bs - 4:
        return None
    d = [u16(b, dstart + 2 * i) for i in range(nrow)]
    return Kdbh(off, ntab, nrow, fsbo, fseo, avsp, d)


def locate_kdbh(b: bytes, L: Layout) -> Optional[Kdbh]:
    """Find the data header. Tries the formula first, then probes nearby offsets so a
    slightly different block layout does not silently break the carver."""
    itc = b[L.itc_off]
    first = L.kdbh_base + L.itl_size * itc
    for off in [first] + [o for o in range(60, 400, 4) if o != first]:
        k = _try_kdbh(b, off, L)
        if k:
            return k
    return None


@dataclass
class CarvedRow:
    file_no: int
    block_no: int
    slot: Optional[int]          # row-directory slot (= last 2 bytes of the ROWID); None if unknown
    blk_off: int                 # offset inside the block (None for index-derived rows)
    status: str                  # active | deleted | unallocated | partial
    values: list
    flags: int = 0
    length: int = 0
    residue: bytes = b""         # bytes left after this row up to the next row (overwrite trace)
    source: str = "table"        # table | index
    note: str = ""

    @property
    def pointer(self): return (self.block_no, self.slot)

    @property
    def residue_text(self) -> str:
        return "".join(chr(c) if 32 <= c < 127 else "." for c in self.residue)


def decode_row(b, pos: int, schema: Schema, limit: int, min_cc: int = 1, strict: bool = False):
    """Decode a row piece at b[pos]. Returns (flag, lock, values, end) or None."""
    n = len(schema.columns)
    if pos + 3 > limit:
        return None
    fb, lb, cc = b[pos], b[pos + 1], b[pos + 2]
    if cc < min_cc or cc > n or (fb & 0x2C) != 0x2C:     # must be a complete head piece (H|F|L)
        return None
    if strict and lb > 0x1F:
        return None
    p, vals = pos + 3, []
    for ci in range(cc):
        if p >= limit:
            return None
        ln = b[p]
        if ln == 0xFF:
            vals.append(None); p += 1
            continue
        if ln == 0xFE:
            if p + 3 > limit:
                return None
            ln, p = (b[p + 1] << 8) | b[p + 2], p + 3
        else:
            p += 1
        if ln == 0 or p + ln > limit or ln > schema.columns[ci].max_len + 8:
            return None
        v, ok = decode_column(bytes(b[p:p + ln]), schema.columns[ci].type, schema.charset)
        if not ok:
            return None
        vals.append(v); p += ln
    vals += [None] * (n - cc)
    if strict and all(v is None for v in vals):
        return None
    return fb, lb, vals, p


@dataclass
class TableCarve:
    file_no: Optional[int] = None
    rows: List[CarvedRow] = field(default_factory=list)
    table_blocks: set = field(default_factory=set)
    blocks_scanned: int = 0
    checksum_failures: List[int] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    valid_blocks: int = 0                                   # blocks that passed header validation
    seg_seen: dict = field(default_factory=dict)            # (segment type, data object id) -> block count

    def by_status(self, *st): return [r for r in self.rows if r.status in st]


def carve_table(path: str, schema: Schema, L: Layout, scan_free: bool = True,
                min_cc: Optional[int] = None) -> TableCarve:
    """Carve every row (active, deleted, unallocated) of `schema` from a datafile copy."""
    bs, n = L.block_size, len(schema.columns)
    min_cc = min_cc or n
    tc = TableCarve()
    with open(path, "rb") as f:
        while True:
            blk = f.read(bs)
            if len(blk) < bs:
                break
            tc.blocks_scanned += 1
            h = block_header(blk, L)
            if not h or not h.valid:
                continue
            stype, oid, _ = seg_info(blk, L)
            tc.valid_blocks += 1
            tc.seg_seen[(stype, oid)] = tc.seg_seen.get((stype, oid), 0) + 1
            if stype != 1 or (schema.obj_id is not None and oid != schema.obj_id):
                continue
            k = locate_kdbh(blk, L)
            if not k:
                tc.warnings.append(f"block {h.block_no}: data header not found (check layout)")
                continue
            tc.file_no = h.file_no
            tc.table_blocks.add(h.block_no)
            if not checksum_ok(blk):
                tc.checksum_failures.append(h.block_no)
            limit = bs - 4
            extents: List[Tuple[int, int, CarvedRow]] = []
            # 1) rows referenced by the row directory
            for slot, offs in enumerate(k.directory):
                if offs == 0xFFFF or k.off + offs >= limit:
                    continue                               # slot freed: data (if any) found by scan
                r = decode_row(blk, k.off + offs, schema, limit, min_cc=1)
                if not r:
                    continue
                fb, _, vals, end = r
                row = CarvedRow(h.file_no, h.block_no, slot, k.off + offs,
                                "deleted" if fb & 0x10 else "active", vals, fb, end - (k.off + offs))
                tc.rows.append(row)
                extents.append((k.off + offs, end, row))
            # 2) signature scan of everything not covered by a directory row
            if scan_free:
                j = k.dir_end
                cov = sorted((a, e) for a, e, _ in extents)
                while j < limit - 3:
                    hit = next(((a, e) for a, e in cov if a <= j < e), None)
                    if hit:
                        j = hit[1]
                        continue
                    if blk[j] in (0x2C, 0x3C):
                        r = decode_row(blk, j, schema, limit, min_cc=min_cc, strict=True)
                        if r:
                            fb, _, vals, end = r
                            row = CarvedRow(h.file_no, h.block_no, None, j, "unallocated",
                                            vals, fb, end - j,
                                            note="found by signature scan (not in row directory)")
                            tc.rows.append(row)
                            extents.append((j, end, row))
                            j = end
                            continue
                    j += 1
            # 3) overwrite residue: non-zero bytes between consecutive row extents (paper Fig. 4)
            extents.sort(key=lambda t: t[0])
            heap_start = k.off + k.fseo
            for i, (a, e, row) in enumerate(extents):
                nxt = extents[i + 1][0] if i + 1 < len(extents) else limit
                if nxt > e and e >= heap_start:
                    gap = bytes(blk[e:nxt]).rstrip(b"\x00")
                    if gap and gap.strip(b"\x00"):
                        row.residue = gap
    return tc


# --------------------------------------------------------------------------- index entries
@dataclass
class IndexEntry:
    block_no: int
    blk_off: int
    flag: int
    lock: int
    keys: list
    ptr_file: int
    ptr_block: int
    ptr_slot: int
    index: str = ""

    @property
    def pointer(self): return (self.ptr_block, self.ptr_slot)


def _parse_index_entry(b, j, key_cols: Sequence[ColumnDef], charset, limit, L, file_no, valid_blocks):
    if j + 12 > limit:
        return None
    flag, lock = b[j], b[j + 1]
    if lock > 0x1F:
        return None
    p, keys = j + 2, []
    for c in key_cols:
        if p >= limit:
            return None
        ln = b[p]
        if ln == 0 or ln >= 0xFA or p + 1 + ln > limit or ln > c.max_len + 8:
            return None
        v, ok = decode_column(bytes(b[p + 1:p + 1 + ln]), c.type, charset)
        if not ok:
            return None
        keys.append(v)
        p += 1 + ln
    if p + 7 > limit or b[p] != 6:
        return None
    raw = bytes(b[p + 1:p + 7])
    order = "big" if L.index_rowid_big_endian else "little"
    rdba = int.from_bytes(raw[:4], order)
    slot = int.from_bytes(raw[4:6], order)
    if (rdba >> 22) != file_no or (rdba & 0x3FFFFF) not in valid_blocks or slot > 2047:
        return None
    return IndexEntry(0, j, flag, lock, keys, rdba >> 22, rdba & 0x3FFFFF, slot), p + 7


def index_entries_in_block(blk: bytes, block_no: int, idx: IndexDef, schema: Schema,
                           L: Layout, file_no: int, valid_blocks: set) -> List[IndexEntry]:
    """Signature-scan one index block. Deleted / stale entries are kept (they outlive rows)."""
    cols = [schema.columns[schema.col_index(c)] for c in idx.columns]
    out, j, limit = [], L.index_scan_start, L.block_size - 4
    while j < limit - 8:
        r = _parse_index_entry(blk, j, cols, schema.charset, limit, L, file_no, valid_blocks)
        if r:
            e, end = r
            e.block_no, e.index = block_no, idx.name
            out.append(e)
            j = end
        else:
            j += 1
    return out


def carve_index(path: str, schema: Schema, L: Layout, tc: TableCarve) -> List[IndexEntry]:
    """Carve entries of every configured index from a datafile copy."""
    out: List[IndexEntry] = []
    if tc.file_no is None:
        return out
    with open(path, "rb") as f:
        while True:
            blk = f.read(L.block_size)
            if len(blk) < L.block_size:
                break
            h = block_header(blk, L)
            if not h or not h.valid:
                continue
            stype, oid, _ = seg_info(blk, L)
            if stype != 2:
                continue
            for idx in schema.indexes:
                if idx.obj_id is not None and oid != idx.obj_id:
                    continue
                out += index_entries_in_block(blk, h.block_no, idx, schema, L, tc.file_no, tc.table_blocks)
    return out
