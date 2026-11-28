#!/usr/bin/env python3
"""
05_detect_readonly_queries.py  -  Algorithm 4 + Experiments 5/6 (Wagner et al. 2017)
DETECT HIDDEN SELECTs from a RAM snapshot of the Oracle server process (buffer cache)

SELECTs change nothing on disk, so the only trace is the set of blocks the buffer manager
cached. Two access paths are analysed:

 * FULL TABLE SCAN (FTS): the cache holds a characteristic page set of the table (whole table
   if small, otherwise a run of pages at the physical end). Reported per table with the cached
   block list and the memory offsets (adjacent offsets = crude timeline). If the audit log has
   no SELECT on that table at all, the evidence is unattributed.
 * INDEX ACCESS (IS): cached index leaf pages are matched with Algorithm 4: a page is explained
   if one of its entries satisfies cond(q) of a logged SELECT q; otherwise it is evidence of a
   hidden index access, and the page's min/max key gives the value range that was read.

Needs: --datafile (to know which blocks belong to the table = the "on disk" side of Fig. 6),
       --memory-dump (raw dump of the oracle process / SGA, e.g. procdump, /proc/<pid>/mem, LiME).
Limits: serial direct-path reads (large-table FTS) bypass the buffer cache and leave no trace;
        FLUSH BUFFER_CACHE or heavy activity evicts older traces; tiny tables fit in 1-2 blocks so
        FTS and index access cannot be told apart.
"""
import mmap

from algos import IndexPage, alg4_unattributed_index_pages, of_kind
from common_cli import banner, base_parser, fmt, setup, write_json
from oracle_blocks import block_header, index_entries_in_block, seg_info


def scan_memory(path, L, file_no, max_block):
    """Yield (offset, block_bytes) for every valid-looking Oracle block in a raw memory dump.
    Validation = type/format bytes + cache tail check + the file number of our datafile."""
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        size = len(mm)
        for frmt in L.frmts:
            pat = bytes([L.block_type, frmt])
            pos = mm.find(pat, 0)
            while pos != -1:
                if pos + L.block_size <= size:
                    blk = mm[pos:pos + L.block_size]
                    h = block_header(blk, L)
                    # cached buffers may fail checksum/tail (they change in RAM), so besides the
                    # normal check accept type/format + matching file number + plausible block number
                    plausible = h and h.btype == L.block_type and h.frmt in L.frmts \
                        and h.file_no == file_no and 0 < h.block_no <= max_block
                    if h and (h.valid or plausible) and h.file_no == file_no:
                        yield pos, blk
                        pos = mm.find(pat, pos + L.block_size)
                        continue
                pos = mm.find(pat, pos + 1)


def runs(nums):
    nums, best, cur = sorted(nums), 0, 0
    prev = None
    for n in nums:
        cur = cur + 1 if prev is not None and n == prev + 1 else 1
        best, prev = max(best, cur), n
    return best


def classify(cached, total, tail_min, full_thr):
    n, c = len(total), len(cached & total)
    if c == 0:
        return "NOT CACHED", 0.0
    cov = c / n
    top = sorted(total)[-tail_min:]
    tail = len(total) >= tail_min and all(b in cached for b in top)
    if cov >= full_thr:
        return "WHOLE TABLE CACHED  (full table scan, or small table)", cov
    if tail and runs(cached & total) >= tail_min:
        return "FTS PATTERN (contiguous pages at the physical end of the table)", cov
    if runs(cached & total) >= tail_min:
        return "CONTIGUOUS RUN (possible FTS)", cov
    return "SPARSE PAGES (typical for index access)", cov


def main():
    ap = base_parser(__doc__, need_log=True)
    ap.add_argument("--memory-dump", required=True, help="raw RAM / process dump")
    ap.add_argument("--tail-min", type=int, default=4, help="pages that make an FTS 'tail run' (default 4)")
    ap.add_argument("--full-threshold", type=float, default=0.9, help="coverage counted as whole table")
    args = ap.parse_args()
    schema, layout, tc, stmts, info = setup(args)
    banner(schema, tc, info)
    if tc.file_no is None:
        raise SystemExit("no table blocks found in the datafile - check config/object id")

    tbl_cached, idx_pages = {}, []
    total_blocks = 0
    for off, blk in scan_memory(args.memory_dump, layout, tc.file_no, tc.blocks_scanned):
        total_blocks += 1
        h = block_header(blk, layout)
        stype, oid, _ = seg_info(blk, layout)
        if stype == 1 and (schema.obj_id is None or oid == schema.obj_id) and h.block_no in tc.table_blocks:
            tbl_cached.setdefault(h.block_no, []).append(off)
        elif stype == 2:
            for idx in schema.indexes:
                if idx.obj_id is not None and oid != idx.obj_id:
                    continue
                ents = index_entries_in_block(blk, h.block_no, idx, schema, layout, tc.file_no, tc.table_blocks)
                if ents:
                    idx_pages.append(IndexPage(idx.name, h.block_no, ents, off))
    print(f"[*] memory dump: {total_blocks} Oracle blocks of datafile #{tc.file_no}; "
          f"{len(tbl_cached)} cached table blocks, {len(idx_pages)} cached index blocks")

    selects = of_kind(stmts, "SELECT")
    print(f"[*] logged SELECTs on {schema.table}: {len(selects)}")

    # ---------------- full table scan evidence
    verdict, cov = classify(set(tbl_cached), tc.table_blocks, args.tail_min, args.full_threshold)
    print(f"\n=== TABLE PAGES IN BUFFER CACHE ({schema.table}) ===")
    print(f"    cached {len(set(tbl_cached) & tc.table_blocks)}/{len(tc.table_blocks)} blocks "
          f"({cov:.0%}) -> {verdict}")
    if tbl_cached:
        print("    block -> memory offset(s):",
              ", ".join(f"{b}@{','.join(hex(o) for o in v)}" for b, v in sorted(tbl_cached.items())))
    if len(tc.table_blocks) < 2 * args.tail_min:
        print("    note: the table has only %d blocks - FTS and index access leave the same trace" % len(tc.table_blocks))
    fts_like = verdict.startswith(("WHOLE", "FTS", "CONTIGUOUS"))
    if fts_like and not selects:
        print("    !! UNATTRIBUTED: table pages cached like a scan but the log holds no SELECT on this table")
    elif fts_like:
        print("    consistent with the logged SELECT(s); the log cannot tell which one caused the scan")

    # ---------------- index access (Algorithm 4)
    unatt, att = alg4_unattributed_index_pages(idx_pages, stmts, schema)
    print(f"\n=== CACHED INDEX PAGES vs logged SELECTs (Algorithm 4) ===")
    for title, lst in (("explained by a logged SELECT", att), ("UNATTRIBUTED -> hidden index access", unatt)):
        print(f"  -- {title}: {len(lst)}")
        for pg, qs in lst:
            lo, hi = pg.min_max
            print(f"     {pg.index} block {pg.block_no} @mem {hex(pg.mem_offset)}: keys {fmt(lo)} .. {fmt(hi)} "
                  f"({len(pg.entries)} entries)" + (f"  <- {qs[0].raw[:70]}" if qs else ""))
    write_json(args.json, {
        "table_cache": {"cached_blocks": sorted(tbl_cached), "table_blocks": sorted(tc.table_blocks),
                        "verdict": verdict, "coverage": cov, "logged_selects": len(selects)},
        "index_pages_unattributed": [{"index": p.index, "block": p.block_no, "min": fmt(p.min_max[0]),
                                      "max": fmt(p.min_max[1]), "mem_offset": p.mem_offset} for p, _ in unatt]})


if __name__ == "__main__":
    main()
