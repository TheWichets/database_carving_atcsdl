#!/usr/bin/env python3
"""
04_index_overwritten_records.py  -  paper section "Indexes" + Experiments 2B, 3, 4B, 4C

When a deleted/updated row has already been overwritten in the table block, the OLD key values
usually still sit in the index leaf blocks (deleted index entries live far longer than deleted
rows). Each index entry carries the ROWID (block, slot) of its row, so:
  * entry key != key of the live row at that slot  -> trace of an older row version
  * slot holds no live row                         -> trace of a deleted row
and a PARTIAL deleted record such as (2500, 1, ?) can be rebuilt. Partial records are then
matched against logged DELETEs (three-valued: columns that are '?' make a condition undecidable).
"""
from algos import alg1_unattributed_deletes, partial_deleted_from_index
from common_cli import banner, base_parser, fmt, print_rows, row_json, setup, write_json
from oracle_blocks import carve_index


def main():
    ap = base_parser(__doc__)
    args = ap.parse_args()
    schema, layout, tc, stmts, info = setup(args)
    banner(schema, tc, info)
    if not schema.indexes:
        raise SystemExit("config has no 'indexes' section")

    entries = carve_index(args.datafile, schema, layout, tc)
    print(f"[*] {len(entries)} index entries carved from {len({e.block_no for e in entries})} index block(s)")
    live = {r.pointer: r for r in tc.rows if r.status == "active"}
    print("\n=== index entries (key -> ROWID block/slot) ===")
    for e in sorted(entries, key=lambda e: (e.index, e.pointer)):
        cur = live.get(e.pointer)
        idx = next(i for i in schema.indexes if i.name == e.index)
        cur_key = [cur.values[schema.col_index(c)] for c in idx.columns] if cur else None
        state = "current" if cur_key and [fmt(k) for k in cur_key] == [fmt(k) for k in e.keys] else \
                ("STALE (live row at slot has a different key)" if cur else "STALE (no live row at slot)")
        print(f"    {e.index:<12} key={[fmt(k) for k in e.keys]!s:<22} -> block {e.ptr_block} slot {e.ptr_slot:<3} "
              f"flag=0x{e.flag:02x}  {state}")

    partial = partial_deleted_from_index(tc.rows, entries, schema)
    print_rows("partial deleted records rebuilt from index entries", partial, schema.names,
               empty="no stale index entries")
    res = alg1_unattributed_deletes(partial, stmts, schema.names)
    print_rows("partial records NOT explained by any logged DELETE -> evidence of a hidden DELETE/UPDATE",
               res.unattributed, schema.names)
    print_rows("partial records a logged DELETE might explain (undecidable because of '?')",
               res.indeterminate, schema.names)
    print_rows("partial records explained by a logged DELETE", [r for r, _ in res.attributed], schema.names)
    write_json(args.json, {"partial_unattributed": [row_json(r, schema.names) for r in res.unattributed],
                           "partial_all": [row_json(r, schema.names) for r in partial]})


if __name__ == "__main__":
    main()
