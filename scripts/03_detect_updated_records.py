#!/usr/bin/env python3
"""
03_detect_updated_records.py  -  Algorithm 3 (Wagner et al. 2017): DETECT HIDDEN UPDATEs

UPDATE = DELETE + INSERT. Inputs are the leftovers of Algorithm 1 (deleted rows not explained
by a logged DELETE) and Algorithm 2 (active rows not explained by a logged INSERT):
  * a deleted row matching WHERE of a logged UPDATE, and an inserted row equal to
    APPLY(deleted, SET), are explained by that UPDATE;
  * remaining pairs sharing the key column (or the same block/slot ROWID) are reported as a
    hidden UPDATE together with the changed columns, e.g. (2,Desk) -> (2,Monkey).
--use-index additionally feeds partial deleted records recovered from index entries
(an in-place UPDATE leaves no old row in the table block, only the old key in the index).
"""
from algos import (alg1_unattributed_deletes, alg2_unaccounted_inserts, alg3_updates,
                   partial_deleted_from_index)
from common_cli import banner, base_parser, fmt, load_baseline, print_rows, row_json, setup, write_json
from oracle_blocks import carve_index


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--baseline", help="CSV of legitimate pre-existing rows (see script 02)")
    ap.add_argument("--replay-log", action="store_true", help="see script 02")
    ap.add_argument("--use-index", action="store_true", help="add partial records from index entries")
    args = ap.parse_args()
    schema, layout, tc, stmts, info = setup(args)
    banner(schema, tc, info)

    a1 = alg1_unattributed_deletes(tc.by_status("deleted", "unallocated"), stmts, schema.names)
    base = load_baseline(args.baseline, schema) if args.baseline else None
    a2 = alg2_unaccounted_inserts(tc.by_status("active"), stmts, schema.names, base, args.replay_log)
    deleted = list(a1.unattributed) + list(a1.indeterminate)
    if args.use_index and schema.indexes:
        entries = carve_index(args.datafile, schema, layout, tc)
        partial = partial_deleted_from_index(tc.rows, entries, schema)
        a1p = alg1_unattributed_deletes(partial, stmts, schema.names)
        print(f"[*] {len(entries)} index entries carved, {len(partial)} partial deleted records")
        deleted += list(a1p.unattributed) + list(a1p.indeterminate)
    res = alg3_updates(deleted, a2.unaccounted, stmts, schema.names, schema.key_column)

    print(f"\n=== UPDATEs explained by the audit log ({len(res.logged_updates)}) ===")
    for l in res.logged_updates:
        print(f"    {l.statement.raw[:100]}\n      old: {[fmt(v) for v in l.deleted.values]}"
              f"\n      new: {[fmt(v) for v in l.inserted.values] if l.inserted else '(new version not carved)'}")
    print(f"\n=== HIDDEN UPDATES ({len(res.hidden_updates)}) -> evidence of log tampering ===")
    for l in res.hidden_updates:
        print(f"    block {l.inserted.block_no} slot {l.inserted.slot}  paired by: {l.basis}"
              f"\n      old: {[fmt(v) for v in l.deleted.values]}"
              f"\n      new: {[fmt(v) for v in l.inserted.values]}"
              f"\n      changed columns: {', '.join(l.changed) or '(cannot tell, old row is partial)'}")
    print_rows("still-unpaired deleted rows  ->  hidden DELETE", res.unpaired_deleted, schema.names)
    print_rows("still-unpaired active rows   ->  hidden INSERT", res.unpaired_inserted, schema.names)
    write_json(args.json, {
        "hidden_updates": [{"old": row_json(l.deleted, schema.names), "new": row_json(l.inserted, schema.names),
                            "changed": l.changed, "basis": l.basis} for l in res.hidden_updates],
        "hidden_deletes": [row_json(r, schema.names) for r in res.unpaired_deleted],
        "hidden_inserts": [row_json(r, schema.names) for r in res.unpaired_inserted]})


if __name__ == "__main__":
    main()
