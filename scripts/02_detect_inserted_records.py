#!/usr/bin/env python3
"""
02_detect_inserted_records.py  -  Algorithm 2 (Wagner et al. 2017): DETECT HIDDEN INSERTs

Every ACTIVE row must have been created by a logged INSERT (each INSERT accounts for one row).
Active rows left over are unaccounted for: either a hidden INSERT, or the new version of a hidden
UPDATE (resolved by script 03). A row whose heap slot is followed by leftover bytes is flagged
as having overwritten an older deleted row (the "p" of (0,Dog) vs (3,Lamp) in the paper).

--baseline  CSV (header = column names) of rows that existed before the audit-log window,
            e.g. exported from a trusted snapshot. Without it, rows loaded before auditing was
            switched on are reported as unaccounted too.
"""
from algos import alg2_unaccounted_inserts
from common_cli import banner, base_parser, load_baseline, print_rows, row_json, setup, write_json


def main():
    ap = base_parser(__doc__)
    ap.add_argument("--baseline", help="CSV of legitimate pre-existing rows")
    ap.add_argument("--replay-log", action="store_true",
                    help="replay logged INSERT/UPDATE/DELETE on top of the baseline (extension of Algorithm 2)")
    args = ap.parse_args()
    schema, layout, tc, stmts, info = setup(args)
    banner(schema, tc, info)

    active = tc.by_status("active")
    base = load_baseline(args.baseline, schema) if args.baseline else None
    res = alg2_unaccounted_inserts(active, stmts, schema.names, base, args.replay_log)

    print_rows("active rows explained (logged INSERT or baseline)", [r for r, _ in res.accounted], schema.names)
    print_rows("UNACCOUNTED ACTIVE ROWS  ->  hidden INSERT (or new version of a hidden UPDATE)",
               res.unaccounted, schema.names, empty="every active row is explained")
    ow = [r for r in res.unaccounted if r.residue]
    if ow:
        print("\nOverwrite evidence: these rows are followed by leftover bytes of an older row, i.e. they were"
              "\nwritten over space freed by a previously deleted/updated row:")
        for r in ow:
            print(f"    block {r.block_no} slot {r.slot}: residue {r.residue_text!r} (hex {r.residue.hex()})")
    write_json(args.json, {"unaccounted": [row_json(r, schema.names) for r in res.unaccounted],
                           "accounted": [row_json(r, schema.names) for r, _ in res.accounted]})


if __name__ == "__main__":
    main()
