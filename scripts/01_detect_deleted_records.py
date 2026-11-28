#!/usr/bin/env python3
"""
01_detect_deleted_records.py  -  Algorithm 1 (Wagner et al. 2017): DETECT HIDDEN DELETEs

Carves rows that Oracle flagged as deleted (row flag D) or that are still readable in free
space, and checks every one against the WHERE clause of the logged DELETE statements.
A deleted row that no logged DELETE explains = evidence of a DELETE that was kept out of the
audit log (Audit OFF / NOAUDIT / edited sys.aud$).

  python 01_detect_deleted_records.py --config cfg.json --datafile forensic01.dbf --audit-log audit.csv
"""
from algos import alg1_unattributed_deletes
from common_cli import banner, base_parser, print_rows, row_json, setup, write_json


def main():
    ap = base_parser(__doc__)
    args = ap.parse_args()
    schema, layout, tc, stmts, info = setup(args)
    banner(schema, tc, info)

    deleted = tc.by_status("deleted", "unallocated")
    res = alg1_unattributed_deletes(deleted, stmts, schema.names)

    print_rows("deleted rows explained by a logged DELETE", [r for r, _ in res.attributed], schema.names)
    for r, hits in res.attributed:
        print(f"    block {r.block_no} slot {r.slot}: matches -> {hits[0].raw[:90]}")
    print_rows("INDETERMINATE (a logged DELETE could not be evaluated: bind variable/function)",
               res.indeterminate, schema.names)
    print_rows("UNATTRIBUTED DELETES  ->  evidence of log tampering", res.unattributed, schema.names,
               empty="every deleted row is explained by the audit log")
    print("\nNote: an unattributed row can also be the old version left by a hidden UPDATE;"
          "\n      run 03_detect_updated_records.py to tell DELETE and UPDATE apart.")
    write_json(args.json, {
        "unattributed_deletes": [row_json(r, schema.names) for r in res.unattributed],
        "indeterminate": [row_json(r, schema.names) for r in res.indeterminate],
        "attributed": [row_json(r, schema.names) for r, _ in res.attributed]})


if __name__ == "__main__":
    main()
