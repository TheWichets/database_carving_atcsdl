"""common_cli.py - config loading, argument handling and report printing shared by the scripts."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from decimal import Decimal
from typing import List, Sequence

from oracle_blocks import (UNKNOWN, CarvedRow, ColumnDef, IndexDef, Layout, Schema,
                           TableCarve, carve_table, fmt_num)
from sqllog import load_audit_log


def load_config(path: str):
    with open(path, encoding="utf-8") as f:
        j = json.load(f)
    t = j["table"]
    schema = Schema(
        table=t["name"].upper(), owner=t.get("owner", ""), obj_id=t.get("data_object_id"),
        columns=[ColumnDef(c["name"].upper(), c.get("type", "VARCHAR2"), c.get("max_len", 4000))
                 for c in t["columns"]],
        indexes=[IndexDef(i["name"], [c.upper() for c in i["columns"]], i.get("data_object_id"))
                 for i in j.get("indexes", [])],
        key_column=(t.get("key_column") or t["columns"][0]["name"]).upper(),
        charset=j.get("charset", "utf-8"))
    return schema, Layout.from_dict(j.get("layout"))


def base_parser(desc: str, need_log: bool = True) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=desc, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="JSON file describing table/indexes/layout")
    ap.add_argument("--datafile", required=True, help="COPY of the Oracle datafile (.DBF)")
    if need_log:
        ap.add_argument("--audit-log", required=True,
                        help="DBA_AUDIT_TRAIL export (CSV with SQL_TEXT) or a .sql file")
    ap.add_argument("--json", help="also write the full result to this JSON file")
    ap.add_argument("--no-scan-free", action="store_true", help="do not signature-scan free space")
    return ap


def setup(args):
    schema, layout = load_config(args.config)
    tc = carve_table(args.datafile, schema, layout, scan_free=not args.no_scan_free)
    stmts, info = (load_audit_log(args.audit_log, schema.table)
                   if getattr(args, "audit_log", None) else ([], {}))
    return schema, layout, tc, stmts, info


def banner(schema: Schema, tc: TableCarve, info: dict | None = None):
    print(f"[*] table {schema.owner + '.' if schema.owner else ''}{schema.table}: "
          f"{len(tc.table_blocks)} data blocks (of {tc.blocks_scanned} read), "
          f"{len(tc.by_status('active'))} active / {len(tc.by_status('deleted'))} deleted-flag / "
          f"{len(tc.by_status('unallocated'))} unallocated rows carved")
    if not tc.table_blocks:
        print("    !! no table blocks found. Diagnosis:")
        if tc.valid_blocks == 0:
            print(f"       0 blocks passed header validation (type 0x06, format byte, tail check): the block layout "
                  f"differs from the assumption. Run scripts/inspect_block.py on a block number from rowids.csv.")
        else:
            top = sorted(tc.seg_seen.items(), key=lambda kv: -kv[1])[:8]
            print(f"       {tc.valid_blocks} blocks are valid, but none is a table block"
                  f"{' with data_object_id=' + str(schema.obj_id) if schema.obj_id is not None else ''}.")
            print("       (segment type 1=table 2=index, data object id) -> blocks, most frequent first:")
            for (st, oid), n in top:
                print(f"         ({st}, {oid}) -> {n}")
            print("       Compare with evidence/object_ids.csv: data_object_id in the config must be the table's id "
                  "of THIS database (ids change after every rebuild).")
    for w in tc.warnings[:5]:
        print("    warning:", w)
    if tc.checksum_failures:
        print(f"    !! block checksum mismatch in blocks {tc.checksum_failures} "
              "(unflushed dirty buffers, corruption, or direct file tampering)")
    if info:
        print(f"[*] audit log: {info['total']} entries, {info['skipped_failed']} failed statements ignored, "
              f"{info['other_tables']} on other tables, {len(info['unparsed'])} not understood")
        for s in info["unparsed"][:5]:
            print("    not parsed:", s)


def fmt(v) -> str:
    if v is UNKNOWN: return "?"
    if v is None: return "NULL"
    if isinstance(v, Decimal): return fmt_num(v)
    return str(v)


def print_rows(title: str, rows: Sequence[CarvedRow], names: Sequence[str], empty: str = "none"):
    print(f"\n=== {title} ({len(rows)}) ===")
    if not rows:
        print("   ", empty)
        return
    cols = ["BLOCK", "SLOT", "STATE"] + list(names) + ["NOTE"]
    data = []
    for r in rows:
        note = r.note
        if r.residue:
            note = (note + "; " if note else "") + f"residue after row: {r.residue_text!r}"
        data.append([str(r.block_no), "-" if r.slot is None else str(r.slot), r.status]
                    + [fmt(v) for v in r.values] + [note])
    w = [max(len(c), *(len(d[i]) for d in data)) for i, c in enumerate(cols)]
    print("   " + "  ".join(c.ljust(w[i]) for i, c in enumerate(cols)))
    print("   " + "  ".join("-" * w[i] for i in range(len(cols))))
    for d in data:
        print("   " + "  ".join(d[i].ljust(w[i]) for i in range(len(cols))))


def row_json(r: CarvedRow, names: Sequence[str]) -> dict:
    return {"block": r.block_no, "slot": r.slot, "offset_in_block": r.blk_off, "status": r.status,
            "source": r.source, "values": {n: (None if v is None else "?" if v is UNKNOWN else
                                                 fmt_num(v) if isinstance(v, Decimal) else str(v))
                                           for n, v in zip(names, r.values)},
            "residue_hex": r.residue.hex() or None, "note": r.note or None}


def write_json(path: str | None, obj):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
        print(f"\n[*] JSON written to {path}")


def load_baseline(path: str, schema: Schema) -> List[list]:
    """CSV with header = column names: rows known to be legitimate before the log window."""
    out = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            r = {k.strip().upper(): v for k, v in row.items()}
            vals = []
            for c in schema.columns:
                v = r.get(c.name)
                if v in (None, ""):
                    vals.append(None)
                elif c.type.upper() in ("NUMBER", "INTEGER", "INT", "FLOAT"):
                    vals.append(Decimal(v))
                else:
                    vals.append(v)
            out.append(vals)
    return out
