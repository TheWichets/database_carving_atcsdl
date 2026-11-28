#!/usr/bin/env python3
"""
inspect_block.py - print the header, data header, row directory and a hexdump of one block so you
can compare it with `ALTER SYSTEM DUMP DATAFILE <file#> BLOCK <n>;` from Oracle. Use this FIRST on
your real datafile: if kdbh/row offsets differ from Oracle's dump, adjust "layout" in the config.

  python scripts/inspect_block.py forensic01.dbf 10
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oracle_blocks import Layout, block_header, checksum_ok, locate_kdbh, seg_info


def main():
    path, n = sys.argv[1], int(sys.argv[2])
    L = Layout()
    with open(path, "rb") as f:
        f.seek(n * L.block_size)
        b = f.read(L.block_size)
    h = block_header(b, L)
    print(f"type=0x{b[0]:02x} frmt=0x{b[1]:02x} rdba=0x{h.rdba:08x} (file {h.file_no}, block {h.block_no}) "
          f"tail_ok={h.tail_ok} checksum_ok={checksum_ok(b)} accepted_by_carver={h.valid}")
    print(f"header bytes 0-19: {b[:20].hex(' ')}")
    print(f"last 8 bytes     : {b[-8:].hex(' ')}   (scn_base low bytes in header: {b[8:10].hex(' ')}, seq: {b[14]:02x})")
    stype, oid, itc = seg_info(b, L)
    print(f"segment type={stype} (1=table,2=index)  data object id={oid}  itc={itc}  "
          f"formula kdbh offset={L.kdbh_base + L.itl_size * itc}")
    k = locate_kdbh(b, L)
    if k:
        print(f"kdbh found at {k.off}: ntab={k.ntab} nrow={k.nrow} fsbo={k.fsbo:#x} fseo={k.fseo:#x} avsp={k.avsp:#x}")
        for i, o in enumerate(k.directory):
            print(f"  slot {i:3d}: offs={'-1 (free)' if o == 0xFFFF else hex(o)}"
                  + ("" if o == 0xFFFF else f"  -> block offset {k.off + o}  flag byte 0x{b[k.off + o]:02x}"))
    else:
        print("no data header found (index block, or layout differs)")
    print("\nfirst 160 bytes:")
    for i in range(0, 160, 16):
        print(f"{i:04x}  {b[i:i+16].hex(' ')}")


if __name__ == "__main__":
    main()
