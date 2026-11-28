#!/usr/bin/env python3
"""
dump_process_memory.py - Linux only, needs root. Writes the readable memory regions of one process
(e.g. an Oracle background process such as ora_dbw0_*) to a raw file for 05_detect_readonly_queries.py.
The buffer cache lives in the shared SGA, which every Oracle process maps, so one process is enough.

  docker top dbcarve-oracle -eo pid,comm | grep ora_dbw
  sudo python3 scripts/dump_process_memory.py <pid> evidence/memory.dump [--private] [--max-region-mb N]
By default only SHARED mappings (perms "rw-s": the SGA / buffer cache) are dumped and there is no size cap;
the dump is as large as the SGA (several GB), so check free disk space first.
Take the dump right after the activity you want to investigate: evictions erase older traces.
"""
import argparse
import re
import sys


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pid", type=int)
    ap.add_argument("output")
    ap.add_argument("--max-region-mb", type=int, default=0, help="skip single regions larger than this (0 = no limit)")
    ap.add_argument("--private", action="store_true", help="also dump private (non-shared) mappings")
    a = ap.parse_args()
    rx = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) (\S+) ")
    total = skipped = 0
    with open(f"/proc/{a.pid}/maps") as maps, open(f"/proc/{a.pid}/mem", "rb", 0) as mem, open(a.output, "wb") as out:
        for line in maps:
            m = rx.match(line)
            if not m or "r" not in m.group(3) or line.rstrip().endswith(("[vvar]", "[vsyscall]", "[vdso]")):
                continue
            start, end = int(m.group(1), 16), int(m.group(2), 16)
            if not a.private and m.group(3)[3:4] != "s":
                continue                                      # private heap/stack/libs: not needed
            if a.max_region_mb and end - start > a.max_region_mb << 20:
                skipped += 1
                continue
            try:
                mem.seek(start)
                remaining = end - start
                while remaining:
                    chunk = mem.read(min(remaining, 16 << 20))
                    if not chunk:
                        break
                    out.write(chunk)
                    total += len(chunk)
                    remaining -= len(chunk)
            except (OSError, OverflowError, ValueError):
                skipped += 1
    print(f"wrote {total / 1e6:.1f} MB to {a.output}; {skipped} region(s) skipped", file=sys.stderr)


if __name__ == "__main__":
    main()
