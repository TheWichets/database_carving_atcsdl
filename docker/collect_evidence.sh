#!/usr/bin/env bash
# Exports audit.csv / object_ids.csv / rowids.csv and copies the PDB SYSTEM datafile to ./evidence
# (safe to re-run; does NOT repeat the attack)
set -euo pipefail
cd "$(dirname "$0")"
set -a; [ -f .env ] && . ./.env; set +a
C="${CONTAINER_NAME:-oracle19c}"
CONN="system/${ORACLE_PASSWORD}@//localhost:1521/ORCLPDB1"
mkdir -p evidence
chmod 777 evidence 2>/dev/null || { echo "evidence/ is not yours (created by Docker as root?): run 'sudo chmod 777 docker/evidence'"; exit 1; }
docker exec -i "$C" sqlplus -s "$CONN" @/sql/export_evidence.sql
F=$(docker exec -i "$C" sqlplus -s "$CONN" <<'SQL' | tr -d '\r' | grep -i '\.dbf' | head -1
SET HEADING OFF PAGESIZE 0 FEEDBACK OFF
SELECT file_name FROM dba_data_files WHERE tablespace_name='SYSTEM';
SQL
)
echo "datafile: $F"
rm -f evidence/SYSTEM01.DBF
docker cp "$C:$F" evidence/SYSTEM01.DBF
sha256sum evidence/SYSTEM01.DBF | tee evidence/SYSTEM01.DBF.sha256
ls -l evidence
echo "next: put the data_object_id values from evidence/object_ids.csv into ../examples/nhanvien_config.json,"
echo "      then run scripts/inspect_block.py and scripts/01_detect_deleted_records.py"
