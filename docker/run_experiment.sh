#!/usr/bin/env bash
# Runs the attack ONCE (audit on -> NOAUDIT -> hidden DML -> audit on), then collects the evidence.
# Re-running the attack fails on the unique index (ID 11 already exists): use collect_evidence.sh instead.
set -euo pipefail
cd "$(dirname "$0")"
set -a; [ -f .env ] && . ./.env; set +a
C="${CONTAINER_NAME:-oracle19c}"
CONN="system/${ORACLE_PASSWORD}@//localhost:1521/ORCLPDB1"
mkdir -p evidence
docker exec -i "$C" sqlplus -s "$CONN" @/sql/attack.sql
./collect_evidence.sh
