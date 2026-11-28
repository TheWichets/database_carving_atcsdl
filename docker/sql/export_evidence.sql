-- Checkpoint, print what the config needs, export the audit trail to /evidence/audit.csv
ALTER SYSTEM CHECKPOINT;
SET MARKUP CSV ON QUOTE ON
SET FEEDBACK OFF
SPOOL /evidence/object_ids.csv
SELECT object_name, object_type, data_object_id FROM dba_objects WHERE owner='SYSTEM' AND object_name IN ('NHANVIEN','PK_NHANVIEN','IDX_LUONG');
SPOOL OFF
SPOOL /evidence/rowids.csv
SELECT DBMS_ROWID.ROWID_BLOCK_NUMBER(ROWID) blk, DBMS_ROWID.ROWID_ROW_NUMBER(ROWID) slot, id_nhanvien FROM system.nhanvien;
SPOOL OFF
SPOOL /evidence/audit.csv
SELECT TO_CHAR(extended_timestamp,'YYYY-MM-DD HH24:MI:SS') ts, username, action_name, obj_name, returncode, sql_text
FROM dba_audit_trail WHERE obj_name = 'NHANVIEN' ORDER BY extended_timestamp;
SPOOL OFF
EXIT