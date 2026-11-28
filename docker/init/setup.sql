-- Runs once after the database is created (as SYS in CDB$ROOT). Builds the Chapter 3 test data.
-- Traditional auditing with SQL text; takes effect after the container is restarted once.
ALTER SYSTEM SET audit_trail = DB, EXTENDED SCOPE = SPFILE;

-- switch to the (single) application PDB, whatever it is called
DECLARE v VARCHAR2(128);
BEGIN
  SELECT name INTO v FROM v$pdbs WHERE name <> 'PDB$SEED' AND ROWNUM = 1;
  EXECUTE IMMEDIATE 'ALTER SESSION SET CONTAINER = ' || v;
END;
/

CREATE USER user1 IDENTIFIED BY "User1_Pass_123" DEFAULT TABLESPACE users QUOTA UNLIMITED ON users;
GRANT CONNECT, RESOURCE TO user1;

CREATE TABLE system.nhanvien (
  id_nhanvien NUMBER,
  ho          VARCHAR2(50),
  ten         VARCHAR2(50),
  sdt         VARCHAR2(20),
  ngaysinh    DATE,
  luong       NUMBER
);

INSERT INTO system.nhanvien VALUES (1,'Le','Minh Duc','0192738834',TO_DATE('03-12-1990','DD-MM-YYYY'),10000000);
INSERT INTO system.nhanvien VALUES (2,'Nguyen','Minh An','0170638834',TO_DATE('13-02-1987','DD-MM-YYYY'),12000000);
INSERT INTO system.nhanvien VALUES (3,'Doan','Minh Ngoc','0199077134',TO_DATE('10-11-1990','DD-MM-YYYY'),11500000);
INSERT INTO system.nhanvien VALUES (4,'Le','Hoang Linh','0120638834',TO_DATE('01-01-1989','DD-MM-YYYY'),12500000);
INSERT INTO system.nhanvien VALUES (5,'Doan','Kim Ngoc Diep','0987053834',TO_DATE('07-09-1985','DD-MM-YYYY'),10000000);
INSERT INTO system.nhanvien VALUES (6,'Trinh','Minh Ly','0989980834',TO_DATE('02-11-1988','DD-MM-YYYY'),13000000);
INSERT INTO system.nhanvien VALUES (7,'Cao','Minh Tan','0121458834',TO_DATE('03-12-1983','DD-MM-YYYY'),11250000);
INSERT INTO system.nhanvien VALUES (8,'Trinh','Bao Minh','0192311834',TO_DATE('06-04-1990','DD-MM-YYYY'),11000000);
INSERT INTO system.nhanvien VALUES (9,'Phuong','Minh Chi','0191456742',TO_DATE('08-12-1991','DD-MM-YYYY'),12000000);
INSERT INTO system.nhanvien VALUES (10,'Cao','Van Long','0104078834',TO_DATE('13-08-1987','DD-MM-YYYY'),11250000);
COMMIT;

GRANT SELECT, INSERT, UPDATE, DELETE ON system.nhanvien TO user1;

-- indexes BEFORE the attack, so stale key values are left behind (scripts 03/04)
CREATE UNIQUE INDEX system.pk_nhanvien ON system.nhanvien(id_nhanvien);
CREATE INDEX system.idx_luong ON system.nhanvien(luong);

-- after restart, run these queries to check if setup is successful
--SELECT COUNT(*), COUNT(DISTINCT id_nhanvien) FROM system.nhanvien;   -- expect 10, 10
--SELECT index_name FROM dba_indexes WHERE owner='SYSTEM' AND table_name='NHANVIEN';   -- PK_NHANVIEN, IDX_LUONG
--SELECT name, value FROM v$parameter WHERE name = 'audit_trail'; --expect DB, EXTENDED