#!/usr/bin/env bash
set -euo pipefail

: "${ORACLE_PASSWORD:?ORACLE_PASSWORD is required}"
container="proxima-oracle-ops-ci-$RANDOM"
owner_a="$(openssl rand -base64 36 | tr -d '\n')"
owner_b="$(openssl rand -base64 36 | tr -d '\n')"
app_a="$(openssl rand -base64 36 | tr -d '\n')"
app_b="$(openssl rand -base64 36 | tr -d '\n')"
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$container" -p 127.0.0.1:1522:1521 \
  -e ORACLE_PASSWORD="$ORACLE_PASSWORD" gvenzl/oracle-free:23-slim-faststart >/dev/null
ready=0
for _ in $(seq 1 120); do
  if docker exec "$container" bash -lc 'printf "SELECT 1 FROM dual;\nEXIT\n" | sqlplus -L -s system/"$ORACLE_PASSWORD"@//localhost:1521/FREEPDB1' >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 5
done
if [[ "$ready" != 1 ]]; then docker logs "$container"; echo "Oracle Free did not become ready" >&2; exit 1; fi

docker exec -i "$container" bash -lc 'sqlplus -L -s system/"$ORACLE_PASSWORD"@//localhost:1521/FREEPDB1' <<SQL
WHENEVER SQLERROR EXIT FAILURE
CREATE USER PROXIMA_OPS_A_OWNER IDENTIFIED BY "$owner_a" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP QUOTA 100M ON USERS;
GRANT CREATE SESSION, CREATE TABLE, CREATE SEQUENCE, CREATE VIEW, CREATE PROCEDURE, CREATE TRIGGER TO PROXIMA_OPS_A_OWNER;
ALTER USER PROXIMA_OPS_A_OWNER DEFAULT ROLE NONE;
CREATE USER PROXIMA_OPS_A_APP IDENTIFIED BY "$app_a" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO PROXIMA_OPS_A_APP;
ALTER USER PROXIMA_OPS_A_APP DEFAULT ROLE NONE;
CREATE USER PROXIMA_OPS_B_OWNER IDENTIFIED BY "$owner_b" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP QUOTA 100M ON USERS;
GRANT CREATE SESSION, CREATE TABLE, CREATE SEQUENCE, CREATE VIEW, CREATE PROCEDURE, CREATE TRIGGER TO PROXIMA_OPS_B_OWNER;
ALTER USER PROXIMA_OPS_B_OWNER DEFAULT ROLE NONE;
CREATE USER PROXIMA_OPS_B_APP IDENTIFIED BY "$app_b" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO PROXIMA_OPS_B_APP;
ALTER USER PROXIMA_OPS_B_APP DEFAULT ROLE NONE;
EXIT
SQL

owner_sql() {
  local user="$1" password="$2"
  docker exec -i -e DB_USER="$user" -e DB_PASSWORD="$password" "$container" bash -lc \
    'exec sqlplus -L -s "$DB_USER/$DB_PASSWORD@//localhost:1521/FREEPDB1"'
}
app_sql() {
  local user="$1" password="$2"
  docker exec -i -e DB_USER="$user" -e DB_PASSWORD="$password" "$container" bash -lc \
    'exec sqlplus -L -s "$DB_USER/$DB_PASSWORD@//localhost:1521/FREEPDB1"'
}

owner_sql PROXIMA_OPS_A_OWNER "$owner_a" <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
CREATE TABLE records(id NUMBER PRIMARY KEY, payload VARCHAR2(80));
INSERT INTO records VALUES (1, 'a-seed');
COMMIT;
EXIT
SQL
owner_sql PROXIMA_OPS_B_OWNER "$owner_b" <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
CREATE TABLE records(id NUMBER PRIMARY KEY, payload VARCHAR2(80));
INSERT INTO records VALUES (1, 'b-seed');
COMMIT;
EXIT
SQL

docker exec -i "$container" bash -lc 'sqlplus -L -s system/"$ORACLE_PASSWORD"@//localhost:1521/FREEPDB1' <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
GRANT INSERT, UPDATE ON PROXIMA_OPS_A_OWNER.RECORDS TO PROXIMA_OPS_A_APP;
GRANT DELETE ON PROXIMA_OPS_B_OWNER.RECORDS TO PROXIMA_OPS_B_APP;
EXIT
SQL

app_sql PROXIMA_OPS_A_APP "$app_a" <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
INSERT INTO PROXIMA_OPS_A_OWNER.RECORDS VALUES (2, 'a-write-ok');
COMMIT;
EXIT
SQL
app_sql PROXIMA_OPS_B_APP "$app_b" <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
DELETE FROM PROXIMA_OPS_B_OWNER.RECORDS WHERE id = 1;
COMMIT;
EXIT
SQL

expect_denied() {
  local user="$1" password="$2" statement="$3"
  if app_sql "$user" "$password" <<SQL >/tmp/proxima-oracle-operation-denial.log 2>&1
WHENEVER SQLERROR EXIT FAILURE
$statement
EXIT
SQL
  then
    echo "Oracle operation policy failure: $user unexpectedly executed: $statement" >&2
    cat /tmp/proxima-oracle-operation-denial.log >&2
    exit 1
  fi
}
expect_denied PROXIMA_OPS_A_APP "$app_a" "SELECT payload FROM PROXIMA_OPS_A_OWNER.RECORDS"
expect_denied PROXIMA_OPS_A_APP "$app_a" "DELETE FROM PROXIMA_OPS_A_OWNER.RECORDS WHERE id = 1"
expect_denied PROXIMA_OPS_B_APP "$app_b" "INSERT INTO PROXIMA_OPS_B_OWNER.RECORDS VALUES (2, 'blocked')"
expect_denied PROXIMA_OPS_B_APP "$app_b" "SELECT payload FROM PROXIMA_OPS_B_OWNER.RECORDS"

docker exec -i "$container" bash -lc 'sqlplus -L -s system/"$ORACLE_PASSWORD"@//localhost:1521/FREEPDB1' <<'SQL'
WHENEVER SQLERROR EXIT FAILURE
SELECT grantee, privilege FROM dba_sys_privs
 WHERE grantee IN ('PROXIMA_OPS_A_APP','PROXIMA_OPS_B_APP');
SELECT grantee, granted_role FROM dba_role_privs
 WHERE grantee IN ('PROXIMA_OPS_A_APP','PROXIMA_OPS_B_APP');
SELECT grantee, owner, table_name, privilege, grantable FROM dba_tab_privs
 WHERE grantee IN ('PROXIMA_OPS_A_APP','PROXIMA_OPS_B_APP');
EXIT
SQL

echo "Oracle custom operation enforcement (write-only and delete-only application identities): PASS"
