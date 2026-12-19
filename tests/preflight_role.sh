#!/usr/bin/env bash
# The role pre-flight (scripts/preflight_role.sql, readiness A5) against a real PostgreSQL: one role
# that passes, and one role per FAIL case, each with a single defect, so every check is shown to
# fire on the thing it is about and on nothing else. Needs docker; no binary, no psql on the host.
#
#   ./tests/preflight_role.sh                       # postgres:17
#   PG_IMAGE=postgres:13 ./tests/preflight_role.sh
#   KEEP=1 ./tests/preflight_role.sh                # leave the containers up for inspection
set -uo pipefail
cd "$(dirname "$0")/.."
SQL=scripts/preflight_role.sql
PG_IMAGE=${PG_IMAGE:-postgres:17}

PASS=0; FAIL=0
ok(){ printf '  \033[32mPASS\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
no(){ printf '  \033[31mFAIL\033[0m %s\n     %s\n' "$1" "${2:-}"; FAIL=$((FAIL+1)); }
section(){ printf '\n== %s ==\n' "$1"; }

command -v docker >/dev/null || { echo 'docker required'; exit 1; }
C=a5_pg_$$
SB=a5_sb_$$
cleanup(){
  [ -n "${KEEP:-}" ] && { echo "left running: $C $SB"; return; }
  docker stop "$C" "$SB" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM
PW=a5_$RANDOM$RANDOM
docker run -d --rm --name "$C" -e POSTGRES_PASSWORD="$PW" "$PG_IMAGE" >/dev/null \
  || { echo "fixture failed: could not start $PG_IMAGE"; exit 1; }
for _ in $(seq 1 60); do docker exec "$C" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 1
for _ in $(seq 1 30); do docker exec "$C" psql -U postgres -tAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
VER=$(docker exec "$C" psql -U postgres -tAc 'show server_version_num' | tr -d ' ')
echo "PostgreSQL $(docker exec "$C" psql -U postgres -tAc 'show server_version')"

docker exec -i "$C" psql -U postgres -X -q -v ON_ERROR_STOP=1 >/dev/null <<'SQL' || { echo "fixture failed"; exit 1; }
SELECT current_setting('server_version_num')::int >= 140000 AS pg14,
       current_setting('server_version_num')::int >= 150000 AS pg15,
       current_setting('server_version_num')::int >= 170000 AS pg17 \gset
-- A database that a careful operator has prepared: nothing for PUBLIC beyond CONNECT here.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
CREATE SCHEMA app;
CREATE SCHEMA other;
CREATE TABLE app.orders (id int, total numeric);
CREATE SEQUENCE app.seq;
CREATE TABLE app.staff (id int, name text, ssn text);
CREATE TABLE app.people (id int, ssn text, ssn_last4 text GENERATED ALWAYS AS (right(ssn, 4)) STORED);
CREATE VIEW app.v_staff AS SELECT id, ssn AS s FROM app.staff;
CREATE VIEW app.v_whole AS SELECT s.id, s::text AS t FROM app.staff s;
CREATE MATERIALIZED VIEW app.mv_staff AS SELECT id, ssn AS s FROM app.staff;
CREATE TABLE app.staff_backup (id int, ssn_copy text);
CREATE TABLE app.owned (id int);
CREATE TABLE other.misc (id int);
CREATE FUNCTION app.get_ssn(int) RETURNS text LANGUAGE sql SECURITY DEFINER
  AS $$ SELECT ssn FROM app.staff WHERE id = $1 $$;
REVOKE EXECUTE ON FUNCTION app.get_ssn(int) FROM PUBLIC;
CREATE EXTENSION postgres_fdw;
CREATE SERVER loopback FOREIGN DATA WRAPPER postgres_fdw OPTIONS (dbname 'postgres');
CREATE FOREIGN TABLE app.f_staff (id int, s text OPTIONS (column_name 'ssn'))
  SERVER loopback OPTIONS (schema_name 'app', table_name 'staff');
CREATE FOREIGN TABLE app.f_other (id int) SERVER loopback OPTIONS (schema_name 'other', table_name 'misc');
CREATE ROLE w_group NOLOGIN;
GRANT DELETE ON app.orders TO w_group;
\if :pg15
CREATE VIEW app.v_inv WITH (security_invoker = true) AS SELECT id, ssn FROM app.staff;
\endif

-- Every role starts as the good one: the shape --print-setup-sql generates, plus the A3 limits.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['a5_good','b_nologin','b_super','b_createrole','b_member','b_owner',
      'b_insert','b_colupd','b_trigger','b_refs','b_maintain','b_group','b_seq','b_sequsage',
      'b_create','b_temp','b_otherdb','b_param','b_secdef','b_extra','b_r1','b_r2','b_r3','b_r3w',
      'b_r3m','b_r4','b_r4w','b_r6','b_inv','b_limits'] LOOP
    EXECUTE format('CREATE ROLE %I LOGIN NOINHERIT CONNECTION LIMIT 17', r);
    EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', r, '30s');
    EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', r, '10s');
    EXECUTE format('ALTER ROLE %I SET work_mem = %L', r, '16MB');
    EXECUTE format('ALTER ROLE %I SET temp_file_limit = %L', r, '1GB');
    EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', r);
    EXECUTE format('GRANT USAGE ON SCHEMA app TO %I', r);
    EXECUTE format('GRANT SELECT ON app.orders TO %I', r);
    EXECUTE format('GRANT SELECT (id, name) ON app.staff TO %I', r);
  END LOOP;
END $$;

-- One defect each.
ALTER ROLE b_nologin NOLOGIN;
ALTER ROLE b_super SUPERUSER;
ALTER ROLE b_createrole CREATEROLE;
\if :pg14
GRANT pg_read_all_data TO b_member;
\else
GRANT pg_read_server_files TO b_member;
\endif
ALTER TABLE app.owned OWNER TO b_owner;
GRANT INSERT ON app.orders TO b_insert;
GRANT UPDATE (total) ON app.orders TO b_colupd;
GRANT TRIGGER ON app.orders TO b_trigger;
GRANT REFERENCES (id) ON app.orders TO b_refs;
\if :pg17
GRANT MAINTAIN ON app.orders TO b_maintain;
\endif
GRANT w_group TO b_group;
GRANT UPDATE ON SEQUENCE app.seq TO b_seq;
GRANT USAGE ON SEQUENCE app.seq TO b_sequsage;
GRANT CREATE ON SCHEMA app TO b_create;
GRANT TEMPORARY ON DATABASE postgres TO b_temp;
GRANT CONNECT ON DATABASE template1 TO b_otherdb;
\if :pg15
GRANT SET ON PARAMETER temp_file_limit TO b_param;
\endif
GRANT EXECUTE ON FUNCTION app.get_ssn(int) TO b_secdef;
GRANT USAGE ON SCHEMA other TO b_extra;
GRANT SELECT ON other.misc TO b_extra;
GRANT SELECT ON app.staff TO b_r1;
GRANT SELECT (id, ssn_last4) ON app.people TO b_r2;
GRANT SELECT ON app.v_staff TO b_r3;
GRANT SELECT ON app.v_whole TO b_r3w;
GRANT SELECT ON app.mv_staff TO b_r3m;
GRANT SELECT ON app.f_staff TO b_r4;
GRANT SELECT ON app.f_other TO b_r4w;
GRANT SELECT ON app.staff_backup TO b_r6;
\if :pg15
GRANT SELECT ON app.v_inv TO b_inv;
\endif
ALTER ROLE b_limits RESET ALL;
ALTER ROLE b_limits CONNECTION LIMIT -1;

-- The operator's monitoring role: not a superuser.
CREATE ROLE a5_mon LOGIN;
GRANT pg_monitor TO a5_mon;
SQL

# pg_dump 17.6+ wraps its output in \restrict <random key>; that line differs on every run.
snapshot(){ docker exec "$C" pg_dumpall -U postgres --schema-only 2>/dev/null | grep -Ev '^\\(un)?restrict ' | md5sum; }
BEFORE=$(snapshot)

OUT=''
run(){ # run <role> [as-user] -> $OUT
  OUT=$(docker exec -i "$C" psql -U "${2:-postgres}" -d postgres -X -v role="$1" -v redact=ssn \
          -v 'tables=app.*' -v schemas=app -f - < "$SQL" 2>&1)
}
ids(){ printf '%s\n' "$OUT" | awk -v s="$1" '$1 == s { print $2 }' | sort | tr '\n' ' ' | sed 's/ $//'; }
# expect <role> <FAIL ids> <WARN ids>: exactly these, nothing else (SKIP never).
expect(){
  local role=$1 want_f=$2 want_w=$3
  run "$role"
  local got_f got_w got_s
  got_f=$(ids FAIL); got_w=$(ids WARN); got_s=$(ids SKIP)
  if [ "$got_f" = "$want_f" ] && [ "$got_w" = "$want_w" ] && [ -z "$got_s" ] \
     && printf '%s\n' "$OUT" | grep -q '^Summary: '; then
    ok "$role: FAIL [${want_f}] WARN [${want_w}]"
  else
    no "$role: FAIL [${want_f}] WARN [${want_w}]" "got FAIL [$got_f] WARN [$got_w] SKIP [$got_s]"
    printf '%s\n' "$OUT" | sed 's/^/       | /' | head -80
  fi
}
# includes <role> <id>: a role with several problems at once; the named check must be among them.
includes(){
  run "$1"
  case " $(ids FAIL) " in
    *" $2 "*) ok "$1: $2 FAILs (among: $(ids FAIL))" ;;
    *) no "$1: $2 FAILs" "got FAIL [$(ids FAIL)]" ;;
  esac
}

section "the good role"
run a5_good
GOOD=$OUT
printf '%s\n' "$OUT" | sed 's/^/       | /'
expect a5_good "" ""
m=$(ids MANUAL)
[ "$m" = "A2.1 A3.7" ] && ok "good role: MANUAL only for the replica question and the cgroup limit" \
  || no "good role: MANUAL only A2.1 A3.7" "got [$m]"
printf '%s\n' "$GOOD" | grep -q 'Verdict: no FAIL' && ok "good role: verdict says no FAIL" \
  || no "good role: verdict" "$(printf '%s\n' "$GOOD" | tail -1)"

section "the same check as a monitoring role (not a superuser)"
run a5_good a5_mon
MON=$OUT
if [ "$(printf '%s\n' "$MON" | grep -v '^checked ')" = "$(printf '%s\n' "$GOOD" | grep -v '^checked ')" ]; then
  ok "a pg_monitor member gets the same protocol as the superuser"
else
  no "monitoring role output differs" "$(diff <(printf '%s\n' "$GOOD") <(printf '%s\n' "$MON") | head -20)"
fi
printf '%s\n' "$MON" | grep -q '^checked by   a5_mon (not a superuser)' && ok "the protocol says who ran it" \
  || no "the protocol says who ran it" ""

section "one defect per role: each FAIL case"
expect b_nologin    "A1.1" ""
includes b_super    "A1.2"
expect b_createrole "A1.2" ""
includes b_member   "A1.3"
if [ "$VER" -ge 140000 ]; then includes b_member "R1"; fi
includes b_owner    "A1.4"
expect b_insert     "A1.5" ""
expect b_colupd     "A1.5" ""
expect b_trigger    "A1.5" ""
expect b_refs       "A1.5" ""
if [ "$VER" -ge 170000 ]; then expect b_maintain "A1.5" ""; fi
expect b_group      "A1.5" ""
expect b_seq        "A1.6" ""
expect b_sequsage   ""     "A1.6"
expect b_create     "A1.7" ""
expect b_temp       "A1.8" ""
expect b_otherdb    ""     "A1.9"
if [ "$VER" -ge 150000 ]; then expect b_param "A1.10" ""; fi
expect b_secdef     "A1.11 R5" ""
expect b_extra      "A1.12 A1.13" ""
expect b_r1         "R1" ""
expect b_r2         "R2" ""
expect b_r3         "R3" ""
expect b_r3w        "R3" ""
expect b_r3m        "R3" ""
expect b_r4         "R4" ""
expect b_r4w        ""   "R4"
expect b_r6         ""   "R6"
if [ "$VER" -ge 150000 ]; then expect b_inv "" "R1"; fi
expect b_limits     "A3.1 A3.2 A3.3 A3.4 A3.5" "A3.6"

section "inputs and edge cases"
OUT=$(docker exec -i "$C" psql -U postgres -X -v role=no_such_role -f - < "$SQL" 2>&1)
printf '%s\n' "$OUT" | grep -q '^FAIL   A1.1  role no_such_role does not exist' \
  && ok "a missing role is a FAIL, not a crash" || no "missing role" "$OUT"
OUT=$(docker exec -i "$C" psql -U postgres -X -v role=b_r1 -f - < "$SQL" 2>&1)
printf '%s\n' "$OUT" | grep -q '^SKIP   R1-R6 no -v redact given' \
  && ok "without -v redact the redaction checks say they did not run" || no "no redact" "$OUT"
OUT=$(docker exec -i "$C" psql -U postgres -X -v role=b_r1 -v 'redact= Staff.SSN , ' -f - < "$SQL" 2>&1)
[ "$(ids FAIL)" = "R1" ] && ok "redact list is normalised like MCP_REDACT_COLUMNS (case, spaces, table prefix)" \
  || no "redact normalisation" "got FAIL [$(ids FAIL)]"
OUT=$(docker exec -i "$C" psql -U postgres -X -v role=a5_good -v redact=ssn -f - < "$SQL" 2>&1)
printf '%s\n' "$OUT" | grep -q '^MANUAL A1.12' && printf '%s\n' "$OUT" | grep -q '^MANUAL A1.13' \
  && ok "without -v tables / -v schemas the read surface is listed for the operator to confirm" \
  || no "MANUAL surface" "$(ids MANUAL)"

section "the wrapper"
PSQL="docker exec -i $C psql -U postgres" MCP_REDACT_COLUMNS=ssn MCP_ALLOW_TABLES='app.*' MCP_ALLOW_SCHEMAS=app \
  sh scripts/preflight_role.sh a5_good >/dev/null 2>&1
rc=$?; [ $rc -eq 0 ] && ok "wrapper exits 0 for the good role" || no "wrapper good" "exit $rc"
PSQL="docker exec -i $C psql -U postgres" MCP_REDACT_COLUMNS=ssn MCP_ALLOW_TABLES='app.*' MCP_ALLOW_SCHEMAS=app \
  sh scripts/preflight_role.sh b_r3 >/dev/null 2>&1
rc=$?; [ $rc -eq 1 ] && ok "wrapper exits 1 when a check FAILs" || no "wrapper bad" "exit $rc"
PSQL="docker exec -i $C psql -U postgres -h 127.0.0.1 -p 1" sh scripts/preflight_role.sh a5_good >/dev/null 2>&1
rc=$?; [ $rc -eq 3 ] && ok "wrapper exits 3 when the check could not run" || no "wrapper unreachable" "exit $rc"

section "it changed nothing"
[ "$(snapshot)" = "$BEFORE" ] && ok "schema, roles and settings identical before and after every run" \
  || no "the database changed" ""
# Statements start at the beginning of a line in that file; none of them may be one that writes,
# and the transaction may only end in ROLLBACK.
W='^[[:space:]]*(INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|COPY|DO|CALL|VACUUM|ANALYZE|REFRESH|LOCK|COMMIT|END|PREPARE|SECURITY|COMMENT|REINDEX|CLUSTER|IMPORT|LISTEN|NOTIFY)([[:space:]]|;|$)'
if grep -Eq "$W" "$SQL"; then
  no "the script contains no write statement" "$(grep -En "$W" "$SQL" | head)"
else
  ok "the script contains no write statement"
fi
[ "$(grep -c '^BEGIN TRANSACTION READ ONLY;' "$SQL")" = 1 ] && [ "$(grep -c '^ROLLBACK;' "$SQL")" = 2 ] \
  && ok "everything runs in BEGIN TRANSACTION READ ONLY and ends in ROLLBACK" \
  || no "read-only transaction" ""

section "a hot standby (A2)"
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$C")
docker exec "$C" sh -c "echo 'host replication postgres all md5' >> \"\$PGDATA/pg_hba.conf\"" \
  && docker exec "$C" psql -U postgres -tAc 'select pg_reload_conf()' >/dev/null
docker run -d --rm --name "$SB" --user postgres -e PGPASSWORD="$PW" "$PG_IMAGE" sh -c \
  "pg_basebackup -h $IP -U postgres -D /var/lib/postgresql/data/sb -R -X stream && chmod 700 /var/lib/postgresql/data/sb && exec postgres -D /var/lib/postgresql/data/sb" >/dev/null
for _ in $(seq 1 60); do docker exec "$SB" psql -U postgres -tAc 'select pg_is_in_recovery()' 2>/dev/null | grep -q t && break; sleep 1; done
OUT=$(docker exec -i "$SB" psql -U postgres -X -v role=a5_good -v redact=ssn -v 'tables=app.*' -v schemas=app -f - < "$SQL" 2>&1)
if printf '%s\n' "$OUT" | grep -q '^PASS   A2.1  connected to a hot standby'; then
  ok "on a standby A2.1 is a PASS"
  [ "$(ids FAIL)$(ids WARN)$(ids SKIP)" = "" ] && [ "$(ids MANUAL)" = "A3.7" ] \
    && ok "good role on the standby: everything PASS except the cgroup item" \
    || no "good role on the standby" "FAIL [$(ids FAIL)] WARN [$(ids WARN)] SKIP [$(ids SKIP)] MANUAL [$(ids MANUAL)]"
  printf '%s\n' "$OUT" | sed 's/^/       | /' | grep -E 'A2|Summary'
else
  no "on a standby A2.1 is a PASS" "$(printf '%s\n' "$OUT" | head -20)"
fi

printf '\n%s passed, %s failed (%s)\n' "$PASS" "$FAIL" "$PG_IMAGE"
[ "$FAIL" -eq 0 ]
