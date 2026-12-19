-- Pre-flight check of the database role postgres-mcp-hardened will connect as.
--
-- Run it against the client's database BEFORE starting the server, as a superuser or as a
-- monitoring role (any role that can read the system catalogs; pg_monitor is plenty):
--
--   psql -X -v role=mcp_reader -v redact=ssn,email -f scripts/preflight_role.sql "$ADMIN_URL"
--
-- Optional variables (comma-separated lists):
--   -v redact=ssn,email          the server's MCP_REDACT_COLUMNS
--   -v tables=public.orders,app.*  the relations the role is meant to read (schema.table or schema.*)
--   -v schemas=public,app          the schemas the role is meant to use
--
-- It prints one line per check, PASS / FAIL / WARN / MANUAL / SKIP, with details indented below,
-- and a summary. Paste the whole output into the deployment record. scripts/preflight_role.sh wraps
-- it and exits 1 when anything FAILs.
--
-- It changes nothing. Everything runs inside BEGIN READ ONLY and ends in ROLLBACK; the only SET is
-- a statement_timeout for this session. No temporary objects, no functions are created.
--
-- The checks mirror the server's own (src/posture.rs, and the redaction discovery in
-- src/startup.rs: DERIVED_SQL and VIEWS_SQL), asked about the named role instead of current_user,
-- and about EVERY role it may become (pg_has_role ... 'MEMBER'): a NOINHERIT role does not hold its
-- groups' privileges until it runs SET ROLE, but it can run SET ROLE.

\set QUIET on
\set ON_ERROR_STOP off
-- A failed check must not abort the ones after it: psql wraps each statement in a savepoint.
\set ON_ERROR_ROLLBACK on
\pset footer off
\pset tuples_only on
\pset format unaligned

\if :{?role}
\else
\echo 'usage: psql -X -v role=<server role> [-v redact=a,b] [-v tables=s.t,s.*] [-v schemas=s1,s2] -f scripts/preflight_role.sql'
\quit
\endif
\if :{?redact}
\else
\set redact ''
\endif
\if :{?tables}
\else
\set tables ''
\endif
\if :{?schemas}
\else
\set schemas ''
\endif

BEGIN TRANSACTION READ ONLY;
SET LOCAL statement_timeout = '120s';
SET LOCAL lock_timeout = '5s';

\set n_pass 0
\set n_fail 0
\set n_warn 0
\set n_manual 0
\set n_skip 0

-- Inputs, normalised the way the server normalises MCP_REDACT_COLUMNS: split on commas, trim,
-- lower-case, keep the part after the last dot (`staff.ssn` also means the bare column `ssn`).
SELECT coalesce((SELECT array_agg(DISTINCT x ORDER BY x)
                   FROM (SELECT regexp_replace(lower(btrim(p)), '^.*\.', '') AS x
                           FROM unnest(string_to_array(:'redact', ',')) p) s
                  WHERE x <> ''), '{}')::text AS pats,
       coalesce((SELECT array_agg(DISTINCT lower(btrim(p)))
                   FROM unnest(string_to_array(:'tables', ',')) p WHERE btrim(p) <> ''), '{}')::text
           AS tlist,
       coalesce((SELECT array_agg(DISTINCT lower(btrim(p)))
                   FROM unnest(string_to_array(:'schemas', ',')) p WHERE btrim(p) <> ''), '{}')::text
           AS slist,
       :'redact' <> '' AS have_redact,
       current_setting('server_version_num')::int >= 150000 AS pg15,
       current_setting('server_version_num')::int >= 170000 AS pg17,
       (SELECT oid FROM pg_database WHERE datname = current_database()) AS db_oid,
       coalesce((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false) AS runner_super
\gset

\echo '== postgres-mcp-hardened role pre-flight (readiness A1-A3, A5) =='
SELECT format('checked at   %s', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS "UTC"'))
UNION ALL SELECT format('server       PostgreSQL %s', current_setting('server_version'))
UNION ALL SELECT format('host:port    %s:%s', coalesce(host(inet_server_addr()), 'local socket'),
                        coalesce(inet_server_port()::text, current_setting('port')))
UNION ALL SELECT format('database     %s', current_database())
UNION ALL SELECT format('checked by   %s (%s)', current_user,
                        CASE WHEN :'runner_super'::bool THEN 'superuser' ELSE 'not a superuser' END)
UNION ALL SELECT format('role         %s', :'role')
UNION ALL SELECT format('redact       %s', CASE WHEN :'have_redact'::bool THEN :'pats' ELSE '(none given)' END)
UNION ALL SELECT format('tables       %s', CASE WHEN :'tables' <> '' THEN :'tlist' ELSE '(none given)' END)
UNION ALL SELECT format('schemas      %s', CASE WHEN :'schemas' <> '' THEN :'slist' ELSE '(none given)' END);
\echo ''

-- The role itself. Without it nothing else means anything.
SELECT coalesce((SELECT oid FROM pg_roles WHERE rolname = :'role'), 0) AS role_oid \gset
SELECT :role_oid = 0 AS no_role \gset
\if :no_role
SELECT format('FAIL   A1.1  role %s does not exist in this cluster; nothing else was checked', :'role');
ROLLBACK;
\echo ''
\echo 'Summary: 1 FAIL. Verdict: NOT READY.'
\quit
\endif

-- Every role the server's role may become, itself included. All privilege checks below ask each of
-- them, so a privilege held by a group the role can SET ROLE to is counted.
SELECT coalesce(string_agg(quote_ident(rolname), ', ' ORDER BY rolname) FILTER (WHERE oid <> :role_oid), '')
           AS member_of
  FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER') \gset

\echo '-- A1  Role: login, no write path, reads only what it should'

-- ---------------------------------------------------------------------------------------------
\set id A1.1
\set st SKIP
SELECT CASE WHEN rolcanlogin THEN 'PASS' ELSE 'FAIL' END AS st,
       format('%-6s %-5s %s', CASE WHEN rolcanlogin THEN 'PASS' ELSE 'FAIL' END, :'id',
              CASE WHEN rolcanlogin THEN 'role can LOGIN' ELSE 'role has NOLOGIN: the server cannot connect as it' END)
       || format(E'\n             - %s, connection limit %s, password valid until %s',
                 CASE WHEN rolinherit THEN 'INHERIT' ELSE 'NOINHERIT' END,
                 rolconnlimit, coalesce(rolvaliduntil::text, 'no expiry'))
       AS txt
  FROM pg_roles WHERE oid = :role_oid \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
\set id A1.2
\set st SKIP
WITH f(item) AS (
    SELECT x FROM pg_roles r, LATERAL (VALUES
        (CASE WHEN r.rolsuper THEN 'SUPERUSER' END),
        (CASE WHEN r.rolbypassrls THEN 'BYPASSRLS (row-level security does not apply)' END),
        (CASE WHEN r.rolcreatedb THEN 'CREATEDB' END),
        (CASE WHEN r.rolcreaterole THEN 'CREATEROLE' END),
        (CASE WHEN r.rolreplication THEN 'REPLICATION (can stream the whole cluster)' END)) v(x)
     WHERE r.oid = :role_oid AND x IS NOT NULL),
g AS (SELECT count(*) AS n, array_agg(item ORDER BY item) AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE or REPLICATION'
                       ELSE 'role attributes beyond a reader' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- The predefined roles the server's own gate refuses (posture.rs MEMBERSHIPS_SQL), plus any role
-- with a dangerous attribute. Other predefined roles are a WARN: they read more than a schema.
\set id A1.3
\set st SKIP
WITH m AS (SELECT oid, rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
             FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER') AND oid <> :role_oid),
f(sev, item) AS (
    SELECT CASE WHEN rolname IN ('pg_write_all_data','pg_read_all_data','pg_read_server_files',
                                 'pg_write_server_files','pg_execute_server_program','pg_maintain',
                                 'pg_signal_backend','pg_checkpoint')
                  OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication
                THEN 'FAIL'
                WHEN rolname LIKE 'pg\_%' THEN 'WARN' END,
           format('member of %s%s', quote_ident(rolname),
                  CASE WHEN rolname = 'pg_read_all_data' THEN ' (reads every table and column, redacted ones too)'
                       WHEN rolname = 'pg_write_all_data' THEN ' (writes every table)'
                       WHEN rolsuper THEN ' (a superuser)'
                       WHEN rolname IN ('pg_read_all_stats','pg_monitor')
                           THEN ' (sees the SQL text of other sessions in pg_stat_activity)'
                       ELSE '' END)
      FROM m),
g AS (SELECT count(*) FILTER (WHERE sev = 'FAIL') AS nf, count(*) FILTER (WHERE sev = 'WARN') AS nw,
             array_agg(sev || ': ' || item ORDER BY sev, item) FILTER (WHERE sev IS NOT NULL) AS a FROM f),
v AS (SELECT CASE WHEN nf > 0 THEN 'FAIL' WHEN nw > 0 THEN 'WARN' ELSE 'PASS' END AS st, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN st = 'PASS' THEN 'no membership in predefined or privileged roles'
                       ELSE 'membership in roles that can do more than read the chosen tables' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || coalesce(E'\n             - may become (SET ROLE): ' || nullif(:'member_of', ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- An owner may ALTER, DROP and GRANT whatever it owns, whatever the ACL says.
\set id A1.4
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT format('database %I', datname) FROM pg_database WHERE datdba IN (SELECT oid FROM m)
    UNION ALL
    SELECT format('schema %I', nspname) FROM pg_namespace
     WHERE nspowner IN (SELECT oid FROM m) AND nspname !~ '^pg_(toast_)?temp_'
    UNION ALL
    SELECT format('%s %I.%I', CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'table' WHEN 'v' THEN 'view'
                                  WHEN 'm' THEN 'materialized view' WHEN 'f' THEN 'foreign table'
                                  WHEN 'S' THEN 'sequence' ELSE 'relation' END, n.nspname, c.relname)
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relowner IN (SELECT oid FROM m) AND c.relkind IN ('r','p','v','m','f','S')
    UNION ALL
    SELECT format('function %s', p.oid::regprocedure) FROM pg_proc p
     WHERE p.proowner IN (SELECT oid FROM m)
    UNION ALL
    SELECT format('large object %s', l.oid) FROM pg_largeobject_metadata l
     WHERE l.lomowner IN (SELECT oid FROM m)),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'owns no database, schema, relation, function or large object'
                       ELSE format('owns %s object(s): an owner can ALTER, DROP and GRANT them', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- Write privileges on tables, views, materialized views and foreign tables, at table or column
-- level. A superset of the server's writable_sql (which counts INSERT/UPDATE/DELETE/TRUNCATE):
-- REFERENCES and TRIGGER are on the list too, and MAINTAIN on PostgreSQL 17+.
\set id A1.5
\set st SKIP
\if :pg17
\set tprivs '{DELETE,TRUNCATE,TRIGGER,MAINTAIN}'
\else
\set tprivs '{DELETE,TRUNCATE,TRIGGER}'
\endif
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
rels AS (SELECT c.oid, format('%I.%I', n.nspname, c.relname) AS name
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE c.relkind IN ('r','p','v','m','f')
            AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_toast'),
hits AS (
    SELECT r.name, p, m.rolname FROM rels r CROSS JOIN unnest(:'tprivs'::text[]) p
      JOIN m ON has_table_privilege(m.oid, r.oid, p)
    UNION ALL
    -- has_any_column_privilege is true for a table-level grant too.
    SELECT r.name, p, m.rolname FROM rels r CROSS JOIN unnest('{INSERT,UPDATE,REFERENCES}'::text[]) p
      JOIN m ON has_any_column_privilege(m.oid, r.oid, p)),
f(item) AS (SELECT format('%s: %s (held by %s)', name, string_agg(DISTINCT p, ', '),
                          string_agg(DISTINCT quote_ident(rolname), ', '))
              FROM hits GROUP BY name),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER'
                                       || CASE WHEN :'pg17'::bool THEN '/MAINTAIN' ELSE '' END
                                       || ' on any relation, at table or column level'
                       ELSE format('write privileges on %s relation(s)', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- Sequences: UPDATE allows setval (FAIL). USAGE allows nextval, which advances the sequence: the
-- server reports it as a note, not a refusal, so here it is a WARN.
\set id A1.6
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
s AS (SELECT c.oid, format('%I.%I', n.nspname, c.relname) AS name
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'S'),
f(sev, item) AS (
    SELECT CASE WHEN bool_or(has_sequence_privilege(m.oid, s.oid, 'UPDATE')) THEN 'FAIL' ELSE 'WARN' END,
           s.name || CASE WHEN bool_or(has_sequence_privilege(m.oid, s.oid, 'UPDATE'))
                          THEN ': UPDATE (setval)' ELSE ': USAGE (nextval)' END
      FROM s CROSS JOIN m
     WHERE has_sequence_privilege(m.oid, s.oid, 'UPDATE') OR has_sequence_privilege(m.oid, s.oid, 'USAGE')
     GROUP BY s.name),
g AS (SELECT count(*) AS n, count(*) FILTER (WHERE sev = 'FAIL') AS nf,
             (array_agg(item ORDER BY sev, item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN nf > 0 THEN 'FAIL' WHEN n > 0 THEN 'WARN' ELSE 'PASS' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no UPDATE or USAGE on any sequence'
                       ELSE format('%s sequence(s) the role can advance or set', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- CREATE on a schema. On PostgreSQL 14 and older PUBLIC holds it on `public` by default; that is
-- a FAIL here (REVOKE CREATE ON SCHEMA public FROM PUBLIC), unlike the server's gate.
\set id A1.7
\set st SKIP
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT format('%I (held by %s)', n.nspname, string_agg(quote_ident(m.rolname), ', ' ORDER BY m.rolname))
      FROM pg_namespace n JOIN m ON has_schema_privilege(m.oid, n.oid, 'CREATE')
     WHERE n.nspname !~ '^pg_(toast_)?temp_' AND n.nspname <> 'pg_toast'
     GROUP BY n.nspname),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no CREATE on any schema'
                       ELSE format('CREATE on %s schema(s)', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- CREATE (new schemas) and TEMPORARY (temporary tables) on this database. PUBLIC holds TEMPORARY
-- on every database by default: REVOKE TEMPORARY ON DATABASE <db> FROM PUBLIC.
\set id A1.8
\set st SKIP
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT format('%s on database %I (held by %s)', p, current_database(),
                  string_agg(quote_ident(m.rolname), ', ' ORDER BY m.rolname))
      FROM unnest('{CREATE,TEMPORARY}'::text[]) p
      JOIN m ON has_database_privilege(m.oid, :db_oid::oid, p)
     GROUP BY p),
g AS (SELECT count(*) AS n, array_agg(item ORDER BY item) AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no CREATE or TEMPORARY on this database'
                       ELSE 'the role can create objects in this database' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- Other databases: this script sees only the one it is connected to.
\set id A1.9
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT quote_ident(d.datname) || CASE WHEN bool_or(has_database_privilege(m.oid, d.oid, 'CREATE'))
                                          THEN ' (also CREATE)' ELSE '' END
      FROM pg_database d CROSS JOIN m
     WHERE d.oid <> :db_oid AND d.datallowconn AND has_database_privilege(m.oid, d.oid, 'CONNECT')
     GROUP BY d.datname),
g AS (SELECT count(*) AS n, array_agg(item ORDER BY item) AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'WARN' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'cannot CONNECT to any other database'
                       ELSE format('can CONNECT to %s other database(s), which this run did not check: '
                                   'REVOKE CONNECT, or run the script there too', n) END)
           || coalesce(E'\n             - ' || array_to_string(a, ', '), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- PostgreSQL 15+: GRANT SET / ALTER SYSTEM ON PARAMETER. SET on a superuser-only parameter
-- (temp_file_limit, say) lets the session lift the limits A3 sets; ALTER SYSTEM writes the config.
\set id A1.10
\set st SKIP
\if :pg15
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT format('%s on parameter %s', a.privilege_type, p.parname)
      FROM pg_parameter_acl p, LATERAL aclexplode(p.paracl) a
     WHERE a.grantee = 0 OR a.grantee IN (SELECT oid FROM m)
     GROUP BY a.privilege_type, p.parname),
g AS (SELECT count(*) AS n, array_agg(item ORDER BY item) AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no SET or ALTER SYSTEM privilege on any parameter'
                       ELSE 'parameter privileges let the role change server settings' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\else
SELECT 'PASS' AS st, format('%-6s %-5s %s', 'PASS', :'id',
       'no parameter privileges exist before PostgreSQL 15') AS txt \gset
\endif
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- SECURITY DEFINER functions outside pg_catalog: they run with their owner's privileges, so what
-- they read or write is not limited by the role's grants. PUBLIC holds EXECUTE on every new
-- function by default.
\set id A1.11
\set st SKIP
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(item) AS (
    SELECT format('%s, owner %s%s', p.oid::regprocedure, pg_get_userbyid(p.proowner),
                  CASE WHEN bool_or(has_schema_privilege(m.oid, p.pronamespace, 'USAGE')) THEN ''
                       ELSE ' (no USAGE on its schema yet)' END)
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      JOIN m ON has_function_privilege(m.oid, p.oid, 'EXECUTE')
     WHERE p.prosecdef AND n.nspname <> 'pg_catalog'
     GROUP BY p.oid, p.proowner),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no EXECUTE on SECURITY DEFINER functions outside pg_catalog'
                       ELSE format('EXECUTE on %s SECURITY DEFINER function(s) outside pg_catalog: '
                                   'REVOKE EXECUTE ... FROM PUBLIC and from the role', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- What the role can read. With -v tables=... anything outside the list is a FAIL; without it the
-- list is printed for the operator to confirm (MANUAL).
\set id A1.12
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
r AS (
    SELECT c.oid, n.nspname, c.relname, format('%I.%I', n.nspname, c.relname) AS name,
           bool_or(has_table_privilege(m.oid, c.oid, 'SELECT')) AS whole
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN m
     WHERE c.relkind IN ('r','p','v','m','f')
       AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_toast'
       AND has_any_column_privilege(m.oid, c.oid, 'SELECT')
     GROUP BY c.oid, n.nspname, c.relname),
f(outside, item) AS (
    SELECT :'tables' <> ''
           AND lower(r.nspname || '.' || r.relname) <> ALL (:'tlist'::text[])
           AND lower(r.nspname || '.*') <> ALL (:'tlist'::text[]),
           r.name || CASE WHEN r.whole THEN ' (all columns)'
                          ELSE ' (columns: ' || (SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum)
                                                   FROM pg_attribute a
                                                  WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
                                                    AND EXISTS (SELECT 1 FROM m WHERE
                                                        has_column_privilege(m.oid, r.oid, a.attnum, 'SELECT')))
                               || ')' END
      FROM r),
g AS (SELECT count(*) AS n, count(*) FILTER (WHERE outside) AS nout,
             (array_agg(CASE WHEN outside THEN 'NOT LISTED: ' ELSE '' END || item
                        ORDER BY outside DESC, item))[1:50] AS a FROM f),
v AS (SELECT CASE WHEN nout > 0 THEN 'FAIL' WHEN :'tables' = '' THEN 'MANUAL' ELSE 'PASS' END AS st, n, nout, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN nout > 0 THEN format('SELECT on %s relation(s) not in -v tables', nout)
                       WHEN :'tables' = '' THEN format('SELECT on %s relation(s); confirm each is meant to be readable '
                                                       '(or pass -v tables=... to check it)', n)
                       ELSE format('SELECT on %s relation(s), all of them in -v tables', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 50 THEN format(E'\n             - ... and %s more', n - 50) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- Schemas the role can USE. pg_catalog and information_schema are always usable and not counted.
\set id A1.13
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(outside, item) AS (
    SELECT :'schemas' <> '' AND lower(n.nspname) <> ALL (:'slist'::text[]), quote_ident(n.nspname)
      FROM pg_namespace n
     WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
       AND n.nspname !~ '^pg_(toast_)?temp_'
       AND EXISTS (SELECT 1 FROM m WHERE has_schema_privilege(m.oid, n.oid, 'USAGE'))),
g AS (SELECT count(*) AS n, count(*) FILTER (WHERE outside) AS nout,
             array_agg(CASE WHEN outside THEN 'NOT LISTED: ' ELSE '' END || item ORDER BY outside DESC, item) AS a FROM f),
v AS (SELECT CASE WHEN nout > 0 THEN 'FAIL' WHEN :'schemas' = '' THEN 'MANUAL' ELSE 'PASS' END AS st, n, nout, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN nout > 0 THEN format('USAGE on %s schema(s) not in -v schemas', nout)
                       WHEN :'schemas' = '' THEN format('USAGE on %s schema(s); confirm each is needed '
                                                        '(or pass -v schemas=... to check it)', n)
                       ELSE format('USAGE on %s schema(s), all of them in -v schemas', n) END)
           || coalesce(E'\n             - ' || array_to_string(a, E'\n             - '), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- ---------------------------------------------------------------------------------------------
-- Foreign data: USAGE on a wrapper lets a role create servers (FAIL); USAGE on a server lets it
-- create user mappings and, with CREATE somewhere, foreign tables (WARN).
\set id A1.14
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(sev, item) AS (
    SELECT 'FAIL', format('USAGE on foreign-data wrapper %I', w.fdwname) FROM pg_foreign_data_wrapper w
     WHERE EXISTS (SELECT 1 FROM m WHERE has_foreign_data_wrapper_privilege(m.oid, w.oid, 'USAGE'))
    UNION ALL
    SELECT 'WARN', format('USAGE on foreign server %I', s.srvname) FROM pg_foreign_server s
     WHERE EXISTS (SELECT 1 FROM m WHERE has_server_privilege(m.oid, s.oid, 'USAGE'))),
g AS (SELECT count(*) AS n, count(*) FILTER (WHERE sev = 'FAIL') AS nf,
             array_agg(sev || ': ' || item ORDER BY sev, item) AS a FROM f),
v AS (SELECT CASE WHEN nf > 0 THEN 'FAIL' WHEN n > 0 THEN 'WARN' ELSE 'PASS' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no USAGE on foreign-data wrappers or foreign servers'
                       ELSE 'foreign-data privileges' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- =============================================================================================
\echo ''
\echo '-- A1  Redacted columns: protected by the ROLE, not by redaction (owner decision 2026-12-15)'

\if :have_redact
-- Generated columns computed from a redacted one, followed to a fixed point exactly as the server
-- does (startup.rs DERIVED_SQL + resolve_derived_redaction): a derived column's NAME joins the
-- redacted set, in every table, and may make further generated columns derived.
SELECT coalesce((SELECT array_agg(n ORDER BY n) FROM (
    WITH RECURSIVE dep AS (
        SELECT ad.adrelid AS rel, ad.adnum AS col, d.refobjsubid AS src
          FROM pg_attrdef ad
          JOIN pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum AND a.attgenerated <> ''
          JOIN pg_depend d ON d.classid = 'pg_attrdef'::regclass AND d.objid = ad.oid
               AND d.refclassid = 'pg_class'::regclass AND d.refobjid = ad.adrelid
               AND d.refobjsubid > 0 AND d.refobjsubid <> ad.adnum
        UNION
        SELECT d.objid, d.objsubid::int2, d.refobjsubid
          FROM pg_depend d
          JOIN pg_attribute a ON a.attrelid = d.objid AND a.attnum = d.objsubid AND a.attgenerated <> ''
         WHERE d.classid = 'pg_class'::regclass AND d.refclassid = 'pg_class'::regclass
           AND d.refobjid = d.objid AND d.objsubid > 0 AND d.refobjsubid > 0
           AND d.refobjsubid <> d.objsubid),
    names(n) AS (
        SELECT unnest(:'pats'::text[])
        UNION
        SELECT lower(g.attname::text) COLLATE "default" FROM dep
          JOIN pg_attribute s ON s.attrelid = dep.rel AND s.attnum = dep.src
          JOIN names ON names.n = lower(s.attname::text)
          JOIN pg_attribute g ON g.attrelid = dep.rel AND g.attnum = dep.col)
    SELECT n FROM names) x), '{}')::text AS names \gset
\if :ERROR
\echo 'SKIP   R0    generated columns could not be resolved:' :LAST_ERROR_MESSAGE
\set names :pats
\endif

-- R1: the column itself, in any table, view, materialized view or foreign table. A
-- security_invoker view (15+) is checked by PostgreSQL with the caller's own column privileges, so a
-- readable column on one is not an exposure; it is a WARN because the server's own check
-- (MCP_REDACT_REQUIRE_REVOKE=1) counts it and would refuse to serve: grant only the other columns.
\set id R1
\set st SKIP
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(inv, item) AS (
    SELECT c.relkind = 'v' AND EXISTS (SELECT 1 FROM unnest(c.reloptions) o WHERE lower(o) IN
                   ('security_invoker=true', 'security_invoker=on', 'security_invoker=1',
                    'security_invoker=yes')),
           format('%I.%I.%I (%s, held by %s)', n.nspname, c.relname, a.attname,
                  CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view'
                                 WHEN 'f' THEN 'foreign table' ELSE 'table' END,
                  string_agg(quote_ident(m.rolname), ', ' ORDER BY m.rolname))
      FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN m ON has_column_privilege(m.oid, c.oid, a.attnum, 'SELECT')
     WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f')
       AND n.nspname NOT IN ('pg_catalog','information_schema')
       AND lower(a.attname) = ANY (:'pats'::text[])
     GROUP BY n.nspname, c.relname, a.attname, c.relkind, c.reloptions),
g AS (SELECT count(*) FILTER (WHERE NOT inv) AS n, count(*) FILTER (WHERE inv) AS ni,
             (array_agg(CASE WHEN inv THEN 'security_invoker view, not an exposure, but the server counts it: '
                             ELSE '' END || item ORDER BY inv, item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n > 0 THEN 'FAIL' WHEN ni > 0 THEN 'WARN' ELSE 'PASS' END AS st, n, ni, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n > 0 THEN format('the role can SELECT %s redacted column(s) directly: REVOKE SELECT ON the table, '
                                              'then GRANT SELECT (other columns)', n)
                       WHEN ni > 0 THEN 'the role can SELECT a redacted column only through security_invoker views'
                       ELSE 'the role cannot SELECT any redacted column directly' END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n + ni > 30 THEN format(E'\n             - ... and %s more', n + ni - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- R2: generated columns computed from a redacted (or derived) column.
\set id R2
\set st SKIP
WITH m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
dep AS (
    SELECT ad.adrelid AS rel, ad.adnum AS col, d.refobjsubid AS src
      FROM pg_attrdef ad
      JOIN pg_attribute a ON a.attrelid = ad.adrelid AND a.attnum = ad.adnum AND a.attgenerated <> ''
      JOIN pg_depend d ON d.classid = 'pg_attrdef'::regclass AND d.objid = ad.oid
           AND d.refclassid = 'pg_class'::regclass AND d.refobjid = ad.adrelid
           AND d.refobjsubid > 0 AND d.refobjsubid <> ad.adnum
    UNION
    SELECT d.objid, d.objsubid::int2, d.refobjsubid
      FROM pg_depend d
      JOIN pg_attribute a ON a.attrelid = d.objid AND a.attnum = d.objsubid AND a.attgenerated <> ''
     WHERE d.classid = 'pg_class'::regclass AND d.refclassid = 'pg_class'::regclass
       AND d.refobjid = d.objid AND d.objsubid > 0 AND d.refobjsubid > 0
       AND d.refobjsubid <> d.objsubid),
f(item) AS (
    SELECT format('%I.%I.%I computed from %s (held by %s)', n.nspname, c.relname, g.attname,
                  string_agg(DISTINCT quote_ident(s.attname), ', '),
                  string_agg(DISTINCT quote_ident(m.rolname), ', '))
      FROM dep
      JOIN pg_attribute s ON s.attrelid = dep.rel AND s.attnum = dep.src
      JOIN pg_attribute g ON g.attrelid = dep.rel AND g.attnum = dep.col
      JOIN pg_class c ON c.oid = dep.rel JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN m ON has_column_privilege(m.oid, dep.rel, dep.col, 'SELECT')
     WHERE lower(s.attname) = ANY (:'names'::text[])
     GROUP BY n.nspname, c.relname, g.attname),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no readable generated column is computed from a redacted column'
                       ELSE format('the role can SELECT %s generated column(s) computed from a redacted column', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           || CASE WHEN :'names' <> :'pats' THEN E'\n             - derived names treated as redacted: ' || :'names' ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- R3: views and materialized views that read a redacted column by column or as a whole row
-- (`:varattno 0` in the rule), directly or through another view: startup.rs VIEWS_SQL. A view runs
-- with its owner's privileges unless it is security_invoker (15+); a materialized view always
-- holds its own copy of the data.
\set id R3
\set st SKIP
WITH RECURSIVE dv AS (
    SELECT r.ev_class AS view, format('%I.%I.%I', sn.nspname, sc.relname, a.attname) AS source
      FROM pg_rewrite r
      JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
           AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> r.ev_class
      JOIN pg_class sc ON sc.oid = d.refobjid
      JOIN pg_namespace sn ON sn.oid = sc.relnamespace
      JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum > 0 AND NOT a.attisdropped
           AND (a.attnum = d.refobjsubid OR r.ev_action::text LIKE '%:varattno 0 %')
     WHERE lower(a.attname) = ANY (:'names'::text[])
    UNION
    SELECT r.ev_class, dv.source
      FROM dv
      JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass
           AND d.refclassid = 'pg_class'::regclass AND d.refobjid = dv.view
      JOIN pg_rewrite r ON r.oid = d.objid AND r.ev_class <> dv.view),
m AS (SELECT oid, rolname FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
vw AS (
    SELECT c.oid, format('%s %I.%I', CASE c.relkind WHEN 'm' THEN 'materialized view' ELSE 'view' END,
                         n.nspname, c.relname) AS name,
           c.relkind = 'v' AND EXISTS (SELECT 1 FROM unnest(c.reloptions) o WHERE lower(o) IN
                   ('security_invoker=true', 'security_invoker=on', 'security_invoker=1',
                    'security_invoker=yes')) AS invoker,
           string_agg(DISTINCT dv.source, ', ') AS sources
      FROM dv JOIN pg_class c ON c.oid = dv.view JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('v','m')
     GROUP BY c.oid, c.relkind, n.nspname, c.relname, c.reloptions),
f(bad, item) AS (
    SELECT NOT vw.invoker,
           format('%s reads %s (held by %s)%s', vw.name, vw.sources,
                  string_agg(DISTINCT quote_ident(m.rolname), ', '),
                  CASE WHEN vw.invoker THEN ' - security_invoker: PostgreSQL checks the caller''s own column '
                                            'privileges, see R1' ELSE '' END)
      FROM vw JOIN m ON has_table_privilege(m.oid, vw.oid, 'SELECT')
                     OR has_any_column_privilege(m.oid, vw.oid, 'SELECT')
     GROUP BY vw.oid, vw.name, vw.sources, vw.invoker),
g AS (SELECT count(*) FILTER (WHERE bad) AS n,
             (array_agg(CASE WHEN bad THEN '' ELSE 'ok: ' END || item ORDER BY bad DESC, item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no readable view or materialized view reads a redacted column with its owner''s privileges'
                       ELSE format('the role can SELECT %s view(s) or materialized view(s) over a redacted column: '
                                   'REVOKE SELECT ON each', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- R4: foreign tables. They read with the user mapping's credentials, so the role's own grants on
-- the remote side do not apply. FAIL when the options point at a redacted column (column_name=ssn)
-- or at a table of the same name as a local one holding a redacted column; WARN for every other
-- readable foreign table, because what it reads is on another server.
\set id R4
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
hot AS (SELECT DISTINCT lower(c.relname) AS relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
         WHERE c.relkind IN ('r','p','m') AND a.attnum > 0 AND NOT a.attisdropped
           AND lower(a.attname) = ANY (:'names'::text[])),
ft AS (
    SELECT c.oid, format('%I.%I', n.nspname, c.relname) AS name, s.srvname,
           (SELECT string_agg(a.attname || ' -> ' || substr(o, 13), ', ')
              FROM pg_attribute a, unnest(a.attfdwoptions) o
             WHERE a.attrelid = c.oid AND a.attnum > 0 AND lower(o) LIKE 'column\_name=%'
               AND lower(substr(o, 13)) = ANY (:'names'::text[])) AS by_column,
           (SELECT string_agg(substr(o, 12), ', ') FROM unnest(t.ftoptions) o
             WHERE lower(o) LIKE 'table\_name=%' AND lower(substr(o, 12)) IN (SELECT relname FROM hot)) AS by_table
      FROM pg_foreign_table t JOIN pg_class c ON c.oid = t.ftrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_foreign_server s ON s.oid = t.ftserver
     WHERE EXISTS (SELECT 1 FROM m WHERE has_any_column_privilege(m.oid, c.oid, 'SELECT'))),
f(sev, item) AS (
    SELECT CASE WHEN by_column IS NOT NULL OR by_table IS NOT NULL THEN 'FAIL' ELSE 'WARN' END,
           format('%s (server %I)%s%s', name, srvname,
                  coalesce(': maps remote column ' || by_column, ''),
                  coalesce(': remote table ' || by_table || ' has the name of a table holding a redacted column', ''))
      FROM ft),
g AS (SELECT count(*) AS n, count(*) FILTER (WHERE sev = 'FAIL') AS nf,
             (array_agg(sev || ': ' || item ORDER BY sev, item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN nf > 0 THEN 'FAIL' WHEN n > 0 THEN 'WARN' ELSE 'PASS' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'the role cannot read any foreign table'
                       ELSE format('the role can read %s foreign table(s); what they return is decided on another server', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- R5: SECURITY DEFINER functions the role can execute. PostgreSQL records what a function body
-- reads only for SQL-standard bodies (BEGIN ATOMIC, 14+), so any such function is a FAIL under
-- redaction: the script cannot rule out that it returns a redacted value. The detail says which ones
-- visibly touch a redacted column (the name in the source, or a recorded dependency).
\set id R5
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
f(hit, item) AS (
    SELECT EXISTS (SELECT 1 FROM unnest(:'names'::text[]) x WHERE strpos(lower(p.prosrc), x) > 0)
           OR EXISTS (SELECT 1 FROM pg_depend d JOIN pg_attribute a ON a.attrelid = d.refobjid
                       AND a.attnum > 0 AND NOT a.attisdropped AND (a.attnum = d.refobjsubid OR d.refobjsubid = 0)
                       WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                         AND d.refclassid = 'pg_class'::regclass AND lower(a.attname) = ANY (:'names'::text[])),
           format('%s, owner %s', p.oid::regprocedure, pg_get_userbyid(p.proowner))
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE p.prosecdef AND n.nspname <> 'pg_catalog'
       AND EXISTS (SELECT 1 FROM m WHERE has_function_privilege(m.oid, p.oid, 'EXECUTE'))),
g AS (SELECT count(*) AS n,
             (array_agg(CASE WHEN hit THEN 'touches a redacted column: ' ELSE 'cannot tell what it reads: ' END
                        || item ORDER BY hit DESC, item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'FAIL' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'the role can execute no SECURITY DEFINER function that could return a redacted value'
                       ELSE format('the role can execute %s SECURITY DEFINER function(s), which read with their owner''s privileges', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- R6: possible copies. Readable columns whose name contains a redacted name or equals it once
-- punctuation is dropped (ssn_backup, old_ssn, "SSN-2"), and readable tables whose name contains
-- the name of a table holding a redacted column (employees_backup). Views, materialized views and
-- foreign tables are left to R3 and R4, which follow the dependency instead of the name. A
-- heuristic: a WARN to look at.
\set id R6
\set st SKIP
WITH m AS (SELECT oid FROM pg_roles WHERE pg_has_role(:role_oid::oid, oid, 'MEMBER')),
hot AS (SELECT DISTINCT c.oid, lower(c.relname) AS relname FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid
         WHERE c.relkind IN ('r','p','v','m','f') AND a.attnum > 0 AND NOT a.attisdropped
           AND n.nspname NOT IN ('pg_catalog','information_schema')
           AND lower(a.attname) = ANY (:'names'::text[])),
rel AS (SELECT c.oid, c.relname, c.relkind, n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r','p','v','m','f')
           AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_toast'),
f(item) AS (
    SELECT format('column %I.%I.%I resembles %s', r.nspname, r.relname, a.attname,
                  string_agg(DISTINCT x, ', '))
      FROM rel r JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
      JOIN unnest(:'pats'::text[]) x
        ON lower(a.attname) <> ALL (:'names'::text[])
       AND ((length(x) >= 3 AND strpos(lower(a.attname), x) > 0)
            OR regexp_replace(lower(a.attname), '[^a-z0-9]', '', 'g') = regexp_replace(x, '[^a-z0-9]', '', 'g'))
     WHERE EXISTS (SELECT 1 FROM m WHERE has_column_privilege(m.oid, r.oid, a.attnum, 'SELECT'))
     GROUP BY r.nspname, r.relname, a.attname
    UNION ALL
    SELECT format('table %I.%I resembles %s, which holds a redacted column', r.nspname, r.relname,
                  string_agg(DISTINCT h.relname, ', '))
      FROM rel r JOIN hot h ON h.oid <> r.oid AND length(h.relname) >= 3 AND strpos(lower(r.relname), h.relname) > 0
     WHERE r.oid NOT IN (SELECT oid FROM hot) AND r.relkind IN ('r','p')
       AND EXISTS (SELECT 1 FROM m WHERE has_any_column_privilege(m.oid, r.oid, 'SELECT'))
     GROUP BY r.nspname, r.relname),
g AS (SELECT count(*) AS n, (array_agg(item ORDER BY item))[1:30] AS a FROM f),
v AS (SELECT CASE WHEN n = 0 THEN 'PASS' ELSE 'WARN' END AS st, n, a FROM g)
SELECT st, format('%-6s %-5s %s', st, :'id',
                  CASE WHEN n = 0 THEN 'no readable column or table with a name resembling the redacted ones'
                       ELSE format('%s readable object(s) with similar names: check they are not copies', n) END)
           || coalesce(E'\n' || nullif(array_to_string(ARRAY(SELECT '             - ' || x FROM unnest(a) x), E'\n'), ''), '')
           || CASE WHEN n > 30 THEN format(E'\n             - ... and %s more', n - 30) ELSE '' END
           AS txt FROM v \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset
\else
\echo 'SKIP   R1-R6 no -v redact given (the server''s MCP_REDACT_COLUMNS); redacted-column checks not run'
SELECT :n_skip + 1 AS n_skip \gset
\endif

-- =============================================================================================
\echo ''
\echo '-- A2  Read-only replica'

\set id A2.1
\set st SKIP
SELECT CASE WHEN pg_is_in_recovery() THEN 'PASS' ELSE 'MANUAL' END AS st,
       format('%-6s %-5s %s', CASE WHEN pg_is_in_recovery() THEN 'PASS' ELSE 'MANUAL' END, :'id',
              CASE WHEN pg_is_in_recovery() THEN 'connected to a hot standby (pg_is_in_recovery() = true)'
                   ELSE 'connected to a PRIMARY (pg_is_in_recovery() = false): if the client has a read-only '
                        'replica, point the server at it; otherwise record the reason here' END) AS txt \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

-- =============================================================================================
\echo ''
\echo '-- A3  Limits on the role'

-- Settings that apply to the role's sessions in this database: ALTER ROLE ... IN DATABASE beats
-- ALTER ROLE beats ALTER DATABASE. A role-level value is a PASS; a database-wide one applies but is
-- not pinned to the role (WARN); none at all, or "unlimited", is a FAIL.
\set id A3.1
\set st SKIP
WITH s AS (
    SELECT split_part(kv, '=', 1) AS name, substr(kv, strpos(kv, '=') + 1) AS val,
           CASE WHEN d.setrole = :role_oid AND d.setdatabase = :db_oid THEN 1
                WHEN d.setrole = :role_oid THEN 2 ELSE 3 END AS prio
      FROM pg_db_role_setting d, unnest(d.setconfig) kv
     WHERE (d.setrole = :role_oid AND d.setdatabase IN (0, :db_oid))
        OR (d.setrole = 0 AND d.setdatabase = :db_oid)),
want(name, unlimited, ord) AS (VALUES
    ('statement_timeout', '^0+(us|ms|s|min|h|d)?$', 1),
    ('idle_in_transaction_session_timeout', '^0+(us|ms|s|min|h|d)?$', 2),
    ('work_mem', NULL, 3),
    ('temp_file_limit', '^-', 4)),
r AS (
    SELECT w.ord, w.name, x.val, x.prio, x.val ~* coalesce(w.unlimited, '$^') AS unlimited
      FROM want w LEFT JOIN LATERAL (SELECT val, prio FROM s WHERE s.name = w.name ORDER BY prio LIMIT 1) x ON true),
l AS (
    SELECT ord, CASE WHEN val IS NULL OR unlimited THEN 'FAIL' WHEN prio = 3 THEN 'WARN' ELSE 'PASS' END AS st,
           format('%-6s A3.%s  %s', CASE WHEN val IS NULL OR unlimited THEN 'FAIL' WHEN prio = 3 THEN 'WARN' ELSE 'PASS' END,
                  ord, CASE WHEN val IS NULL THEN format('%s is not set on the role: ALTER ROLE %I SET %s = ...', name, :'role', name)
                            WHEN unlimited THEN format('%s = %s on the role means unlimited', name, val)
                            WHEN prio = 3 THEN format('%s = %s only for the whole database (ALTER DATABASE); set it on the role', name, val)
                            ELSE format('%s = %s (%s)', name, val, CASE WHEN prio = 1 THEN 'role, this database' ELSE 'role' END) END) AS line
      FROM r)
SELECT CASE WHEN bool_or(st = 'FAIL') THEN 'FAIL' WHEN bool_or(st = 'WARN') THEN 'WARN' ELSE 'PASS' END AS st,
       string_agg(line, E'\n' ORDER BY ord) AS txt,
       count(*) FILTER (WHERE st = 'PASS') AS a3_pass, count(*) FILTER (WHERE st = 'FAIL') AS a3_fail,
       count(*) FILTER (WHERE st = 'WARN') AS a3_warn
  FROM l \gset
\if :ERROR
\echo 'SKIP   A3.1-A3.4 could not be checked:' :LAST_ERROR_MESSAGE
SELECT :n_skip + 1 AS n_skip \gset
\else
\echo :txt
SELECT :n_pass + :a3_pass AS n_pass, :n_fail + :a3_fail AS n_fail, :n_warn + :a3_warn AS n_warn \gset
\endif

\set id A3.5
\set st SKIP
SELECT CASE WHEN rolconnlimit > 0 THEN 'PASS' ELSE 'FAIL' END AS st,
       format('%-6s %-5s %s', CASE WHEN rolconnlimit > 0 THEN 'PASS' ELSE 'FAIL' END, :'id',
              CASE WHEN rolconnlimit = -1 THEN 'CONNECTION LIMIT is not set (-1, unlimited)'
                   WHEN rolconnlimit = 0 THEN 'CONNECTION LIMIT 0: the role cannot connect at all'
                   ELSE format('CONNECTION LIMIT %s%s', rolconnlimit,
                               CASE WHEN rolconnlimit < 17 THEN ' (below 17: the server''s pool of 16 plus its posture '
                                                                 're-check connection will be refused at times)'
                                    ELSE '' END) END) AS txt
  FROM pg_roles WHERE oid = :role_oid \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

\set id A3.6
\set st SKIP
SELECT CASE WHEN x.val = 'on' THEN 'PASS' ELSE 'WARN' END AS st,
       format('%-6s %-5s %s', CASE WHEN x.val = 'on' THEN 'PASS' ELSE 'WARN' END, :'id',
              CASE WHEN x.val = 'on' THEN 'default_transaction_read_only = on for the role'
                   ELSE 'default_transaction_read_only is not on for the role (the server opens read-only '
                        'transactions itself; this is the backstop for any other client using the role)' END) AS txt
  FROM (SELECT (SELECT lower(substr(kv, strpos(kv, '=') + 1))
                  FROM pg_db_role_setting d, unnest(d.setconfig) kv
                 WHERE d.setrole = :role_oid AND d.setdatabase IN (0, :db_oid)
                   AND split_part(kv, '=', 1) = 'default_transaction_read_only'
                 ORDER BY d.setdatabase DESC LIMIT 1) AS val) x \gset
\if :ERROR
\echo 'SKIP  ' :id 'could not be checked:' :LAST_ERROR_MESSAGE
\set st SKIP
\else
\echo :txt
\endif
SELECT :n_pass + (:'st' = 'PASS')::int AS n_pass, :n_fail + (:'st' = 'FAIL')::int AS n_fail,
       :n_warn + (:'st' = 'WARN')::int AS n_warn, :n_manual + (:'st' = 'MANUAL')::int AS n_manual,
       :n_skip + (:'st' = 'SKIP')::int AS n_skip \gset

\echo 'MANUAL A3.7  backend memory limit on the database host (cgroup): not visible from SQL. Record it here,'
\echo '             e.g. systemctl show <postgresql unit> -p MemoryMax, cat /sys/fs/cgroup/<slice>/memory.max,'
\echo '             docker inspect -f {{.HostConfig.Memory}} <container>, or the managed service''s instance size.'
\echo '             THREAT_MODEL.md: one query can make a backend allocate several GB; the limit is mandatory.'
SELECT :n_manual + 1 AS n_manual \gset

ROLLBACK;

\echo ''
SELECT format('Summary: %s FAIL, %s WARN, %s MANUAL, %s SKIP, %s PASS.', :n_fail, :n_warn, :n_manual, :n_skip, :n_pass)
UNION ALL
SELECT CASE WHEN :n_fail > 0 THEN 'Verdict: NOT READY. Fix every FAIL and run this again.'
            WHEN :n_skip > 0 THEN 'Verdict: INCOMPLETE. Some checks could not run (SKIP); run as a superuser or explain each.'
            ELSE 'Verdict: no FAIL. Record every MANUAL item and the reason for every WARN before deploying.' END;
