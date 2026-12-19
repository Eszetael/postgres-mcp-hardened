# Deployment runbook

How to put `postgres-mcp-hardened` in front of a customer's PostgreSQL, over stdio or over HTTP.
Written against release 0.1.16. Every setting, flag, endpoint and log line named here exists in
the source; where a step is advice about PostgreSQL or the host rather than about this server, it
says so.

Companion documents, all in this directory:

- [`ROLLBACK_AND_INCIDENT.md`](ROLLBACK_AND_INCIDENT.md) - going back to a previous version, and what to do when something is wrong.
- [`MONITORING.md`](MONITORING.md) - what to watch and starting-point alarm thresholds.
- [`DEPLOYMENT_RECORD_TEMPLATE.md`](DEPLOYMENT_RECORD_TEMPLATE.md) - the record to fill in as you go (step 11).

Background you should have read: [`THREAT_MODEL.md`](../../THREAT_MODEL.md) (what is a boundary and
what is only depth), [`SECURITY.md`](../../SECURITY.md), and the Configuration table in
[`README.md`](../../README.md).

## The rule behind every step

This server is a privilege reducer and a witness. The controls that survive a bug in it are the
ones PostgreSQL enforces: what the role may read, how much memory a backend may take, how long a
statement may run. The validator, redaction and the cost guard are depth. A deployment where steps 3
to 5 below are not done is a deployment that relies on our parser alone, and the threat model says
in so many words that this is not enough.

Do not deploy unless every step through 11 is done and recorded. One step that cannot be done is a
reason to stop and write down why, not to carry on.

## 0. Before you start

- [ ] Customer's PostgreSQL version, and whether a hot standby (read replica) exists. (Steps 2, 11.)
- [ ] Which transport: **stdio** (an MCP client on the same machine spawns the process) or
      **HTTP** (a long-running service that clients reach over a network). Decide now; the steps
      differ in 6, 7 and 9.
- [ ] Who owns incidents on the customer side: `<contact>`. Fill this in the deployment record
      before go-live (see `ROLLBACK_AND_INCIDENT.md`).
- [ ] A host for the server that is not the database host, if you can: step 4 needs a memory limit
      on the database host, and a server that shares the host shares the blast radius.

## 1. Get the binary, and prove it is the one you meant

Pick one release and pin it. Never `latest`, never an unpinned `npx`.

| Way in | Pinned form |
|---|---|
| npm (stdio clients) | `npx -y postgres-mcp-hardened@0.1.16 --stdio` |
| Release binary | `postgres-mcp-hardened-<target>.tar.gz` (`.zip` on Windows) from the GitHub release `v0.1.16` |
| Container | `ghcr.io/eszetael/postgres-mcp-hardened:0.1.16`, then verify its signature by digest (README) and record the digest |

Verification, with exact commands, is in `ROLLBACK_AND_INCIDENT.md`, section "Verifying what you
install". Do it here too, not only on rollback: it is the same procedure. The npm launcher checks a
SHA-256 baked into the package before it runs the binary it downloads and refuses to run without
one (`npm/lib/install.js`), but that is a check of the download against the package, not an
independent one.

Record in the deployment record: version (`postgres-mcp-hardened --version`) and the sha256 of the
binary or the digest of the image.

## 2. A2 - connect to a read-only replica when the customer has one

Point `DATABASE_URL` at a hot standby, not the primary. A standby refuses writes at the engine
level, which is a layer no bug of ours can remove, for as long as the node stays a standby.
That holds only while the replica stays a replica. The server does not notice when the standby it
points at is promoted: `database_health` then shows `is_standby` false, but the posture and `/ready`
do not change, and the engine-level layer is gone without a signal. The role, the validator and the
read-only transaction still apply (a promotion was tested: writes were refused), so what is left is
the layers of a primary. Alert on the promotion itself, or on `is_standby` turning false in
`database_health` (`MONITORING.md`, section 5), and after any failover re-run the preflight
(`scripts/preflight_role.sh`, step 10) against the new primary.

```sql
-- run on the server DATABASE_URL points to; expect: t
SELECT pg_is_in_recovery();
```

Things that are true of PostgreSQL, not of this server:

- The role must be created on the **primary** (step 3); it reaches the standby by replication.
- A query that conflicts with replay on a standby can be cancelled by PostgreSQL
  (`max_standby_streaming_delay`). The caller sees an ordinary database error. Count such errors
  during the pilot (`DEPLOYMENT_RECORD_TEMPLATE.md`, "false refusals" is for refusals by us;
  note these separately).
- `database_health` reports `is_standby` and replication lag (the tool queries `pg_is_in_recovery()`).

If the customer has no replica, write down why the primary is acceptable and who agreed. That is
the whole of A2 in that case: a justification in the record, not silence.

## 3. A1 - create the role

The server will tell you what a role can do, but it cannot make the role safe. Create it from the
generated statements, read them, and run them as an administrator on the primary.

```sh
# 1. generate, with the catalogue read so table and column lists are real, not placeholders
DATABASE_URL='postgres://admin@host/mydb' postgres-mcp-hardened \
  --print-setup-sql --role mcp_reader --schemas public --tables '<only the tables to expose>' \
  --redact '<sensitive columns>' > setup.sql

# 2. read it, all of it. It changes privileges.

# 3. apply it
psql -v pw="$(openssl rand -base64 24)" -f setup.sql mydb
```

`--print-setup-sql` prints and never executes. Flags: `--role`, `--schemas`, `--tables`,
`--redact` (defaults to `MCP_REDACT_COLUMNS`), `--database`, `--owner` (the role that creates
future tables, for the `ALTER DEFAULT PRIVILEGES FOR ROLE` statement; default `postgres`; set it to
the real owner or that statement protects nothing). With no connection string you get placeholders
instead of the real list; do not apply that version.

What the generated role is: `LOGIN`, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS
NOREPLICATION`, `CONNECTION LIMIT 17`, `statement_timeout = '30s'`,
`idle_in_transaction_session_timeout = '10s'`, `lock_timeout = '2s'`,
`default_transaction_read_only = on`, `USAGE` (not `CREATE`) on the named schemas, and `SELECT`
granted relation by relation.

Where the criteria go beyond what the generator writes, check them yourself, as that role's
administrator. Step 5 of this runbook (A5) is the script that will do it for you; until it is in
your hands, these are the checks, and each should return no rows except where noted:

```sql
-- no membership in other roles (A1: no membership in roles with write)
SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
 WHERE m.member = (SELECT oid FROM pg_roles WHERE rolname = 'mcp_reader');

-- no SECURITY DEFINER function outside pg_catalog that the role can execute in a schema it can use
SELECT n.nspname, p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prosecdef AND n.nspname <> 'pg_catalog'
   AND has_schema_privilege('mcp_reader', n.oid, 'USAGE')
   AND has_function_privilege('mcp_reader', p.oid, 'EXECUTE');
-- functions are executable by PUBLIC by default; a REVOKE ... FROM PUBLIC affects every role,
-- so decide it with the customer's DBA rather than in passing

-- USAGE only on the schemas you named (the output is the list; compare it by eye)
SELECT nspname FROM pg_namespace
 WHERE has_schema_privilege('mcp_reader', oid, 'USAGE')
   AND nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema';
-- USAGE can come through PUBLIC, not only through a grant to the role

-- no write privilege on any relation
SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r','p','v','m','f')
   AND n.nspname NOT IN ('pg_catalog','information_schema')
   AND (has_table_privilege('mcp_reader', c.oid, 'INSERT')
     OR has_table_privilege('mcp_reader', c.oid, 'UPDATE')
     OR has_table_privilege('mcp_reader', c.oid, 'DELETE')
     OR has_table_privilege('mcp_reader', c.oid, 'TRUNCATE'));
```

The generator's own closing checks (privileged attributes, owned relations, `CREATE` on a schema)
come with the output of `--print-setup-sql`; run them too.

Sensitive data is protected by the role, not by `MCP_REDACT_COLUMNS` (step 5). A role with no
`SELECT` on a table, or only on its safe columns, cannot be talked into returning it. Do not put a
table in the grant list because a redaction rule exists for it.

## 4. A3 - limits on the role, and on the database host

### On the role

The generator already sets `statement_timeout`, `idle_in_transaction_session_timeout` and
`CONNECTION LIMIT 17`. Add the two it does not set. These are statements for PostgreSQL, and the
values are starting points for the customer's DBA to confirm:

```sql
ALTER ROLE mcp_reader SET work_mem = '16MB';           -- starting point
ALTER ROLE mcp_reader SET temp_file_limit = '512MB';   -- starting point; only a superuser can set this one
```

How they interact with this server, as read from `db.rs`: on each request the server runs
`DISCARD ALL`, which returns the session to the role's defaults, then sets `statement_timeout`
(from `MCP_STATEMENT_TIMEOUT`, default `30s`), `idle_in_transaction_session_timeout='10s'` and
`default_transaction_read_only=on` itself. So `work_mem` and `temp_file_limit` come only from the
role and are not touched by the server; the role-level `statement_timeout` is the backstop for any
session that is not one of the server's request sessions.

Connection arithmetic: the pool is at most 16 connections (`MAX_DB_CONNS`), plus one dedicated
connection for the posture re-check, hence `CONNECTION LIMIT 17`. That is per server instance and
per database in `MCP_DATABASE_URLS` (a role's connection limit is cluster-wide, so N databases or
N instances need N x 17). Raise the limit to match, never remove it.

### On the host that runs PostgreSQL

This is required, not optional (README, "As a container"; THREAT_MODEL, "Residual risks"). The
validator sizes plan-time constants against a model and refuses statements it estimates past 8 MB
a value or 32 MB a statement, but it is a model, reviews keep finding shapes it lacks, and it cannot
bound growth from rows at run time. One 49-byte statement cost a backend 5.9 GB in the measurement
in `THREAT_MODEL.md`. What bounds memory is the database host.

Pick the mechanism that matches how PostgreSQL runs (all three are host or container features, not
settings of this server):

```ini
# systemd: /etc/systemd/system/postgresql.service.d/memory.conf   (then: systemctl daemon-reload)
[Service]
MemoryHigh=<soft limit>     # throttles before the hard limit
MemoryMax=<hard limit>
```

```sh
# container running PostgreSQL
docker run --memory=<limit> ...
```

Size `<limit>` from the host's real capacity and the customer's workload, leaving headroom above
normal usage. Know the failure mode before you pick the number: when the kernel's OOM killer
terminates a backend, the PostgreSQL postmaster restarts every backend (crash recovery) and all
clients, this server included, see their connections drop. The limit turns "the host died" into "the
database restarted"; it does not make the incident free. This server recovers by reconnecting; the
failure test for it is B4 in the readiness list.

The `--memory=512m` on the README's `docker run` line limits the **server's** container, which idles
at single-digit megabytes. It is not the database limit this step is about.

Record the limit and where it is set in the deployment record.

## 5. Redaction, strict mode, and what they do not cover

`MCP_REDACT_COLUMNS` masks the named columns in results and refuses queries that reference them. It
is name-based and was defeated in review five times; it is a second layer. The boundary is step 3.

For a deployment that lists columns, turn on strict mode:

```sh
MCP_REDACT_COLUMNS='ssn,card_number'
MCP_REDACT_REQUIRE_REVOKE=1
MCP_POSTURE_RECHECK_SECS=60        # must be above 0 for strict mode; the server refuses to start with 0
```

What strict mode establishes, at start-up and on every posture re-check: the role holds no `SELECT`
on a listed column, on a generated column computed from one, or on a view or materialized view that
reads one (by column or whole row) and is not `security_invoker`. If it does, the server exits with
status 2 at start-up and prints the `REVOKE` and `GRANT` that fix it. The correct fix is a
table-level `REVOKE` followed by a `GRANT` of the columns that stay; a bare
`REVOKE SELECT (col) ON t` does nothing while the role has table-wide `SELECT`.

What it does not cover (stated in `SECURITY.md` and `CHANGELOG.md` 0.1.15):

- `SECURITY DEFINER` functions, foreign tables and other server-side credentials. In strict mode the
  start-up log lists the `SECURITY DEFINER` functions outside `pg_catalog` that the role can execute
  and the foreign tables it can read; revoke them where not needed.
- Copies of the data under other names (a table made from the sensitive one, a report table, an export).
- Objects created between two re-checks: they are covered from the next re-check and served until then.
- "Verified" in that log line means "the listed privileges were absent when checked", nothing more.

With column-level grants PostgreSQL refuses `SELECT *` on that table, so callers must name columns.
Expect false refusals from this and record them (step 11).

If you use a surface allowlist (`MCP_ALLOW_SCHEMAS`, `MCP_ALLOW_TABLES`): functions outside
`pg_catalog` are refused unless listed in `MCP_ALLOW_FUNCTIONS`, views need their base tables listed,
and extensions such as PostGIS, pgvector or TimescaleDB need `MCP_TRUSTED_EXTENSIONS`. Start-up
prints a warning naming every installed extension that is not in the list. A constant-only call to a
user-defined function is refused unless it is in `MCP_ALLOW_FUNCTIONS`.

## 6. A4 - who can reach the server

### stdio

The client spawns the process; there is no network surface. Put the connection string in the
client's `env`, never in `args` (arguments are visible in `ps`). Set `MCP_CLIENT_ID` (for example
`claude-desktop@ada-laptop`) so the audit log names the client instead of an OS uid and pid. Use
`MCP_PASSWORD_FILE` to keep the database password out of the client configuration. Rate limit for
stdio is `MCP_RATE_RPM_STDIO` (default 600/min).

### HTTP

HTTP is a network service and the rest of this section is not optional.

1. **Authentication.** Set `MCP_BEARER_TOKEN` (at least 24 random characters; a shorter one prints a
   warning) or OAuth (`JWT_PUBKEY_PEM`, `JWT_AUD`, `JWT_ISS`). With OAuth configured the bearer token
   is ignored. The server refuses to start on a non-loopback address without one of them, and
   exits with status 3 and `REFUSING TO START`. Do not use `MCP_ALLOW_ANONYMOUS_NETWORK`.
2. **The start-up gate** runs only for a non-loopback listener: the server asks PostgreSQL what the
   role may do and refuses to start if it is more than a reader (`MCP_ALLOW_EXCESSIVE_ROLE` is an
   override that you do not use). If the server binds loopback behind a proxy on the same host,
   there is no start-up gate and no authentication requirement, so set `MCP_BEARER_TOKEN` anyway.
   The periodic re-check (step 8) runs on every transport.
3. **Network.** The listener must be reachable only from the customer's network: a firewall or
   security group that allows the proxy and the monitoring host, nothing else. `MCP_ADDR` defaults
   to `127.0.0.1:8080`. In a container it must be `0.0.0.0:8080` and the published port bound to a
   specific interface (`-p 127.0.0.1:8080:8080`).
4. **Reverse proxy with limits, in front of any listener that is not purely local.** The server
   bounds slow and idle connections per address (`MCP_CONN_TIMEOUT_SECS`,
   `MCP_MAX_CONNECTIONS_PER_IP`, `MCP_MAX_CONNECTIONS`), but its own documentation says many
   addresses can still fill `MCP_MAX_CONNECTIONS`, so the proxy carries the rest. Terminate TLS at
   the proxy. Set at least:

   | Limit at the proxy | Starting point | Why |
   |---|---|---|
   | request body size | 1 MB | the validator refuses SQL over 100,000 characters (`MAX_SQL_LEN`); the rest of the body is JSON |
   | request header and body read timeout | 10-30 s | a client that sends slowly holds a connection |
   | idle keep-alive | at or below 15 s | the server closes a connection waiting for its next request after 15 s anyway |
   | upstream read timeout | greater than `MCP_STATEMENT_TIMEOUT` + 10 s | the server answers with an error at the statement timeout plus 10 s; a proxy that gives up first hides that answer |
   | connections per client address | a few | per-address bound before the server's own |
   | requests per second per client | below `MCP_RATE_RPM` | the server limits per client key; the proxy limits before it spends a request |
   | methods and paths | `POST /mcp`, `DELETE /mcp`, and the probe paths you need | everything else is refused at the proxy |

   Do not expose `/metrics` publicly. Scrape it from the monitoring host with `MCP_METRICS_TOKEN`
   (with OAuth configured, `/metrics` is closed without it).

   If the proxy sits in front, set `MCP_TRUST_PROXY=1` so rate limiting keys on `X-Forwarded-For`.
   The server uses the **last** entry across all `X-Forwarded-For` lines, so the proxy must append
   the address it saw (nginx `proxy_add_x_forwarded_for` does; a proxy that overwrites also works).
   Set it only behind a proxy: without one, a client chooses its own key. With it, the per-IP
   connection cap becomes `MCP_MAX_CONNECTIONS` because every connection comes from the proxy.
5. **Timeout relationship.** `MCP_CONN_TIMEOUT_SECS` (default 120) must exceed
   `MCP_STATEMENT_TIMEOUT` by more than 10 s over HTTP, or the server refuses to start. A connection's
   lifetime (ten times `MCP_CONN_TIMEOUT_SECS`) ends it only between requests (0.1.15).
6. **Browser access** is refused unless `MCP_ALLOWED_ORIGINS` lists the origin. Leave it empty.
7. Run as an unprivileged user. The container image is distroless and non-root.

Minimal HTTP launch, as a template (fill the values; secrets from the secret store, not the
command line):

```sh
DATABASE_URL='postgres://mcp_reader@<replica-host>:5432/<db>?sslmode=verify-full' \
MCP_SSLROOTCERT=/etc/mcp/db-ca.pem \
MCP_PASSWORD_FILE=/etc/mcp/db-password \
MCP_ADDR=127.0.0.1:8080 \
MCP_BEARER_TOKEN="$(cat /etc/mcp/bearer-token)" \
MCP_METRICS_TOKEN="$(cat /etc/mcp/metrics-token)" \
MCP_TRUST_PROXY=1 \
MCP_AUDIT_LOG=/var/lib/mcp-audit/audit.log \
MCP_AUDIT_HMAC_KEY_FILE=/etc/mcp/audit-hmac-key \
MCP_POSTURE_RECHECK_SECS=60 \
MCP_STATEMENT_TIMEOUT=30s \
postgres-mcp-hardened
```

Database TLS: certificates are always verified, including with `sslmode=require`. A provider with a
private CA needs `MCP_SSLROOTCERT`. `sslmode=disable` to a database on another machine is refused
unless `MCP_ALLOW_PLAINTEXT_DB=i-accept-the-risk`; do not set it.

## 7. The audit log

Set `MCP_AUDIT_LOG` to a path on a file system that has room and that nothing else fills. Without it,
records exist only on stderr.

- **Fail-closed (default since 0.1.14).** When a record cannot be written (disk full, permissions, a
  removed volume), data requests are answered with an error and no result, `/ready` returns 503
  (`audit log not writable`), and `mcp_audit_log_writable` is 0. Service returns on its own as soon as
  a record can be written; the first probe writes an `audit_resumed` record. A record is appended
  whole or not at all, so the chain verifies afterwards. The log lines are
  `AUDIT WRITE FAILED (<path>): ...` and `AUDIT: the log at <path> cannot be written (...)`, then
  `AUDIT: the log at <path> is writable again.`
- **`MCP_AUDIT_FAIL_OPEN=1`** keeps answering when the log cannot be written; records then exist only
  on stderr and start-up prints a warning. This is an availability-over-evidence choice that belongs
  to the customer, in writing. Default is off, and the deployment record has a field for it.
- **Sidecar.** The server also writes `<log>.hwm`, the last sequence number and hash, used at start
  to notice a shortened log. Keep it with the log whenever you copy or move the log.
- **Keyed chain.** `MCP_AUDIT_HMAC_KEY` or `MCP_AUDIT_HMAC_KEY_FILE` turns the chain into
  HMAC-SHA256, so someone with write access to the file cannot recompute a valid chain without the
  key. `MCP_AUDIT_HMAC_KEYS_OLD` lists previous keys so a log that spans a rotation still verifies.
  The server needs the key to sign, so the host it runs on holds it; `SECURITY.md` says to keep the
  key off the host, and the threat model scopes that to someone who can write to the host
  filesystem but not read the key. Decide with the customer where the key lives (a secret store
  injected at start, a file readable only by the service user), and keep a copy of the key
  where the verifier runs. Record the decision.
- **Anchor.** Every verification prints the last hash. Tail truncation cannot be detected from the
  file alone; store the last hash off the host on a schedule (for example daily, from the
  verification job in `MONITORING.md`) and pass it back with `--expect-last`.
- **Capacity and rotation.** The log is one growing hash chain. The repository documents no
  log-rotation procedure and none is tested here, so do not point `logrotate` at it. Size the
  volume for the pilot's volume with a margin and watch it (`MONITORING.md`). To archive: stop the
  server, move the log **and** its `.hwm` together, verify the archived copy
  (`--verify-audit`), start the server, which begins a new chain (a log that does not begin at entry 1
  is refused by the verifier, so each archive stands as its own chain). Store the archived chain's last
  hash with it. This archive step has not been exercised in this branch.
- What a record holds: `seq`, `ts`, `tool`, `decision`, `sql_fp` (a fingerprint, not the SQL),
  `caller`, `prev`, `hash`, and, with a key, `key_fp`. Callers are named `bearer:<8 hex>` for a shared
  token, the token's `sub` claim for OAuth, and `stdio:...` or `client:<MCP_CLIENT_ID>` over stdio.

## 8. The posture re-check

`MCP_POSTURE_RECHECK_SECS` (default 60, `0` switches it off; do not switch it off). Every interval the
server asks, on a connection of its own, what the role may do. Any finding beyond what the role held
when serving began (a new write privilege, `SUPERUSER`, `CREATEROLE`, `BYPASSRLS`, a new role
membership) makes data requests fail and `/ready` return 503 until it is revoked. Three failed checks
in a row, or no successful check for two intervals plus the request budget, refuse data requests until
a check succeeds.

Log lines: `POSTURE CHANGED`, `POSTURE UNVERIFIED`,
`Posture re-check failed (N in a row): ...`, `Posture re-check: succeeded again.`,
`Posture re-check: the role is back to its start-up privileges; serving resumes.`
Audit records: `posture_changed`, `posture_restored`, `posture_unverified`, `posture_verified`.
Counter: `mcp_posture_check_failed_total`.

Do not set `MCP_ALLOW_EXCESSIVE_ROLE`: it makes the re-check report-only.

## 9. Start, and confirm it is what you configured

HTTP: the process prints `MCP HTTP listening on http://<addr>`. For a non-loopback address, look for
`Role <name>: read-only as far as the database is concerned (<n> tables examined).` If the gate
could not reach the database it prints `Cannot check the database role yet (...)`, holds service and
keeps `/health` up; if the role is more than a reader it exits with status 3.

```sh
curl -fsS http://127.0.0.1:8080/health          # ok            - the process is alive
curl -fsS http://127.0.0.1:8080/ready           # ready         - and a database connection can be had
curl -fsS -H "Authorization: Bearer $MCP_METRICS_TOKEN" http://127.0.0.1:8080/metrics
```

Then ask the server about itself: call the `security_posture` tool (needs a token and scope when
authentication is on). It returns a grade, the worst finding rather than an average, and the command
that fixes each problem. The grade and the full output go in the deployment record.

stdio: there is no probe. Start the client, call `security_posture`, and read the process's stderr
(your MCP client's log) for the start-up lines above.

## 10. A5 - preflight on the customer's database

Before the first start, run the pre-flight against the same host and database the server will use.
Connect as a superuser or a `pg_monitor` member, not as the server's role, and name that role with
`role`. Paste the whole output into the deployment record. Any `FAIL` means the role does not go live.
Every `MANUAL` item (the replica reason, the cgroup memory limit) and the reason for every `WARN` are
written into the record by hand.

```bash
export MCP_REDACT_COLUMNS=... MCP_ALLOW_TABLES=... MCP_ALLOW_SCHEMAS=...   # as the server will use them
scripts/preflight_role.sh mcp_reader "postgres://admin@<replica-host>/<db>" | tee preflight.txt
echo "exit $?"   # 0 no FAIL, 1 any FAIL, 2 usage, 3 the check did not complete
```

The README section "Checking the role before you start" lists every check and what it cannot see.
Run it again in every other database the role can connect to (it lists them).

## 11. Pilot and the deployment record

Fill `DEPLOYMENT_RECORD_TEMPLATE.md` as you go, not afterwards. For the pilot (readiness D1: one
customer, a replica, non-sensitive data):

- review the audit log daily for 2 to 4 weeks, and run `--verify-audit` on it each time;
- record every false refusal (a read-only query that was refused) with the exact message, so it can
  be classified and either fixed or documented;
- run the alarms in `MONITORING.md` from day one.

Close the pilot only with no open incident and no unclassified false refusal.
