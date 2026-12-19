# Deployment record

Copy this file for each deployment (one customer, one environment) and fill it in while you deploy,
not afterwards. A deployment is ready when every field is filled in or has a written reason for being
empty, and every "Result" is pass or has an owner-approved exception. Paste output; do not summarise
it. Keep the completed record with the customer's file and update it after every change.

Procedure: [`RUNBOOK.md`](RUNBOOK.md). Rollback and incidents:
[`ROLLBACK_AND_INCIDENT.md`](ROLLBACK_AND_INCIDENT.md). Monitoring: [`MONITORING.md`](MONITORING.md).

## 1. Identification

| Field | Value |
|---|---|
| Customer | |
| Environment (pilot / production) | |
| Deployment id or date | |
| Deployed by | |
| Reviewed by (a second person) | |
| Readiness stage (D1 pilot / D2 extension) | |
| Pilot period start and end (D1) | |

## 2. The software

| Field | Value |
|---|---|
| Version (`postgres-mcp-hardened --version`) | |
| Install route (npm / release binary / container) | |
| Binary sha256 (`sha256sum postgres-mcp-hardened`), or container image digest | |
| Release archive sha256 and `sha256sum -c` result | |
| `cosign verify-blob` result (identity pinned) | |
| Where it runs (host, user, unit or container name) | |
| Previous version, to roll back to, with its verified sha256 or digest | |

## 3. The database

| Field | Value |
|---|---|
| PostgreSQL version (`SELECT version();`) | |
| Provider or hosting (self-managed, RDS, ...) | |
| Connected to a replica? (`SELECT pg_is_in_recovery();` result) | |
| If not a replica: why, and who agreed | |
| Database name(s) served | |
| Number of tables and views in scope | |
| Number of schemas | |
| Tables exposed to the role (grants), or reference to the generated `setup.sql` | |
| Extensions installed (`SELECT extname, extversion FROM pg_extension;`) | |
| Extensions in `MCP_TRUSTED_EXTENSIONS`, if an allowlist is used | |
| Extensions that reach outside the database (`dblink`, `postgres_fdw`, `file_fdw`, untrusted languages) present? | |
| Sensitive tables and columns, and how each is protected (no grant / column grant / redaction only) | |
| Sizes worth knowing (largest table rows, total database size) | |

## 4. Transport and network

| Field | Value |
|---|---|
| Transport (stdio / HTTP) | |
| If HTTP: listen address (`MCP_ADDR`) | |
| If HTTP: authentication (`MCP_BEARER_TOKEN` or OAuth: `JWT_AUD`, `JWT_ISS`), where the secret is held | |
| If HTTP: reverse proxy (product, version) and its limits: body size, timeouts, per-client connections, rate | |
| If HTTP: `MCP_TRUST_PROXY` | |
| If HTTP: who may reach the listener (firewall rule, security group) | |
| If HTTP: `MCP_METRICS_TOKEN` set, and the scraper that uses it | |
| If stdio: client(s) and `MCP_CLIENT_ID` values | |
| Database TLS (`sslmode`, `MCP_SSLROOTCERT`) | |
| `MCP_ALLOW_*` override variables set (expected: none) | |

## 5. A1-A3: the role and the limits

| Field | Value |
|---|---|
| Role name | |
| Created from `--print-setup-sql` (command line, with flags) | |
| Role attributes confirmed (no superuser, create db, create role, bypass RLS, replication) | |
| Memberships in other roles (expected: none) | |
| `SECURITY DEFINER` functions the role can execute (expected: none outside `pg_catalog`) | |
| Schemas the role has USAGE on | |
| Write privileges anywhere (expected: none) | |
| `statement_timeout` (role) / `MCP_STATEMENT_TIMEOUT` (server) | |
| `idle_in_transaction_session_timeout` | |
| `work_mem` | |
| `temp_file_limit` | |
| `CONNECTION LIMIT`, and the arithmetic (pool of 16 + 1, times databases and instances) | |
| Memory limit on the database host: mechanism, value, where it is configured | |
| What happens when the limit fires (customer has accepted it) | |

## 6. A5: preflight output

Run `scripts/preflight_role.sql` (see RUNBOOK step 10; the script is added in a separate branch).
Paste its complete output here. If it was not run, say why and what stood in for it.

```
(output)
```

| Field | Value |
|---|---|
| Date and time, run as which role | |
| Result (pass / fail / exceptions) | |
| Exceptions approved by | |

## 7. Redaction and the surface

| Field | Value |
|---|---|
| `MCP_REDACT_COLUMNS` | |
| `MCP_REDACT_REQUIRE_REVOKE=1` and `MCP_POSTURE_RECHECK_SECS` | |
| Start-up output of the redaction check (the line starting `MCP_REDACT_COLUMNS:`) | |
| Views, materialized views and generated columns found over redacted columns | |
| `SECURITY DEFINER` functions and foreign tables listed at start-up | |
| `MCP_ALLOW_SCHEMAS`, `MCP_ALLOW_TABLES`, `MCP_ALLOW_FUNCTIONS`, `MCP_ALLOW_CATALOG` | |
| Known gaps accepted by the customer (copies of data under other names, SECURITY DEFINER code) | |

## 8. Audit log

| Field | Value |
|---|---|
| `MCP_AUDIT_LOG` path, file system and free space | |
| Behaviour on write failure (fail-closed default / `MCP_AUDIT_FAIL_OPEN=1`), and who approved fail-open if used | |
| `MCP_AUDIT_HMAC_KEY` or `_FILE`: set? where the key is held, who can read it, where the verifier holds its copy | |
| Archive and capacity plan (the repository documents no rotation) | |
| Off-host anchor: where the last hash is stored, how often | |
| First `--verify-audit` run: date and output | |
| `config_fp` from the `startup` record | |
| Who reviews the log, how often (D1: daily) | |

## 9. First start

| Field | Value |
|---|---|
| Start-up output, in full (including `Role <name>: read-only as far as the database is concerned (<n> tables examined).` for a network listener) | |
| `/health` result | |
| `/ready` result | |
| `security_posture` grade and full output | |
| A known read query: result | |
| A write attempt (for example `DROP TABLE`): refused? exact message | |
| Time to start and to `/ready` | |

## 10. Monitoring and incident contacts

| Field | Value |
|---|---|
| Alarm thresholds in force (list changes from the starting points in `MONITORING.md`) | |
| Where alarms go, and who is on call | |
| Incident owner `<contact>` and response time `<hours>` | |
| Customer incident contact `<contact>` | |
| Customer DBA `<contact>` | |
| Customer security / data protection contact `<contact>` | |
| Decision-maker for rollback or shutdown `<contact>` | |
| Time to contain / first report / final report (`<hours>`) | |

## 11. Pilot results (D1) - fill in during the pilot

**False refusals.** A false refusal is a read-only query the customer legitimately needs that this
server refused. Record each one. "Closed" means fixed in a release or documented as a known limit.

| # | Date | Query shape (no data) | Message returned | Cause (validator / cost guard / allowlist / redaction / column grant / other) | Closed? how | 
|---|---|---|---|---|---|
| 1 | | | | | |

Also record separately, because they are not refusals by this server: errors caused by PostgreSQL
(recovery conflicts on a replica, permission denied by column grants, statement timeout) and
timeouts.

| Counter over the pilot | Value |
|---|---|
| Requests (`mcp_requests_total` increase, summed across restarts) | |
| Allowed | |
| Refused by validation / cost / surface / rate | |
| Errors and timeouts | |
| Restarts, and why | |
| Audit write failures | |
| `/ready` 503 episodes, and cause | |
| Posture changes or unverified episodes | |
| Maximum connections held by the role | |

| Incidents | Date | Summary | Record |
|---|---|---|---|
| | | | |

## 12. Sign-off

| Field | Value |
|---|---|
| Open incidents (expected: none) | |
| Unclassified false refusals (expected: none) | |
| Exceptions to this record and who approved them | |
| Go-live decision, date, by whom | |
