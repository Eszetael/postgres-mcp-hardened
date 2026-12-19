# Monitoring

What to watch on a running deployment, where each signal comes from, and alarm thresholds to start
from. Written against release 0.1.16.

**Every threshold below is a starting point.** None of them was derived from a customer's workload.
Run the pilot (readiness D1) with them, look at what is normal for that customer, and change the
numbers in the deployment record, not here. Fields in angle brackets are for the owner to fill in.

Related: [`RUNBOOK.md`](RUNBOOK.md), [`ROLLBACK_AND_INCIDENT.md`](ROLLBACK_AND_INCIDENT.md).

## Where the signals live

| Source | Over HTTP | Over stdio |
|---|---|---|
| `GET /health` | yes | no |
| `GET /ready` | yes | no |
| `GET /metrics` (Prometheus text) | yes | no |
| stderr of the process | yes | yes (your MCP client's log for the server) |
| audit log file (`MCP_AUDIT_LOG`) | yes | yes |
| PostgreSQL (`pg_stat_activity`, its own log) | yes | yes |
| host (disk, memory, cgroup) | yes | yes |

Over stdio there is no endpoint to probe. The `security_posture` tool, the stderr lines and the audit
log are what you have; run the audit checks below on the same schedule.

`/metrics` needs `MCP_METRICS_TOKEN` (or, with a bearer token and no OAuth, that token; with OAuth
configured and no `MCP_METRICS_TOKEN`, it is closed). The counters are process-lifetime totals that
reset when the process restarts: alert on rates (`rate()` or `increase()`), and expect a reset at
every restart.

## 1. Probes

| Probe | Healthy | Meaning of a failure | Suggested alarm |
|---|---|---|---|
| `GET /health` | 200, body `ok` | The process is not answering. It does not look at the database, the audit log or the role. | Page after 3 consecutive failures at 15 s intervals. Restart is the first response. |
| `GET /ready` | 200, body `ready` | 503 with one of the bodies below. The server is up but is refusing, or cannot use, the database. | Page after 2 consecutive failures at 15 s intervals (a flapping `/ready` is information, not noise). |

`/ready` returns 503 with these bodies, checked in this order:

| Body | Cause | First action |
|---|---|---|
| `posture re-check refuses: the role gained privileges, or cannot be checked` | The role gained a privilege since serving began, or three re-checks in a row failed, or none succeeded in time. Data requests are being refused. | Treat as an incident until the cause is known (`ROLLBACK_AND_INCIDENT.md`, Part 2). Read the log for `POSTURE CHANGED` or `POSTURE UNVERIFIED`. |
| `audit log not writable` | `MCP_AUDIT_LOG` is set, `MCP_AUDIT_FAIL_OPEN` is not, and a record cannot be written. Data requests are refused. | Free space or fix permissions on the log's file system. The server resumes by itself; `/ready` itself probes for recovery. |
| `db unavailable` | No database connection could be had within the probe's limits (1 s for a pool slot, 3 s in all). | Database or network problem; check PostgreSQL and the path to it. |
| `internal error` | The probe's worker failed. | Read the process log. |

`/ready` does not report the state of redaction verification (`MCP_REDACT_COLUMNS` with
`MCP_REDACT_REQUIRE_REVOKE=1`) as read from the handler; a server that cannot yet verify it answers
data requests with an error while `/ready` may say `ready`. Cover that with the refusal and error
alarms below, and the stderr lines `MCP_REDACT_COLUMNS: could NOT verify against the database`.

Take the server out of the load balancer on a failing `/ready`, not on `/health`.

## 2. Counters from `/metrics`

All are counters except the last, which is a gauge.

| Metric | Counts | Suggested alarm (starting point) |
|---|---|---|
| `mcp_requests_total` | HTTP requests to `/mcp` | Baseline for the ratios below. Alarm on a sudden drop to zero during working hours. |
| `mcp_query_allowed_total` | statements allowed through | Baseline; compare with the audit log's `allowed`. |
| `mcp_denied_validation_total` | statements refused by the validator | Warn when the 15-minute increase exceeds 3 times the 7-day median for that window, and page on a 15-minute increase above `<n>` from a single caller (read the audit log for who). In the pilot every refusal is read by a person; a refusal of a legitimate query is a false refusal and goes in the deployment record. |
| `mcp_denied_cost_total` | statements refused by the `EXPLAIN` cost guard (`MCP_MAX_COST`) | Warn on any sustained increase. Many means either misuse or a `MCP_MAX_COST` set too low for the customer's analytics queries; a stale `ANALYZE` makes estimates bad. |
| `mcp_denied_auth_total` | requests refused for authentication | Warn above 10 in 5 minutes; page above 100 in 5 minutes. A burst from one address is a guessing attempt; a steady trickle after a token rotation is a client with the old token. |
| `mcp_denied_rate_total` | requests refused by the rate limit | Warn above 5% of `mcp_requests_total` over 15 minutes. Check `MCP_RATE_RPM`, and `MCP_TRUST_PROXY` if every client shares one key. |
| `mcp_denied_origin_total` | requests refused for a browser `Origin` | Warn on any, if `MCP_ALLOWED_ORIGINS` is empty by design: a browser page is trying to reach the server. |
| `mcp_errors_total` | request errors, including timeouts and fail-closed audit refusals | Warn when the 15-minute increase exceeds 2% of requests; page above 10% (starting points). |
| `mcp_audit_write_failed_total` | failed audit writes | Page on any increase. |
| `mcp_posture_check_failed_total` | failed posture re-checks | Warn on any increase; page on 3 increases within `3 x MCP_POSTURE_RECHECK_SECS` (the server itself starts refusing after 3 in a row). |
| `mcp_audit_log_writable` (gauge) | 1 when the last audit write succeeded or no log is configured | Page when it is 0 for 1 minute. This is the earliest signal that fail-closed refusals are about to start or have started. |

There is no metric for surface-allowlist refusals (`denied_surface`), for timeouts, or for the number
of database connections. Those come from the audit log and PostgreSQL (below). `mcp_errors_total`
includes timeouts, so it is the only counter that moves for them.

## 3. The process log (stderr)

Ship stderr to the customer's log system and alarm on these lines. They are exact strings in the
source.

| Line begins | Meaning | Severity |
|---|---|---|
| `AUDIT WRITE FAILED (` | an audit record was not written; the record is on stderr instead | page |
| `AUDIT: the log at ` ... `cannot be written` | fail-closed refusals started (or are tolerated, with `MCP_AUDIT_FAIL_OPEN=1`) | page |
| `AUDIT: the log at ` ... `is writable again.` | recovered | info |
| `AUDIT: ` followed by a note about a shortened log, a mark that disagrees, or a log that cannot be read | start-up found a chain anomaly | page; follow `ROLLBACK_AND_INCIDENT.md` 2.4 |
| `POSTURE CHANGED` | the role gained privileges; data refused until revoked | page |
| `POSTURE UNVERIFIED` | the re-check failed 3 times in a row | page |
| `Posture re-check failed (` | one re-check failed (logged at the 1st and 3rd in a row) | warn |
| `Posture re-check: succeeded again.` / `Posture re-check: the role is back to its start-up privileges` | recovered | info |
| `REFUSING TO START` / `REFUSING TO SERVE` | the start-up gate refused; exit status 3 | page |
| `Cannot check the database role yet` | start-up gate cannot reach the database; serving held, `/health` up | warn; page if it persists beyond `<minutes>` |
| `MCP_REDACT_COLUMNS: could NOT verify` / `... could NOT ask the database` | redaction not confirmed; data held until it is | page |
| `connections: MCP_MAX_CONNECTIONS (` ... `are open` | the connection cap is reached (printed at most once a minute) | warn |
| `connections: ` ... `MCP_MAX_CONNECTIONS_PER_IP` | one address is at its cap | warn |
| `HTTP server stopped:` or `Cannot listen on` | the listener is gone | page |

Two behaviours that look worse than they are:

- While the audit log cannot be written, every refused request prints its own `AUDIT WRITE FAILED (`
  line on stderr (path, error, and the record that did not reach the log: `AUDIT WRITE FAILED ({path}): {error} — not in the log: {record}`).
  Seven refused requests give seven lines. It is noisy and harmless: the record is kept on stderr, and
  alarm on the first line, not on the count.
- `/ready` answers `posture re-check refuses: the role gained privileges, or cannot be checked` also
  when the cause is only connectivity (the database is down or unreachable and three re-checks failed).
  The body does not tell the two apart; read the log for `POSTURE CHANGED` (a real privilege change)
  or `POSTURE UNVERIFIED` and `Posture re-check failed (` (the check could not run).

A restart of the process should itself alarm: the counters reset and a new `startup` audit record
appears.

## 4. The audit log

Run on a schedule (suggested: every hour for size, daily for verification during the pilot).

**Size and space.** The log is one growing file plus `<log>.hwm`; there is no documented rotation
(`RUNBOOK.md`, section 7), so growth has to be planned. Alarm on the volume, not on the file:

| Check | Warn | Page |
|---|---|---|
| free space on the audit volume | below 30% | below 15%, or less than `<n>` days at the current rate |
| growth of the log file in 24 h | above `<expected>` x 2 | above `<expected>` x 5 |

Starting numbers are guesses until the pilot shows the real rate. A full volume means refused
queries (fail-closed) or records only on stderr (`MCP_AUDIT_FAIL_OPEN=1`), so treat the page threshold
as the last responsible moment.

**Verification, daily.**

```sh
postgres-mcp-hardened --verify-audit /var/lib/mcp-audit/audit.log --expect-last "$(cat /safe/off-host/last_hash)"
```

Run it where the key is available if `MCP_AUDIT_HMAC_KEY` or `_FILE` is configured. Exit status 1 and a
`TAMPERED:` line is a page. After a successful run, store the new `last hash` it printed somewhere
off the audit host; that stored value is the anchor for the next run. Without an anchor a cut tail is
undetectable, and a verification run that only says `OK` should be recorded as "unanchored".

Run it on a copy if the log is large and the server is writing; the verifier reads the whole file.

**Contents, daily during the pilot** (readiness D1: a person reads the log). Look at, for the window:

- callers you do not recognise (`caller`: `bearer:<8 hex>`, the token's `sub`, `client:<id>`, `stdio:...`);
- `denied_validation`, `denied_cost`, `denied_surface` by caller, and the statement fingerprints
  (`sql_fp`) that repeat; the log keeps fingerprints, not SQL;
- `timeout` and `completed_after_timeout` records;
- `posture_changed`, `posture_unverified`, `posture_restored`, `posture_verified`, `audit_resumed`,
  and `startup` (every restart; the record names the version and the settings in force, and `config_fp`
  changes when the configuration does: pin it in the deployment record);
- activity outside the hours the customer expects (`ts` is Unix seconds).

## 5. PostgreSQL and the host

| Signal | Source | Suggested alarm |
|---|---|---|
| connections held by the role | `SELECT count(*) FROM pg_stat_activity WHERE usename = 'mcp_reader';` | Warn at 12, page at 16 or more (the pool is 16 plus one posture connection, and `CONNECTION LIMIT` is 17). A count that does not fall when traffic stops is a leak; compare with the soak result in the readiness record. |
| connection limit reached | PostgreSQL log, `too many connections for role` | page |
| longest statement by the role | `SELECT max(now() - query_start) FROM pg_stat_activity WHERE usename = 'mcp_reader' AND state <> 'idle';` | Warn above `MCP_STATEMENT_TIMEOUT` plus 10 s: the timeout is not holding |
| idle in transaction | `state = 'idle in transaction'` for the role | Warn above 10 s (the server sets `idle_in_transaction_session_timeout='10s'`) |
| database memory | cgroup memory events for the database service (`memory.events`: `high`, `max`, `oom`, `oom_kill`) or container OOM events | Warn on `high`; page on `max`, `oom` or `oom_kill`. The memory limit is the control that bounds a runaway statement, so its first firing is a finding to explain |
| database restarts | PostgreSQL log: `terminated by signal`, `all server processes terminated; reinitializing` | page |
| promotion of the replica, when a replica is used | `database_health` tool (`is_standby`), or `SELECT pg_is_in_recovery();` on the node `DATABASE_URL` points to | Page when it turns false (`is_standby` false, `pg_is_in_recovery()` = `f`). The server does not notice a promotion: posture and `/ready` stay as they were, and the engine-level protection of a standby (`RUNBOOK.md` step 2) is gone. After a failover re-run `scripts/preflight_role.sh` against the new primary. |
| replication lag, when a replica is used | `database_health` tool, or `pg_stat_replication` on the primary | Warn above `<seconds>`; the right number depends on what the customer accepts as stale |
| role privileges, independent of the server | run the checks in `RUNBOOK.md` step 3, or `scripts/preflight_role.sh` (RUNBOOK step 10) | Weekly, and after any change on the database side. A non-empty result is an incident. This does not replace the server's own re-check, it checks the checker. |
| TLS certificate expiry | database and proxy certificates | Warn at 30 days, page at 7 |

## 6. Quick triage

| Symptom | Look at first |
|---|---|
| Clients get errors, `/ready` is 503 | the body of `/ready`, then the table in section 1 |
| Clients get `the audit log (MCP_AUDIT_LOG) cannot be written` | disk space and permissions on the audit volume |
| Clients get `the database role has gained privileges since this server started` | `POSTURE CHANGED` in the log; a `GRANT` or `ALTER ROLE` on the database side. Incident unless it was planned |
| Clients get `the periodic re-check ... keeps failing` | database reachability from the server, then the role |
| Clients get `no answer from the database within N s` | the database is paused, overloaded or unreachable; a timeout record exists in the audit log |
| Clients get `rate limit exceeded` or `too many requests in flight` | `MCP_RATE_RPM`, `MCP_MAX_INFLIGHT_PER_CLIENT`, and whether `MCP_TRUST_PROXY` is set behind a proxy |
| Clients get `server busy, retry shortly` | all of the server's database pool slots are in use (`denied_busy` in the audit log); connections held by the role, slow statements |
| Legitimate queries refused | the message names the rule; record it as a false refusal in the deployment record |
