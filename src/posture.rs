//! What this server is *able* to do, asked of the database rather than assumed.
//!
//! Three adversarial rounds established that a validator cannot be the boundary: SQL has more ways to
//! name a value than any filter can enumerate. The boundary is a privilege the connected role does
//! not have — which means the only honest thing a server can do is go and find out which privileges
//! it actually holds, and refuse to expose itself to a network when the answer is "all of them".
//!
//! This module is the first half of that: the facts about the role, and the gate that acts on them.

use once_cell::sync::Lazy;
use serde_json::Value;
use std::sync::RwLock;

use crate::validate;
use crate::{db_is_local, query_catalog, url_for};
use serde_json::json;

/// What the connected role can do, as the database reports it.
#[derive(Clone, Debug, Default)]
pub(crate) struct RoleFacts {
    pub(crate) user: String,
    pub(crate) superuser: bool,
    pub(crate) bypass_rls: bool,
    pub(crate) create_db: bool,
    pub(crate) create_role: bool,
    pub(crate) replication: bool,
    /// Predefined roles the caller is a MEMBER of — see the note on `SET ROLE` below.
    pub(crate) dangerous_roles: Vec<String>,
    /// Tables in the sample this role may write to.
    pub(crate) writable: u64,
    /// How many relations the sample covered; the query is bounded so a huge schema cannot stall startup.
    pub(crate) scanned: u64,
    pub(crate) sampled: bool,
    pub(crate) writable_examples: Vec<String>,
    /// Every writable relation found (oid, name), so a re-check can tell a NEW write privilege
    /// from one that was there at start-up.
    pub(crate) writable_set: Vec<(u64, String)>,
    /// Sequences the role may call `nextval` on (USAGE), which advances them.
    pub(crate) sequence_usage: u64,
    /// Schemas the role may create objects in.
    pub(crate) create_schemas: Vec<String>,
    /// CREATE on the current database (new schemas).
    pub(crate) create_in_database: bool,
}

/// Privileges the write check does not count as writing, reported as notes (0.1.14 review, item 8).
/// The read-only transaction and the validator stop each of them; a role meant only to read should
/// not hold them either. `has_sequence_privilege` sits inside a CASE because the planner may call it
/// before the relkind filter, and on anything that is not a sequence it raises 42809 — which made
/// every check fail, and the fail-closed re-check refuse every query.
const NOTES_SQL: &str = "SELECT \
     (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
       WHERE c.relkind = 'S' AND n.nspname NOT IN ('pg_catalog','information_schema') \
         AND n.nspname NOT LIKE 'pg\\_%' \
         AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(c.oid, 'USAGE') END) \
       AS seq_usage, \
     (SELECT array_agg(nspname::text ORDER BY nspname) FROM pg_namespace \
       WHERE nspname NOT IN ('pg_catalog','information_schema') AND nspname NOT LIKE 'pg\\_%' \
         AND has_schema_privilege(oid, 'CREATE')) AS create_schemas, \
     has_database_privilege(current_database(), 'CREATE') AS create_in_db";

impl RoleFacts {
    /// The facts as findings with stable keys, so two evaluations can be compared: the re-check
    /// refuses on any key that was not in the baseline.
    pub(crate) fn findings(&self) -> std::collections::BTreeMap<String, String> {
        let mut m = std::collections::BTreeMap::new();
        for (on, key, text) in [
            (self.superuser, "attr:superuser", "is a superuser"),
            (self.bypass_rls, "attr:bypassrls", "has BYPASSRLS"),
            (self.create_db, "attr:createdb", "may create databases"),
            (self.create_role, "attr:createrole", "may create roles"),
            (self.replication, "attr:replication", "has REPLICATION"),
        ] {
            if on {
                m.insert(key.to_string(), text.to_string());
            }
        }
        for r in &self.dangerous_roles {
            m.insert(format!("member:{r}"), format!("is a member of {r}"));
        }
        if self.sampled {
            m.insert(
                "sampled".into(),
                "can no longer be checked in full (more relations than the scan covers)".into(),
            );
        }
        // A superuser or a member of pg_write_all_data writes everything already; a table created
        // later is not a new privilege for it.
        let writes_all = self.superuser
            || self
                .dangerous_roles
                .iter()
                .any(|r| r == "pg_write_all_data");
        if !writes_all {
            for (oid, name) in &self.writable_set {
                m.insert(format!("write:{oid}"), format!("{WRITE_FINDING}{name}"));
            }
        }
        m
    }

    /// Everything that makes this role more than a reader. Any one of these is enough to refuse a
    /// network listener: they differ in how the damage happens, not in whether it can.
    pub(crate) fn excessive(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.superuser {
            out.push("is a superuser".to_string());
        }
        if self.bypass_rls {
            out.push("has BYPASSRLS, so row-level security does not apply to it".to_string());
        }
        if self.create_db {
            out.push("may create databases".to_string());
        }
        if self.create_role {
            out.push("may create roles".to_string());
        }
        if self.replication {
            out.push("has REPLICATION, which can stream the whole cluster".to_string());
        }
        for r in &self.dangerous_roles {
            out.push(format!("is a member of {}", r));
        }
        // A truncated scan is not evidence. The write query stops at a bound and has no `ORDER BY`,
        // so the relations it examined are an arbitrary subset: a role writable only to tables
        // outside that subset looks exactly like a reader. "We found nothing" and "there is nothing"
        // are different statements, and only the second one justifies exposing a network listener.
        if self.sampled && self.writable == 0 {
            out.push(format!(
                "may or may not be able to write: the write check stopped after {} relations \
                 with grants and this database has more, so \"cannot write\" is something we \
                 did not verify",
                self.scanned
            ));
        }
        if self.writable > 0 {
            let sample = if self.writable_examples.is_empty() {
                String::new()
            } else {
                format!(" (for example {})", self.writable_examples.join(", "))
            };
            out.push(format!(
                "can write to {} of the {} tables examined{}",
                self.writable, self.scanned, sample
            ));
        }
        out
    }
}

static FACTS: Lazy<RwLock<Option<RoleFacts>>> = Lazy::new(|| RwLock::new(None));
/// Set when the listener is exposed and the facts are not in yet: the data path stays closed rather
/// than serving through a gate we have not been able to check.
static PENDING: Lazy<RwLock<bool>> = Lazy::new(|| RwLock::new(false));

fn as_bool(row: &Value, key: &str) -> bool {
    row.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn as_u64(row: &Value, key: &str) -> u64 {
    row.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Asks the database what the connected role is allowed to do.
/// Ta sama tresc co `MEMBERSHIPS` w `evaluate` — wystawiona, zeby test mogl sprawdzic, o co
/// naprawde pytamy bazy. Bez tego "pytamy tez o role wlasne" byloby twierdzeniem, nie kontrola.
#[cfg(test)]
pub(crate) const MEMBERSHIPS_FOR_TEST: &str = MEMBERSHIPS_SQL;

const MEMBERSHIPS_SQL: &str = "SELECT rolname FROM pg_roles \
     WHERE ( rolname IN ('pg_write_all_data','pg_read_all_data','pg_read_server_files', \
                         'pg_write_server_files','pg_execute_server_program','pg_maintain', \
                         'pg_signal_backend','pg_checkpoint') \
             OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication ) \
       AND rolname <> current_user \
       AND pg_has_role(current_user, oid, 'MEMBER')";

/// How many candidate relations the write check examines before it calls the rest a sample.
pub(crate) const WRITE_SCAN_BOUND: u64 = 100_000;

/// More than the bound is a sample; exactly the bound is a complete scan.
fn is_sampled(scanned: u64) -> bool {
    scanned > WRITE_SCAN_BOUND
}

/// The write check as one aggregate: counts, not a listing. `examples` comes back as JSON because
/// the row decoder has no branch for `text[]`: as an array it decoded to null, and the "for example"
/// in the refusal had never once appeared (found in the 0.1.14 live run).
fn writable_sql() -> String {
    format!(
        "WITH m AS ( \
             SELECT oid FROM pg_roles WHERE pg_has_role(current_user, oid, 'MEMBER')), \
         s AS ( \
             SELECT c.oid, c.relkind, n.nspname, c.relname FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE c.relkind IN ('r','p','f','v','S') \
               AND n.nspname NOT IN ('pg_catalog','information_schema') \
               AND n.nspname NOT LIKE 'pg\\_%' \
               AND (c.relacl IS NOT NULL \
                    OR c.relowner IN (SELECT oid FROM m) \
                    OR EXISTS (SELECT 1 FROM pg_attribute a \
                               WHERE a.attrelid = c.oid AND a.attacl IS NOT NULL)) \
             LIMIT {limit}), \
         w AS ( \
             SELECT s.*, EXISTS (SELECT 1 FROM m WHERE \
                 CASE WHEN s.relkind = 'S' THEN has_sequence_privilege(m.oid, s.oid, 'UPDATE') \
                      ELSE has_table_privilege(m.oid, s.oid, 'INSERT') \
                        OR has_table_privilege(m.oid, s.oid, 'UPDATE') \
                        OR has_table_privilege(m.oid, s.oid, 'DELETE') \
                        OR has_table_privilege(m.oid, s.oid, 'TRUNCATE') \
                        OR has_any_column_privilege(m.oid, s.oid, 'INSERT') \
                        OR has_any_column_privilege(m.oid, s.oid, 'UPDATE') END) AS can_write \
             FROM s) \
         SELECT count(*) AS scanned, \
                count(*) FILTER (WHERE can_write) AS writable, \
                to_json((array_agg(nspname || '.' || relname) FILTER (WHERE can_write))[1:3]) \
                    AS examples, \
                to_json(array_agg(json_build_array(oid::bigint, nspname || '.' || relname)) \
                    FILTER (WHERE can_write)) AS writable_set \
         FROM w",
        limit = WRITE_SCAN_BOUND + 1
    )
}

pub(crate) fn evaluate(db: Option<&str>) -> Result<RoleFacts, String> {
    evaluate_with(&mut |sql| query_catalog(sql, &[], db))
}

/// [`evaluate`] through any way of running a catalog query: the shared pool, or the re-check's own
/// connection.
fn evaluate_with(run: &mut dyn FnMut(&str) -> Result<Value, String>) -> Result<RoleFacts, String> {
    // `pg_roles`, deliberately, not `pg_authid`: `pg_authid` needs superuser, so basing the check on
    // it would return "cannot tell" for exactly the least-privileged roles we most want to confirm.
    const ROLE: &str = "SELECT current_user AS usr, rolsuper, rolbypassrls, rolcreatedb, \
         rolcreaterole, rolreplication FROM pg_roles WHERE rolname = current_user";
    // MEMBER, not USAGE. A role with NOINHERIT does not *hold* its groups' privileges until it runs
    // SET ROLE — but it can run SET ROLE, so a USAGE test reports "safe" about a role that is one
    // statement away from being unsafe. Asking about membership is asking the question that matters.
    //
    // Roles absent from older versions simply do not come back, so one query covers 13 through 17.
    // Jedno zrodlo tresci — patrz `MEMBERSHIPS_SQL` wyzej.
    const MEMBERSHIPS: &str = MEMBERSHIPS_SQL;
    // Bounded: a schema with millions of relations must not turn a start-up check into an outage.
    // When the bound is passed we say so rather than reporting a partial count as the whole.
    //
    // Only relations the role could hold a write privilege on are examined: one owned by a role it
    // may become, or one with explicit grants on it or on its columns. A relation with no grants at
    // all (`relacl IS NULL`) carries PostgreSQL's defaults, under which only its owner may write, so
    // leaving it out loses nothing. Before 0.1.14 every relation counted against a bound of 5000,
    // and a clean role on a schema of exactly 5000 tables was refused a network listener (B5).
    //
    // "Can write" is asked of EVERY role the connected one may become, not of `current_user` alone:
    // a NOINHERIT role (the one `--setup-sql` generates) does not hold its groups' privileges until
    // `SET ROLE`, and may run it, which is why the membership test above is MEMBER and not USAGE. The
    // table test had the same blind spot and was left on `current_user`. It also looks at column
    // privileges (`GRANT UPDATE (status)`), views (writable when simple), and sequences
    // (`nextval`/`setval` change state), none of which `has_table_privilege` on a table sees.
    //
    // Not asked here: CREATE on a schema. On PostgreSQL 14 and older PUBLIC holds it on `public` by
    // default, so a gate on it would call every stock install excessive; `--setup-sql` checks it.
    let writable_sql = writable_sql();

    let rows = |v: Value| -> Vec<Value> {
        v.get("rows")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default()
    };

    let role = rows(run(ROLE)?);
    let r = role
        .first()
        .ok_or_else(|| "the database did not describe the connected role".to_string())?;
    let mut facts = RoleFacts {
        user: r
            .get("usr")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string(),
        superuser: as_bool(r, "rolsuper"),
        bypass_rls: as_bool(r, "rolbypassrls"),
        create_db: as_bool(r, "rolcreatedb"),
        create_role: as_bool(r, "rolcreaterole"),
        replication: as_bool(r, "rolreplication"),
        ..Default::default()
    };

    facts.dangerous_roles = rows(run(MEMBERSHIPS)?)
        .iter()
        .filter_map(|r| r.get("rolname").and_then(|v| v.as_str()).map(String::from))
        .collect();

    if let Some(w) = rows(run(&writable_sql)?).first() {
        facts.sampled = is_sampled(as_u64(w, "scanned"));
        // The query reads one past the bound to tell "exactly the bound" from "more"; the extra
        // relation is not reported as examined.
        facts.scanned = as_u64(w, "scanned").min(WRITE_SCAN_BOUND);
        facts.writable = as_u64(w, "writable");
        facts.writable_examples = w
            .get("examples")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        facts.writable_set = w
            .get("writable_set")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| Some((p.get(0)?.as_u64()?, p.get(1)?.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
    }
    // `query_catalog` hands a SELECT back through to_jsonb, so the array arrives as JSON.
    if let Some(n) = rows(run(NOTES_SQL)?).first() {
        facts.sequence_usage = as_u64(n, "seq_usage");
        facts.create_schemas = n
            .get("create_schemas")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        facts.create_in_database = as_bool(n, "create_in_db");
    }
    Ok(facts)
}

/// True when the listen address is reachable only from this machine.
pub(crate) fn is_loopback(addr: &str) -> bool {
    let host = match addr.rsplit_once(':') {
        Some((h, _)) => h,
        None => addr,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// True when a container platform stands in front of us and authenticates the caller itself.
///
/// Today that means Apify Standby, which routes only after checking the caller's Apify token —
/// header `Authorization: Bearer <token>` or `?token=`, with no anonymous path documented. Our
/// process cannot see that check, so without this it refuses to start: from inside the container,
/// `0.0.0.0` with no `MCP_BEARER_TOKEN` looks exactly like an open server.
///
/// This is NOT a general relaxation and deliberately not an escape hatch. It requires **two**
/// markers the platform sets and a user cannot plausibly set by accident, and it changes the
/// reported posture to `apify-platform` rather than `none` — we are not claiming there is no
/// authentication problem, we are naming who solves it. Anywhere else, the refusal stands.
///
/// The alternative was to demand `MCP_BEARER_TOKEN` on top of the platform's token. That would mean
/// an agent which finds this server in the Store cannot call it without a second secret it has no
/// way to obtain — which defeats the point of being there.
pub(crate) fn platform_authenticates() -> bool {
    let at_home = std::env::var("APIFY_IS_AT_HOME").is_ok_and(|v| {
        let v = v.trim();
        !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
    });
    let assigned_port = std::env::var("ACTOR_WEB_SERVER_PORT").is_ok_and(|v| {
        let v = v.trim();
        !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())
    });
    at_home && assigned_port
}

fn hatch(name: &str) -> bool {
    // A value, not `1`: an escape hatch that can be switched on by a typo is not an escape hatch.
    // It is also recorded in the startup audit entry, so the decision to lower the bar is written down.
    std::env::var(name).is_ok_and(|v| v == "i-accept-the-risk")
}

/// Refuses to serve a network when the role or the configuration makes that dangerous.
///
/// Loopback and stdio are left alone: there the caller is the operator, and a server that will not
/// start is a server people abandon for the one with no checks at all. Exposure is what changes the
/// question from "who might misuse this" to "who might find it".
pub(crate) fn enforce_start_policy(transport: &str, addr: &str) {
    if transport == "stdio" || is_loopback(addr) {
        return;
    }

    if std::env::var("MCP_BEARER_TOKEN").is_ok_and(|t| !t.trim().is_empty())
        || std::env::var("JWT_PUBKEY_PEM").is_ok_and(|t| !t.trim().is_empty())
    {
        // authenticated — the remaining question is what the role can do
    } else if platform_authenticates() {
        eprintln!(
            "Serving {} without our own authentication: the Apify platform authenticates callers \
             before routing to this container (Standby requires an Apify token). Set \
             MCP_BEARER_TOKEN as well if you want a second lock on the same door.",
            addr
        );
    } else if hatch("MCP_ALLOW_ANONYMOUS_NETWORK") {
        eprintln!(
            "WARNING: serving {} with no authentication at all, because \
             MCP_ALLOW_ANONYMOUS_NETWORK=i-accept-the-risk is set.",
            addr
        );
    } else {
        eprintln!("REFUSING TO START — {} is reachable from the network and this server requires no authentication.", addr);
        eprintln!(
            "  Anyone who can reach that address can read everything the database role can read."
        );
        eprintln!("  Set MCP_BEARER_TOKEN (a shared secret) or JWT_PUBKEY_PEM + JWT_AUD + JWT_ISS (OAuth 2.1),");
        eprintln!("  bind to 127.0.0.1 instead, or set MCP_ALLOW_ANONYMOUS_NETWORK=i-accept-the-risk to override.");
        std::process::exit(3);
    }

    match evaluate(None) {
        Ok(facts) => {
            let problems = facts.excessive();
            *FACTS.write().unwrap() = Some(facts.clone());
            if problems.is_empty() {
                eprintln!(
                    "Role {}: read-only as far as the database is concerned ({} tables examined).",
                    facts.user, facts.scanned
                );
                return;
            }
            if hatch("MCP_ALLOW_EXCESSIVE_ROLE") {
                eprintln!(
                    "WARNING: serving {} as {}, which {} — MCP_ALLOW_EXCESSIVE_ROLE=i-accept-the-risk is set.",
                    addr,
                    facts.user,
                    problems.join("; ")
                );
                return;
            }
            eprintln!(
                "REFUSING TO START — {} is reachable from the network and the role {} is more than a reader:",
                addr, facts.user
            );
            for p in &problems {
                eprintln!("  - it {}", p);
            }
            if facts.sampled {
                eprintln!(
                    "  (the write check examined the first {} relations with grants; there are more)",
                    WRITE_SCAN_BOUND
                );
            }
            eprintln!();
            eprintln!(
                "This server enforces read-only itself, but that enforcement is code, and code has"
            );
            eprintln!(
                "been wrong before. A role that cannot write is the part no bug of ours can undo."
            );
            eprintln!();
            eprintln!("  postgres-mcp-hardened --print-setup-sql > setup.sql   # generates the role to use");
            eprintln!();
            eprintln!("Or bind to 127.0.0.1, or set MCP_ALLOW_EXCESSIVE_ROLE=i-accept-the-risk to override");
            eprintln!("(the override is recorded in the audit log).");
            std::process::exit(3);
        }
        Err(e) => {
            // The database is not answering yet — a perfectly ordinary state when the server and the
            // database start together. We do not exit, because an orchestrator would restart us into
            // the same race for ever; and we do not serve either, because the gate has not been
            // checked. `/health` stays up so liveness probes see a live process.
            eprintln!(
                "Cannot check the database role yet ({}). Serving is held until the check succeeds; \
                 /health stays up.",
                e
            );
            *PENDING.write().unwrap() = true;
            std::thread::spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if let Ok(facts) = evaluate(None) {
                    let problems = facts.excessive();
                    if !problems.is_empty() && !hatch("MCP_ALLOW_EXCESSIVE_ROLE") {
                        eprintln!(
                            "REFUSING TO SERVE — the role {} is more than a reader: {}",
                            facts.user,
                            problems.join("; ")
                        );
                        std::process::exit(3);
                    }
                    eprintln!("Database role checked; serving.");
                    *FACTS.write().unwrap() = Some(facts);
                    *PENDING.write().unwrap() = false;
                    return;
                }
            });
        }
    }
}

// --- Periodic re-check ---
//
// The start-up gate answers "what can this role do" once. A `GRANT INSERT` an hour later went
// unnoticed until the next restart (B4, 2026-12-09): the validator still refused every write, so no
// data changed, but the guarantee the gate exists for — a role no bug of ours can turn into a
// writer — was gone without a word. The re-check asks the same question every
// `MCP_POSTURE_RECHECK_SECS` (default 60, `0` = off).
//
// The baseline is what the role could do when serving began: the start-up gate's facts on a
// network listener, otherwise the first check, which a data request waits for. Any finding that
// was not in the baseline — a new write privilege, SUPERUSER, CREATEROLE, BYPASSRLS, a new
// membership — refuses data requests and fails `/ready` until it is gone again. A role that was
// already more than a reader at start-up (allowed over stdio and loopback) is therefore still
// watched: it may not become MORE than it was.
//
// It fails closed. The first version skipped a check that failed, so a role that could no longer
// read `pg_roles`, or a pool too busy to lend a connection, was simply never re-checked (0.1.14
// review). The check now runs on its own connection, and after three failures in a row — or no
// successful check for two intervals plus the request budget, which is what a database that hangs
// looks like — data requests are refused until a check succeeds. `MCP_ALLOW_EXCESSIVE_ROLE` keeps
// all of this report-only.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering as AO};

/// 0: serve. 1: the role gained a finding. 2: the re-check cannot confirm the role.
static BLOCK: AtomicU8 = AtomicU8::new(0);
const BLOCK_GAINED: u8 = 1;
const BLOCK_UNVERIFIED: u8 = 2;
/// The re-check is running at all.
static RECHECK_ON: AtomicBool = AtomicBool::new(false);
/// Every watched database has a baseline.
static BASELINE_READY: AtomicBool = AtomicBool::new(false);
/// `MCP_ALLOW_EXCESSIVE_ROLE`: report, never refuse.
static REPORT_ONLY: AtomicBool = AtomicBool::new(false);
/// Milliseconds since start of the last successful check; and how stale it may get.
static LAST_OK_MS: AtomicU64 = AtomicU64::new(0);
static STALE_AFTER_MS: AtomicU64 = AtomicU64::new(0);
static FAILS: AtomicU64 = AtomicU64::new(0);
/// Consecutive failed checks after which data requests are refused.
const MAX_FAILS: u64 = 3;

static T0: Lazy<std::time::Instant> = Lazy::new(std::time::Instant::now);
fn now_ms() -> u64 {
    T0.elapsed().as_millis() as u64
}

/// What a data request is told when the role gained something since start-up.
pub(crate) const DRIFT_REFUSAL: &str = "the database role has gained privileges since this server \
     started (a GRANT or ALTER ROLE after start-up, found by the periodic re-check), so queries are \
     refused until they are revoked. The server log names what changed; revoke it, or recreate the \
     role with --print-setup-sql.";

/// What a data request is told when the re-check cannot confirm the role.
pub(crate) const UNVERIFIED_REFUSAL: &str =
    "the periodic re-check of what the database role may do \
     keeps failing (or has not finished in time), so queries are refused until it succeeds — a \
     check that cannot run is not evidence that nothing changed. The server log has the error.";

/// Why the re-check refuses data requests right now, if it does.
pub(crate) fn recheck_block() -> Option<&'static str> {
    if !RECHECK_ON.load(AO::SeqCst) || REPORT_ONLY.load(AO::SeqCst) {
        return None;
    }
    match BLOCK.load(AO::SeqCst) {
        BLOCK_GAINED => return Some(DRIFT_REFUSAL),
        BLOCK_UNVERIFIED => return Some(UNVERIFIED_REFUSAL),
        _ => {}
    }
    // A check that hangs never reports a failure; its absence of success is the signal.
    let stale = STALE_AFTER_MS.load(AO::SeqCst);
    if BASELINE_READY.load(AO::SeqCst)
        && stale > 0
        && now_ms().saturating_sub(LAST_OK_MS.load(AO::SeqCst)) > stale
    {
        return Some(UNVERIFIED_REFUSAL);
    }
    None
}

/// Whether the re-check is refusing data requests (for `/ready`).
pub(crate) fn drifted() -> bool {
    recheck_block().is_some()
}

/// `MCP_POSTURE_RECHECK_SECS`: seconds between re-checks, `None` when switched off with `0`.
pub(crate) fn recheck_interval() -> Option<std::time::Duration> {
    recheck_interval_from(std::env::var("MCP_POSTURE_RECHECK_SECS").ok().as_deref())
}

fn recheck_interval_from(v: Option<&str>) -> Option<std::time::Duration> {
    const DEFAULT_SECS: u64 = 60;
    let secs = match v {
        // A value start-up did not accept never gets this far (see `preflight_config`).
        Some(v) => v.trim().parse::<u64>().unwrap_or(DEFAULT_SECS),
        None => DEFAULT_SECS,
    };
    (secs > 0).then(|| std::time::Duration::from_secs(secs))
}

/// One database under watch.
struct Watched {
    db: Option<String>,
    /// Findings when serving began.
    baseline: Option<BTreeMap<String, String>>,
    /// Findings since then that were not in the baseline.
    gained: Vec<String>,
    /// The re-check's own connection; reopened after it breaks.
    client: Option<postgres::Client>,
}

static STATE: Lazy<std::sync::Mutex<Vec<Watched>>> = Lazy::new(|| {
    let names = crate::configured_databases();
    let dbs: Vec<Option<String>> = if names.len() <= 1 {
        vec![None]
    } else {
        names.into_iter().map(Some).collect()
    };
    std::sync::Mutex::new(
        dbs.into_iter()
            .map(|db| Watched {
                db,
                baseline: None,
                gained: Vec::new(),
                client: None,
            })
            .collect(),
    )
});

/// Starts the re-check thread, unless it is switched off.
pub(crate) fn spawn_recheck() {
    let Some(every) = recheck_interval() else {
        return;
    };
    REPORT_ONLY.store(hatch("MCP_ALLOW_EXCESSIVE_ROLE"), AO::SeqCst);
    let stale = every * 2 + crate::pipeline::request_budget();
    STALE_AFTER_MS.store(stale.as_millis() as u64, AO::SeqCst);
    LAST_OK_MS.store(now_ms(), AO::SeqCst);
    RECHECK_ON.store(true, AO::SeqCst);
    let _ = std::thread::Builder::new()
        .name("posture-recheck".into())
        .spawn(move || loop {
            let ok = check_now().is_ok();
            // The redaction catalogue's derived columns follow the same schedule.
            crate::startup::refresh_derived_redaction();
            // After a failure, try again soon: three failures in a row is the refusal threshold,
            // and it should not take three whole intervals to reach it.
            std::thread::sleep(if ok {
                every
            } else {
                every.min(std::time::Duration::from_secs(5))
            });
        });
}

/// For a data request: a request may not be served before the baseline it will be compared with
/// exists, or a GRANT made before the first check would become the baseline. Returns a refusal
/// when the baseline cannot be established for a reason other than the database being unreachable
/// (then the request fails on its own, with the real error).
pub(crate) fn ensure_baseline() -> Option<&'static str> {
    if !RECHECK_ON.load(AO::SeqCst) || BASELINE_READY.load(AO::SeqCst) {
        return None;
    }
    // While the database is unreachable every request would pay for a connection attempt here and
    // then again for its own; one attempt per few seconds is enough to notice it is back.
    static UNREACHABLE_AT_MS: AtomicU64 = AtomicU64::new(0);
    let last = UNREACHABLE_AT_MS.load(AO::SeqCst);
    if last != 0 && now_ms().saturating_sub(last) < 5_000 {
        return None;
    }
    match check_now() {
        _ if BASELINE_READY.load(AO::SeqCst) => None,
        Err(e) if e.starts_with(crate::UNREACHABLE_PREFIX) => {
            UNREACHABLE_AT_MS.store(now_ms().max(1), AO::SeqCst);
            None
        }
        _ if REPORT_ONLY.load(AO::SeqCst) => None,
        _ => Some(UNVERIFIED_REFUSAL),
    }
}

/// One check of every watched database, and the bookkeeping that follows it.
fn check_now() -> Result<(), String> {
    let mut state = STATE.lock().unwrap_or_else(|p| p.into_inner());
    let mut first_err: Option<String> = None;
    for w in state.iter_mut() {
        match check_one(w) {
            Ok(()) => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    let ready = state.iter().all(|w| w.baseline.is_some());
    BASELINE_READY.store(ready, AO::SeqCst);
    let gained: Vec<String> = state.iter().flat_map(|w| w.gained.clone()).collect();
    drop(state);
    match first_err {
        None => {
            if FAILS.swap(0, AO::SeqCst) >= MAX_FAILS {
                eprintln!("Posture re-check: succeeded again.");
                crate::audit_extra("server", "posture_verified", None, serde_json::Map::new());
            }
            LAST_OK_MS.store(now_ms(), AO::SeqCst);
            set_block(if gained.is_empty() { 0 } else { BLOCK_GAINED }, &gained);
            Ok(())
        }
        Some(e) => {
            crate::METRICS
                .posture_check_failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // A database never reached since start-up has nothing to protect yet — every query
            // fails on its own — and a host inspecting the server with no database configured
            // must still get its answers. Once a baseline exists, every failure counts.
            if e.starts_with(crate::UNREACHABLE_PREFIX) && !ready {
                return Err(e);
            }
            let n = FAILS.fetch_add(1, AO::SeqCst) + 1;
            if n == 1 || n == MAX_FAILS {
                eprintln!("Posture re-check failed ({} in a row): {}", n, e);
            }
            if n == MAX_FAILS {
                let mut extra = serde_json::Map::new();
                extra.insert(
                    "error".into(),
                    json!(e.chars().take(200).collect::<String>()),
                );
                crate::audit_extra("server", "posture_unverified", None, extra);
            }
            if n >= MAX_FAILS && BLOCK.load(AO::SeqCst) != BLOCK_GAINED {
                set_block(BLOCK_UNVERIFIED, &[]);
            }
            Err(e)
        }
    }
}

fn check_one(w: &mut Watched) -> Result<(), String> {
    if w.client.is_none() {
        w.client = Some(crate::connect_dedicated(w.db.as_deref())?);
    }
    let client = w.client.as_mut().expect("just connected");
    let res = crate::reset_session(client)
        .and_then(|_| evaluate_with(&mut |sql| crate::query_catalog_on(client, sql, &[])));
    let facts = match res {
        Ok(f) => f,
        Err(e) => {
            let lost = client.is_closed();
            if lost {
                w.client = None;
                return Err(format!("{}: {}", crate::UNREACHABLE_PREFIX, e));
            }
            return Err(e);
        }
    };
    let now = facts.findings();
    if w.baseline.is_none() {
        // On a network listener the gate already looked: that is the state serving began in.
        let gate = FACTS.read().ok().and_then(|f| f.clone());
        let base = match (&w.db, gate) {
            (None, Some(g)) => g.findings(),
            _ => now.clone(),
        };
        if !base.is_empty() {
            let then = if REPORT_ONLY.load(AO::SeqCst) {
                "Anything beyond it is reported, not refused (MCP_ALLOW_EXCESSIVE_ROLE is set)."
            } else {
                "Anything beyond it is refused."
            };
            eprintln!(
                "Posture re-check: baseline for the role {} already includes: {}. {}",
                facts.user,
                summarise(&base.values().cloned().collect::<Vec<_>>()),
                then
            );
        }
        w.baseline = Some(base);
    }
    let base = w.baseline.as_ref().expect("set above");
    w.gained = new_findings(base, &now)
        .into_iter()
        .map(|g| format!("the role {} {}", facts.user, g))
        .collect();
    Ok(())
}

/// Findings in `now` that are not in `base`, described; many new writable relations become one line.
fn new_findings(base: &BTreeMap<String, String>, now: &BTreeMap<String, String>) -> Vec<String> {
    let fresh: Vec<String> = now
        .iter()
        .filter(|(k, _)| !base.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let (writes, other): (Vec<String>, Vec<String>) = fresh
        .into_iter()
        .partition(|v| v.starts_with(WRITE_FINDING));
    let mut out = other;
    if !writes.is_empty() {
        let names: Vec<&str> = writes
            .iter()
            .take(3)
            .map(|w| w.trim_start_matches(WRITE_FINDING))
            .collect();
        out.push(format!(
            "can now write to {} more relation(s), e.g. {}",
            writes.len(),
            names.join(", ")
        ));
    }
    out
}

fn summarise(v: &[String]) -> String {
    let (writes, other): (Vec<&String>, Vec<&String>) =
        v.iter().partition(|x| x.starts_with(WRITE_FINDING));
    let mut parts: Vec<String> = other.into_iter().cloned().collect();
    if !writes.is_empty() {
        parts.push(format!("write access to {} relation(s)", writes.len()));
    }
    parts.join("; ")
}

/// Records a transition, once: on stderr and in the audit chain.
fn set_block(to: u8, gained: &[String]) {
    let was = BLOCK.swap(to, AO::SeqCst);
    if was == to {
        return;
    }
    let report_only = REPORT_ONLY.load(AO::SeqCst);
    match to {
        BLOCK_GAINED => {
            eprintln!(
                "POSTURE CHANGED — {}. {}",
                gained.join("; "),
                if report_only {
                    "MCP_ALLOW_EXCESSIVE_ROLE=i-accept-the-risk is set, so serving continues."
                } else {
                    "Data requests are refused and /ready answers 503 until it is revoked."
                }
            );
            let mut extra = serde_json::Map::new();
            extra.insert("gained".into(), json!(gained));
            crate::audit_extra("server", "posture_changed", None, extra);
        }
        BLOCK_UNVERIFIED => {
            eprintln!(
                "POSTURE UNVERIFIED — the re-check failed {} times in a row. {}",
                MAX_FAILS,
                if report_only {
                    "MCP_ALLOW_EXCESSIVE_ROLE=i-accept-the-risk is set, so serving continues."
                } else {
                    "Data requests are refused and /ready answers 503 until a check succeeds."
                }
            );
        }
        _ if was == BLOCK_GAINED => {
            eprintln!(
                "Posture re-check: the role is back to its start-up privileges; serving resumes."
            );
            crate::audit_extra("server", "posture_restored", None, serde_json::Map::new());
        }
        _ => {}
    }
}

/// Prefix of the finding for one writable relation; the rest is its name.
const WRITE_FINDING: &str = "can write to ";

/// `Err` while the start-up check has not completed on an exposed listener.
pub(crate) fn serving_blocked() -> Option<&'static str> {
    if let Some(m) = recheck_block() {
        Some(m)
    } else if *PENDING.read().unwrap() {
        Some("the server has not yet been able to check what the database role is allowed to do, and does not serve queries until it has")
    } else if crate::startup::redaction_unverified() {
        Some("MCP_REDACT_REQUIRE_REVOKE=1 and the database has not yet been checked for redacted columns the role can still read, so no queries are served until it has")
    } else if crate::startup::redaction_exposed() {
        Some("MCP_REDACT_REQUIRE_REVOKE=1 and the last re-check found (or could not rule out) that the role can read a redacted column, or a generated column or view computed from one (see the server log for the REVOKE), so no queries are served")
    } else {
        None
    }
}

/// [`serving_blocked`] for one JSON-RPC method. Only methods that reach data wait for the checks;
/// the handshake and the calls that describe the server do not, so a client that connects while the
/// checks run (an stdio client always does) still gets through `initialize`. The list is of what
/// may pass, so a method added later waits by default.
pub(crate) fn serving_blocked_for(method: Option<&str>) -> Option<&'static str> {
    if method_reaches_data(method) {
        serving_blocked()
    } else {
        None
    }
}

/// Whether a method can return anything read from the database. The handshake and the calls that
/// describe the server cannot; everything else, including methods added later, is assumed to.
pub(crate) fn method_reaches_data(method: Option<&str>) -> bool {
    match method {
        Some("initialize" | "ping" | "tools/list" | "prompts/list" | "server/discover") => false,
        Some(m) if m.starts_with("notifications/") => false,
        _ => true,
    }
}

/// How bad a finding is. The grade is the worst one present — never an average, because averaging
/// lets nine good answers hide one fatal one, and a report that does that teaches operators to skim.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Severity {
    Ok,
    Note,
    Warn,
    Critical,
}

impl Severity {
    fn grade(self) -> &'static str {
        match self {
            Severity::Ok => "A",
            Severity::Note => "B",
            Severity::Warn => "C",
            Severity::Critical => "F",
        }
    }
}

pub(crate) struct Finding {
    pub(crate) id: &'static str,
    pub(crate) severity: Severity,
    pub(crate) fact: String,
    /// What to run. A finding without one is a complaint.
    pub(crate) fix: Option<String>,
}

fn env_set(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| !v.trim().is_empty())
}

/// Whether the connection to PostgreSQL is actually encrypted — asked of the server, not inferred
/// from our own configuration. `pg_stat_ssl` shows a role its own backend, so this works unprivileged.
fn tls_fact(db: Option<&str>) -> Option<bool> {
    let v = query_catalog(
        "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
        &[],
        db,
    )
    .ok()?;
    v.get("rows")?.as_array()?.first()?.get("ssl")?.as_bool()
}

/// The whole posture: what the role may do, how the transport is exposed, and what to do about it.
pub(crate) fn report(db: Option<&str>) -> Value {
    let mut findings: Vec<Finding> = Vec::new();
    let addr = crate::listen_addr();
    let exposed = !is_loopback(&addr);

    let facts = evaluate(db).ok();
    match &facts {
        Some(f) => {
            for problem in f.excessive() {
                findings.push(Finding {
                    id: "role.excessive",
                    severity: Severity::Critical,
                    fact: format!("the role {} {}", f.user, problem),
                    fix: Some("postgres-mcp-hardened --print-setup-sql > setup.sql".into()),
                });
            }
            if f.excessive().is_empty() {
                findings.push(Finding {
                    id: "role.reader",
                    severity: Severity::Ok,
                    fact: format!(
                        "the role {} cannot write to any of the {} tables examined",
                        f.user, f.scanned
                    ),
                    fix: None,
                });
            }
            if f.sampled {
                findings.push(Finding {
                    id: "role.sampled",
                    severity: Severity::Note,
                    fact: format!(
                        "the write check stopped after {} relations with grants; there are more",
                        WRITE_SCAN_BOUND
                    ),
                    fix: None,
                });
            }
            for n in state_change_notes(f) {
                findings.push(n);
            }
        }
        None => findings.push(Finding {
            id: "role.unknown",
            severity: Severity::Warn,
            fact: "the database has not answered, so what the role may do is unknown".into(),
            fix: None,
        }),
    }

    // The platform's own authentication counts, as it does in `enforce_start_policy` (and in the
    // `authentication` field of this very report). Without it every Apify run graded F and wrote
    // "critical: transport.anonymous" into the audit chain, a permanent false alarm.
    let authed =
        env_set("MCP_BEARER_TOKEN") || env_set("JWT_PUBKEY_PEM") || platform_authenticates();
    if exposed && !authed {
        findings.push(Finding {
            id: "transport.anonymous",
            severity: Severity::Critical,
            fact: format!(
                "{} is reachable from the network and requires no authentication",
                addr
            ),
            fix: Some("set MCP_BEARER_TOKEN, or JWT_PUBKEY_PEM with JWT_AUD and JWT_ISS".into()),
        });
    }
    // Authentication that a client cannot discover is authentication the operator will end up
    // explaining by hand. RFC 9728 says the 401 points at the metadata document; we refuse to build
    // that pointer from the request's own Host header, because then the answer to "where do I
    // authenticate" would be chosen by whoever asked. So it needs configuring — and when it is
    // missing, that has to be visible somewhere other than a packet capture.
    if authed && !env_set("MCP_PUBLIC_URL") {
        findings.push(Finding {
            id: "auth.undiscoverable",
            // On a loopback listener this is usually a client with a hardcoded token, so it is a
            // note. Exposed, it is a warning: the people who will hit it are the ones who cannot
            // ask you how to log in.
            severity: if exposed {
                Severity::Warn
            } else {
                Severity::Note
            },
            fact: "authentication is required, but a 401 cannot tell a client where to authenticate: \
                   MCP_PUBLIC_URL is unset, so the WWW-Authenticate header degrades to a bare \"Bearer\""
                .into(),
            fix: Some("set MCP_PUBLIC_URL to the address clients reach this server on".into()),
        });
    }
    if !env_set("MCP_AUDIT_LOG") {
        findings.push(Finding {
            id: "audit.stderr_only",
            severity: Severity::Note,
            fact: "the audit goes to stderr only, so it does not survive the process".into(),
            fix: Some("set MCP_AUDIT_LOG to a file".into()),
        });
    } else if crate::audit_log::audit_key().is_none() {
        findings.push(Finding {
            id: "audit.unkeyed",
            severity: Severity::Note,
            fact: "the audit chain is hashed but not keyed: anyone who can write the file can \
                   recompute it and the result still verifies"
                .into(),
            fix: Some("set MCP_AUDIT_HMAC_KEY_FILE, with the key held off this host".into()),
        });
    }
    if env_set("MCP_AUDIT_LOG") && crate::audit_log::audit_fail_open() {
        findings.push(Finding {
            id: "audit.fail_open",
            severity: Severity::Note,
            fact: "MCP_AUDIT_FAIL_OPEN=1: when the audit log cannot be written, results are still \
                   returned and their records exist only on stderr"
                .into(),
            fix: Some("unset MCP_AUDIT_FAIL_OPEN to refuse requests instead".into()),
        });
    }
    if validate::redaction_configured() {
        findings.push(Finding {
            id: "redaction.depth_only",
            severity: Severity::Note,
            fact: "column redaction is configured; it is defence in depth, not a boundary — the \
                   startup check reports where the role can still read those columns"
                .into(),
            fix: Some("postgres-mcp-hardened --print-setup-sql --redact <columns>".into()),
        });
    }
    match tls_fact(db) {
        Some(true) => findings.push(Finding {
            id: "tls.on",
            severity: Severity::Ok,
            fact: "the connection to PostgreSQL is encrypted (measured, not assumed)".into(),
            fix: None,
        }),
        Some(false) if url_for(db).as_deref().is_some_and(db_is_local) => findings.push(Finding {
            id: "tls.local",
            severity: Severity::Ok,
            fact: "the connection to PostgreSQL is not encrypted, and does not need to be: the \
                   database is on this machine, so there is no wire for anyone to listen on"
                .into(),
            fix: None,
        }),
        Some(false) => findings.push(Finding {
            id: "tls.off",
            severity: if exposed {
                Severity::Warn
            } else {
                Severity::Note
            },
            fact: "the connection to PostgreSQL is NOT encrypted".into(),
            fix: Some("add ?sslmode=verify-full to the connection string".into()),
        }),
        None => {}
    }

    let worst = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Ok);
    let items: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut o = serde_json::Map::new();
            o.insert("id".into(), json!(f.id));
            o.insert(
                "severity".into(),
                json!(format!("{:?}", f.severity).to_lowercase()),
            );
            o.insert("fact".into(), json!(f.fact));
            if let Some(fix) = &f.fix {
                o.insert("fix".into(), json!(fix));
            }
            Value::Object(o)
        })
        .collect();

    json!({
        "grade": worst.grade(),
        "listening": addr,
        "exposedToNetwork": exposed,
        // "none" would be a lie behind Apify Standby, where the platform checks the caller's token
        // before we see the request — and "shared token" would be a different lie, since we hold no
        // secret. Naming the authenticator is the only honest answer, and it is the one a client
        // reading this needs: it says whose credential to present.
        "authentication": if env_set("JWT_PUBKEY_PEM") { "oauth" }
                          else if env_set("MCP_BEARER_TOKEN") { "shared token" }
                          else if platform_authenticates() { "apify-platform" }
                          else { "none" },
        "findings": items,
        "note": "The grade is the worst finding, not an average. A is: a role that cannot write, \
                 authentication where it is exposed, a keyed audit, and an encrypted connection."
    })
}

/// Privileges that change state without being a table write: the read-only transaction and the
/// validator stop each of them, so they are notes, not reasons to refuse.
fn state_change_notes(f: &RoleFacts) -> Vec<Finding> {
    let mut out = Vec::new();
    if f.sequence_usage > 0 {
        out.push(Finding {
            id: "role.sequence_usage",
            severity: Severity::Note,
            fact: format!(
                "the role {} holds USAGE on {} sequence(s), which lets nextval() advance them",
                f.user, f.sequence_usage
            ),
            fix: Some(
                "REVOKE USAGE ON ALL SEQUENCES IN SCHEMA <schema> FROM <role>; GRANT SELECT on them \
                 instead if reading currval is needed"
                    .into(),
            ),
        });
    }
    if !f.create_schemas.is_empty() {
        out.push(Finding {
            id: "role.schema_create",
            severity: Severity::Note,
            fact: format!(
                "the role {} may create objects in schema(s) {} (on PostgreSQL 14 and older PUBLIC \
                 holds CREATE on public by default)",
                f.user,
                f.create_schemas.join(", ")
            ),
            fix: Some("REVOKE CREATE ON SCHEMA <schema> FROM PUBLIC, <role>".into()),
        });
    }
    if f.create_in_database {
        out.push(Finding {
            id: "role.database_create",
            severity: Severity::Note,
            fact: format!("the role {} may create schemas in this database", f.user),
            fix: Some("REVOKE CREATE ON DATABASE <db> FROM PUBLIC, <role>".into()),
        });
    }
    out
}

/// The MCP tool. Wrapped as untrusted output like everything else: it carries table names that came
/// from the database, and a name is content.
pub(crate) fn handle_security_posture(args: &Value) -> Value {
    let db = args.get("database").and_then(|v| v.as_str());
    let v = report(db);
    crate::audit("security_posture", "allowed", None);
    crate::wrap_untrusted(&v, "security_posture")
}

/// Two or three sentences for `initialize`, because in stdio nobody sees stderr and the agent is the
/// only messenger the operator has.
pub(crate) fn instructions() -> String {
    // `initialize` is answered without a token when OAuth is configured — that is what the protocol
    // asks for. So when the server requires authentication, this says only that a report exists:
    // otherwise anyone who can reach the port learns the role name, the grade and which tables are
    // writable, which is a map of the weaknesses drawn for the person least entitled to it.
    let authed = env_set("MCP_BEARER_TOKEN") || env_set("JWT_PUBKEY_PEM");
    if authed {
        return "This server publishes a security posture report: call the security_posture tool \
                (it needs the same credentials as any other call) for what this deployment is able \
                to do to the database, and the commands that narrow it."
            .into();
    }
    let v = report(None);
    let grade = v.get("grade").and_then(|g| g.as_str()).unwrap_or("?");
    let worst: Vec<String> = v
        .get("findings")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter(|f| {
                    matches!(
                        f.get("severity").and_then(|s| s.as_str()),
                        Some("critical") | Some("warn")
                    )
                })
                .filter_map(|f| f.get("fact").and_then(|x| x.as_str()).map(String::from))
                .take(2)
                .collect()
        })
        .unwrap_or_default();
    let mut s = format!("Security posture of this deployment: {}.", grade);
    if !worst.is_empty() {
        s.push(' ');
        s.push_str(&worst.join("; "));
        s.push('.');
    }
    s.push_str(" Call the security_posture tool for the detail and the commands that fix it.");
    s.chars().take(600).collect()
}

/// Records the posture in the audit chain, right after the configuration record.
pub(crate) fn audit_posture() {
    let v = report(None);
    let mut extra = serde_json::Map::new();
    for k in ["grade", "authentication", "exposedToNetwork"] {
        if let Some(x) = v.get(k) {
            extra.insert(k.to_string(), x.clone());
        }
    }
    let worst: Vec<&str> = v
        .get("findings")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter(|f| f.get("severity").and_then(|s| s.as_str()) == Some("critical"))
                .filter_map(|f| f.get("id").and_then(|x| x.as_str()))
                .collect()
        })
        .unwrap_or_default();
    // Deduplicated: thirteen repetitions of role.excessive say no more than one, and a log entry
    // that scrolls is a log entry nobody reads.
    let mut uniq: Vec<&str> = worst;
    uniq.sort_unstable();
    uniq.dedup();
    extra.insert("critical".into(), json!(uniq));
    crate::audit_extra("server", "posture", None, extra);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_methods_that_reach_data_wait_for_the_start_up_checks() {
        for m in [
            "initialize",
            "ping",
            "tools/list",
            "notifications/initialized",
            "server/discover",
        ] {
            assert_eq!(serving_blocked_for(Some(m)), None, "{m}");
        }
        // with nothing pending, nothing is blocked either way
        for m in [
            "tools/call",
            "resources/read",
            "resources/list",
            "resources/templates/list",
        ] {
            assert_eq!(serving_blocked_for(Some(m)), serving_blocked(), "{m}");
        }
        *PENDING.write().unwrap() = true;
        for m in [
            Some("tools/call"),
            Some("resources/read"),
            Some("resources/list"),
            Some("resources/templates/list"),
            Some("x/unknown"),
            None,
        ] {
            assert!(serving_blocked_for(m).is_some(), "{m:?}");
        }
        assert_eq!(serving_blocked_for(Some("initialize")), None);
        *PENDING.write().unwrap() = false;
    }

    #[test]
    fn loopback_is_recognised_in_every_spelling() {
        for a in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "127.9.9.9:1",
        ] {
            assert!(is_loopback(a), "{a} should count as loopback");
        }
        for a in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:8080",
            "example.com:80",
        ] {
            assert!(!is_loopback(a), "{a} should not count as loopback");
        }
    }

    /// Each of these alone justifies refusing a network listener, and the message has to name which.
    #[test]
    fn every_excess_is_reported_separately() {
        let f = RoleFacts {
            user: "app".into(),
            superuser: true,
            bypass_rls: true,
            writable: 3,
            scanned: 10,
            writable_examples: vec!["public.orders".into()],
            dangerous_roles: vec!["pg_write_all_data".into()],
            ..Default::default()
        };
        let p = f.excessive();
        assert_eq!(p.len(), 4, "four separate reasons: {p:?}");
        assert!(p.iter().any(|s| s.contains("superuser")));
        assert!(p.iter().any(|s| s.contains("BYPASSRLS")));
        assert!(p.iter().any(|s| s.contains("pg_write_all_data")));
        assert!(p.iter().any(|s| s.contains("public.orders")));
    }

    /// A bounded scan may not be reported as a clean result.
    ///
    /// The write query has no `ORDER BY`, so the relations it reaches are an arbitrary subset of a
    /// large schema. Finding no writable table among them says nothing about the ones it never
    /// looked at, and a network listener may only be opened on what was actually verified.
    #[test]
    fn a_truncated_scan_is_not_a_clean_bill_of_health() {
        let truncated = RoleFacts {
            user: "app".into(),
            writable: 0,
            scanned: 5000,
            sampled: true,
            ..Default::default()
        };
        let p = truncated.excessive();
        assert_eq!(p.len(), 1, "niezmierzone musi byc nazwane: {p:?}");
        assert!(p[0].contains("did not verify"), "{p:?}");

        // A complete scan with no writable tables is still clean. Without this half the check would
        // block every honest deployment, and a check that blocks everything gets switched off.
        let complete = RoleFacts {
            user: "app".into(),
            writable: 0,
            scanned: 120,
            sampled: false,
            ..Default::default()
        };
        assert!(complete.excessive().is_empty());
    }

    /// Custom roles carry attributes too, and membership in one is a single `SET ROLE` away from
    /// holding them. Naming only the built-in roles would answer a narrower question than the one
    /// that matters: what this login can end up being able to do.
    #[test]
    fn membership_query_asks_about_custom_roles_too() {
        let q = super::MEMBERSHIPS_FOR_TEST;
        for attr in [
            "rolsuper",
            "rolbypassrls",
            "rolcreatedb",
            "rolcreaterole",
            "rolreplication",
        ] {
            assert!(q.contains(attr), "zapytanie nie pyta o {attr}: {q}");
        }
        assert!(
            q.contains("pg_write_all_data"),
            "wbudowane role nadal objete"
        );
        assert!(
            q.contains("rolname <> current_user"),
            "wlasna rola uzytkownika liczona osobno"
        );
    }

    #[test]
    fn a_plain_reader_has_nothing_to_report() {
        let f = RoleFacts {
            user: "reader".into(),
            scanned: 42,
            ..Default::default()
        };
        assert!(f.excessive().is_empty());
    }

    #[test]
    fn the_recheck_runs_every_minute_unless_told_otherwise() {
        use std::time::Duration;
        assert_eq!(recheck_interval_from(None), Some(Duration::from_secs(60)));
        assert_eq!(
            recheck_interval_from(Some("5")),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            recheck_interval_from(Some(" 0 ")),
            None,
            "0 switches it off"
        );
    }

    /// 0.1.14 review, item 8: privileges that change state without a table write are reported.
    #[test]
    fn sequence_usage_and_schema_create_are_notes_not_refusals() {
        let f = facts(|r| {
            r.sequence_usage = 2;
            r.create_schemas = vec!["public".into()];
        });
        let ids: Vec<&str> = state_change_notes(&f).iter().map(|n| n.id).collect();
        assert_eq!(ids, ["role.sequence_usage", "role.schema_create"]);
        assert!(state_change_notes(&f)
            .iter()
            .all(|n| n.severity == Severity::Note));
        assert!(f.excessive().is_empty(), "notes must not refuse a listener");
        assert!(state_change_notes(&facts(|_| {})).is_empty());
    }

    fn facts(f: impl FnOnce(&mut RoleFacts)) -> RoleFacts {
        let mut r = RoleFacts {
            user: "ro".into(),
            ..Default::default()
        };
        f(&mut r);
        r
    }

    /// B4: `GRANT INSERT` after start-up went unnoticed until a restart. Any finding that was not
    /// in the baseline is new; a REVOKE removes it again.
    #[test]
    fn a_reader_that_gains_a_write_privilege_has_a_new_finding() {
        let base = facts(|_| {}).findings();
        let granted = facts(|r| r.writable_set = vec![(16401, "public.staff".into())]).findings();
        let new = new_findings(&base, &granted);
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].contains("public.staff"), "{new:?}");
        assert!(
            new_findings(&base, &base).is_empty(),
            "a REVOKE must clear it"
        );
    }

    /// 0.1.14 review: a role already more than a reader at start-up (stdio, loopback) was never
    /// refused again, even after `ALTER ROLE .. SUPERUSER`. It may not become MORE than it was.
    #[test]
    fn a_role_that_was_already_excessive_is_still_refused_when_it_gains_more() {
        let base = facts(|r| r.dangerous_roles = vec!["pg_read_all_data".into()]).findings();
        let same = facts(|r| r.dangerous_roles = vec!["pg_read_all_data".into()]).findings();
        assert!(new_findings(&base, &same).is_empty());
        for gained in [
            facts(|r| {
                r.dangerous_roles = vec!["pg_read_all_data".into()];
                r.superuser = true;
            }),
            facts(|r| {
                r.dangerous_roles = vec!["pg_read_all_data".into()];
                r.create_role = true;
            }),
            facts(|r| {
                r.dangerous_roles = vec!["pg_read_all_data".into(), "pg_write_all_data".into()];
            }),
        ] {
            assert!(
                !new_findings(&base, &gained.findings()).is_empty(),
                "{gained:?}"
            );
        }
    }

    /// A superuser writes everything already; a table created later is not a new privilege.
    #[test]
    fn a_new_table_is_not_a_new_privilege_for_a_role_that_writes_everything() {
        let base = facts(|r| {
            r.superuser = true;
            r.writable_set = vec![(1, "public.a".into())];
        })
        .findings();
        let later = facts(|r| {
            r.superuser = true;
            r.writable_set = vec![(1, "public.a".into()), (2, "public.b".into())];
        })
        .findings();
        assert!(new_findings(&base, &later).is_empty());
    }

    /// Exactly the bound is a complete scan; only more than it is a sample. B5: a clean role on a
    /// schema of exactly 5000 tables was refused a network listener, because the old bound was 5000
    /// and the test was `>=`.
    #[test]
    fn a_schema_of_exactly_the_bound_is_not_sampled() {
        assert!(!is_sampled(WRITE_SCAN_BOUND));
        assert!(is_sampled(WRITE_SCAN_BOUND + 1));
        assert!(!is_sampled(5000));
        let sql = writable_sql();
        assert!(
            sql.contains(&format!("LIMIT {}", WRITE_SCAN_BOUND + 1)),
            "{sql}"
        );
        // Only relations with grants or a reachable owner are examined; the rest cannot be written.
        assert!(sql.contains("relacl IS NOT NULL"), "{sql}");
        assert!(sql.contains("attacl IS NOT NULL"), "{sql}");
    }

    /// The message an operator reads when the scan was cut: one sentence, no run of spaces left by
    /// a line continuation (B5 found "this schema                  has more").
    #[test]
    fn the_sampled_message_reads_as_one_sentence() {
        let f = RoleFacts {
            user: "app".into(),
            scanned: WRITE_SCAN_BOUND,
            sampled: true,
            ..Default::default()
        };
        let p = f.excessive();
        assert_eq!(p.len(), 1);
        assert!(!p[0].contains("  "), "stray whitespace: {p:?}");
    }
}

#[cfg(test)]
mod locality_tests {
    use crate::db_is_local;

    /// The predicate that decides whether an unencrypted connection is a finding at all.
    ///
    /// It exists because two parts of the server were answering the same question with different
    /// code: startup refused plaintext only to a database elsewhere, while the posture grader
    /// reported plaintext to localhost as a gap — which capped a correctly configured local setup
    /// at B forever and offered `sslmode=verify-full` as the fix, advice that breaks a local
    /// PostgreSQL with no certificate. Now there is one predicate, and this is the test that keeps
    /// its edges where both callers expect them.
    #[test]
    fn a_database_on_this_machine_is_local() {
        for u in [
            "postgres://u:p@localhost:5432/db",
            "postgres://u:p@127.0.0.1:5432/db",
            "postgres://u:p@[::1]:5432/db",
            "postgres://u:p@127.0.0.1/db?sslmode=disable",
        ] {
            assert!(db_is_local(u), "should be local: {}", u);
        }
    }

    #[test]
    fn a_database_anywhere_else_is_not() {
        for u in [
            "postgres://u:p@db.example.com:5432/db",
            "postgres://u:p@10.0.0.5:5432/db",
            "postgres://u:p@my-rds.eu-central-1.rds.amazonaws.com/db",
            // The host is what matters, not a database or user that happens to be named localhost.
            "postgres://localhost:p@db.example.com/localhost",
        ] {
            assert!(!db_is_local(u), "should not be local: {}", u);
        }
    }
}
