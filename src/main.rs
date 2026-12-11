//! # postgres-mcp-hardened
//!
//! A secure, read-only PostgreSQL MCP (Model Context Protocol) server — a hardened
//! alternative to the deprecated `@modelcontextprotocol/server-postgres`.
//!
//! Read-only is enforced twice (AST validation via `sqlparser` + `default_transaction_read_only`),
//! with statement timeouts, an `EXPLAIN` cost guard, prompt-injection-aware output, structured
//! non-leaking errors, optional OAuth 2.1, and a tamper-evident audit log. Streamable HTTP + stdio.
//!
//! See the README for configuration and the security model.

use serde_json::{json, Value};
mod audit_log;
mod auth;
mod cli;
mod conn_limit;
mod db;
mod fuzz;
mod http;
mod tools;

// Everything the modules share lives behind one crate-root prelude, so each module needs a single
// `use crate::*;` rather than a shifting list of paths.
pub(crate) use audit_log::*;
pub(crate) use db::*;
pub(crate) use http::*;
pub(crate) use tools::*;

// Third-party names the modules share, re-exported deliberately rather than reachable by accident
// because this file happens to be the crate root. A prelude, stated out loud.
pub(crate) use axum::http::header::CONTENT_TYPE;
pub(crate) use once_cell::sync::Lazy;
pub(crate) use postgres::Row;
pub(crate) use r2d2::Pool;
pub(crate) use r2d2_postgres::PostgresConnectionManager;
mod pipeline;
mod posture;
mod protocol;
mod ratelimit;
mod setup_sql;
mod surface;
mod validate;

use axum::routing::get;
use axum::{
    extract::{ConnectInfo, Json, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

// --- Session state (simple, in memory) ---
#[derive(Clone, Default)]
pub(crate) struct AppState {
    /// value = (last use in seconds since process start, revision negotiated at `initialize`).
    /// The map MUST have a cap and a TTL: `initialize` is unauthenticated by design, so without
    /// one anybody could inflate it without bound — the very defence already present in the rate
    /// limiter.
    ///
    /// The revision is stored because the transport specification allows the default only when the
    /// server has no other way to establish the version, and names the session negotiated at
    /// `initialize` as exactly that other way. Without it a client that omits the header would be
    /// served an older contract than the one it agreed to.
    sessions: Arc<tokio::sync::RwLock<std::collections::HashMap<String, transport::Session>>>,
}

/// How many sessions we keep, and for how long while idle.
pub(crate) const MAX_SESSIONS: usize = 10_000;
/// One client key may hold this many; its oldest is dropped for a new one (see `transport::make_room`).
pub(crate) const MAX_SESSIONS_PER_CLIENT: usize = 64;
pub(crate) const SESSION_IDLE_SECS: u64 = 3_600;

pub(crate) static PROC_START: Lazy<std::time::Instant> = Lazy::new(std::time::Instant::now);
pub(crate) fn uptime_secs() -> u64 {
    PROC_START.elapsed().as_secs()
}

// --- MAIN ENTRY POINT ---
#[tokio::main]
pub(crate) async fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Answer `--help`/`--version`, and refuse an option we do not know, BEFORE anything starts.
    //
    // Until 2026-08-07 this binary scanned for the flags it recognised and ignored everything else.
    // `--version` therefore started an HTTP listener instead of printing a version — the first
    // command most people type after installing from npm. Worse, a typo in `--stdio` silently
    // turned a local stdio server into a network listener: to an MCP client that looks like a hang,
    // and on a shared machine it is an open port nobody asked for. Accepting a setting and quietly
    // ignoring it is the failure mode this project refuses everywhere else in the code.
    if let Some(code) = cli::handle_or_refuse(&args) {
        std::process::exit(code);
    }
    // Dev/CI: run one statement through the validator and exit.
    if let Some(pos) = args.iter().position(|a| a == "--validate") {
        let sql = args.get(pos + 1).map(|s| s.as_str()).unwrap_or("");
        // The exit code says the same thing as the text. A gate that prints REJECT and exits 0 is
        // not a gate: `if server --validate "$sql"` would read a refused write as permitted.
        match validate::validate_readonly(sql) {
            Ok(()) => println!("ALLOW"),
            Err(e) => {
                println!("REJECT: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }
    // Dev/CI/auto-research: a deterministic validator fuzz — no database, no LLM.
    // `--fuzz [iterations] [seed]`; exits 1 when an invariant breaks (suitable as a CI gate).
    if let Some(pos) = args.iter().position(|a| a == "--fuzz") {
        let iters: u64 = args
            .get(pos + 1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(200_000);
        let seed: u64 = args
            .get(pos + 2)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x5EED_1234);
        let r = fuzz::run(iters, seed);
        println!(
            "fuzz: {} iterations, seed {}, slowest validation {} ms",
            r.iters, r.seed, r.slowest_ms
        );
        if r.slowest_ms > 0 {
            println!("  slowest input: {}", r.slowest_input);
        }
        if r.findings.is_empty() {
            println!("RESULT: 0 invariant violations");
            return;
        }
        println!("RESULT: {} VIOLATIONS", r.findings.len());
        for f in &r.findings {
            println!("- [{}] {}\n    {}", f.kind, f.input, f.detail);
        }
        std::process::exit(1);
    }
    // Dev: show the TEXT that would actually reach the database (canonical AST + enforced LIMIT).
    // We validate one thing and execute another — this command lets harnesses compare the two.
    // Generates the least-privilege role to connect as. Prints; never executes — see setup_sql.rs.
    if args.iter().any(|a| a == "--print-setup-sql") {
        // On the blocking pool: the PostgreSQL driver is synchronous, and blocking on a runtime
        // thread panics. Same reason as the start-up check.
        let a = args.clone();
        let rc = tokio::task::spawn_blocking(move || setup_sql::run(&a))
            .await
            .unwrap_or(2);
        std::process::exit(rc);
    }
    if let Some(pos) = args.iter().position(|a| a == "--canon") {
        let sql = args.get(pos + 1).map(|s| s.as_str()).unwrap_or("");
        match validate::enforce_limit(sql, 1000) {
            Ok(c) => println!("{}", c),
            Err(e) => {
                println!("ERR: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }
    /// Write a line of command-line output, and treat a closed pipe as the end of the job.
    ///
    /// `println!` panics when stdout goes away, which is what every other Unix tool treats as "the
    /// reader has seen enough". `--verify-audit … | head` printed a Rust panic and a non-zero status
    /// on a log long enough to race — it looked like the verification had failed when it had not.
    /// Every other write error is still real and still reported.
    fn say_with_status(line: String, status: i32) {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        match out
            .write_all(line.as_bytes())
            .and_then(|_| out.write_all(b"\n"))
            .and_then(|_| out.flush())
        {
            Ok(()) => {}
            // A closed pipe means the reader has seen enough, not that the news was good. Exiting 0
            // here would turn `--verify-audit tampered.log | head -1` into a silent pass — the one
            // case where the answer matters most.
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(status),
            Err(e) => {
                eprintln!("cannot write to stdout: {}", e);
                std::process::exit(1);
            }
        }
    }
    fn say(line: String) {
        say_with_status(line, 0);
    }

    // Audit chain verification. "Tamper-evident" without a tool to check it is a slogan, not a
    // control — the user must be able to confirm the log was not touched THEMSELVES, using the same
    // code that wrote it (rather than guessing our key ordering).
    if let Some(pos) = args.iter().position(|a| a == "--verify-audit") {
        let path = args.get(pos + 1).map(|s| s.as_str()).unwrap_or("");
        let expect = args
            .iter()
            .position(|a| a == "--expect-last")
            .and_then(|p| args.get(p + 1))
            .map(|s| s.as_str());
        match verify_audit_file(path, expect) {
            Ok((summary, _last)) => {
                // The mode comes from the entries themselves (the summary starts with it), not from
                // whether a key is configured: a key in the environment proves nothing about how
                // the file was signed.
                say(format!("OK {}", summary));
            }
            Err(e) => {
                say_with_status(format!("TAMPERED: {}", e), 1);
                std::process::exit(1);
            }
        }
        return;
    }
    // Configuration is checked BEFORE we serve anyone — see `preflight_config`.
    preflight_config();
    let stdio = args.contains(&"--stdio".to_string());
    let transport = if stdio { "stdio" } else { "http" };
    audit_startup(transport);
    // Before the listener exists: a server that would refuse to serve should never have accepted a
    // connection in the first place. On the blocking pool, because the PostgreSQL driver is
    // synchronous and blocking inside a runtime thread panics.
    {
        let addr = listen_addr();
        let t = transport.to_string();
        tokio::task::spawn_blocking(move || {
            posture::enforce_start_policy(&t, &addr);
        })
        .await
        .expect("start policy check");
    }
    // In the background, deliberately. The chain should record what the server was ALLOWED to do,
    // not only what it was configured with — but that means querying the database, and doing it
    // before the listener binds meant a database that was slow, unreachable or refusing a
    // certificate held the whole process before it could answer /health. Found by the TLS test,
    // which hung here long before it could test anything about TLS.
    std::thread::spawn(posture::audit_posture);
    spawn_redaction_verification();
    startup::spawn_extension_check();
    // After the start-up gate, so the re-check's first look is the baseline the gate accepted.
    posture::spawn_recheck();
    if stdio {
        // stdio: run the synchronous loop on a blocking task so the runtime stays free
        tokio::task::spawn_blocking(run_stdio).await.unwrap();
    } else {
        run_http().await;
    }
}

// The entry point, the configuration gate, the transports, authorisation and the tool dispatcher
// are four separate concerns and live in four files. This one keeps only what a stranger opening the
// project first should see: what starts, in what order, and what has to hold before it does.
mod authz;
mod handlers;
mod startup;
mod transport;

pub(crate) use authz::*;
pub(crate) use handlers::*;
pub(crate) use startup::*;
pub(crate) use transport::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A read-only token must not be able to run SQL. `explain_query` counts as running SQL because
    /// with `analyze` it really does — a distinction that would be easy to get wrong and invisible
    /// if it were.
    #[test]
    fn running_sql_needs_a_different_scope_from_reading_the_schema() {
        assert_eq!(required_scope("query"), "mcp:query");
        assert_eq!(required_scope("explain_query"), "mcp:query");
        for read_only in [
            "list_tables",
            "list_schemas",
            "describe_table",
            "security_posture",
            "database_health",
            "analyze_indexes",
            "top_queries",
        ] {
            assert_eq!(required_scope(read_only), "mcp:read", "{read_only}");
        }
        // A name nobody classified is an admin's problem, not a reader's.
        assert_eq!(required_scope("anything_added_later"), "mcp:admin");
    }

    /// Reads the tool list the server actually publishes, so adding a tool without deciding what it
    /// may cost fails here rather than shipping under whatever the fallback happens to be.
    #[test]
    fn every_tool_has_a_scope_decision() {
        let listed = handle_tools_list();
        let tools = listed["result"]["tools"].as_array().expect("tools array");
        assert!(!tools.is_empty(), "the tool list must not be empty");
        for t in tools {
            let name = t["name"].as_str().expect("tool name");
            assert_ne!(
                required_scope(name),
                "mcp:admin",
                "tool {name:?} has no scope decision — add it to required_scope"
            );
        }
    }

    #[test]
    fn a_reader_cannot_run_sql_and_admin_can_do_both() {
        let reader = auth::AuthContext {
            tenant: "t".into(),
            scopes: vec!["mcp:read".into()],
        };
        assert!(scope_satisfied(&reader, "mcp:read"));
        assert!(!scope_satisfied(&reader, "mcp:query"));

        let admin = auth::AuthContext {
            tenant: "t".into(),
            scopes: vec!["mcp:admin".into()],
        };
        assert!(scope_satisfied(&admin, "mcp:read"));
        assert!(scope_satisfied(&admin, "mcp:query"));

        let none = auth::AuthContext {
            tenant: "t".into(),
            scopes: vec![],
        };
        assert!(!scope_satisfied(&none, "mcp:read"));
    }

    /// Cloud connection strings (and our own documentation) use `verify-full`/`verify-ca`, which the
    /// driver does not know. Without the rewrite a new user hit "invalid connection string" on the very
    /// first step (verified against PostgreSQL with an intermediate certificate chain).
    #[test]
    fn sslmode_from_cloud_is_accepted() {
        // `h` was the host in every case here until 04.09, and `h` is a SINGLE-LABEL name — the shape
        // Docker Compose and Kubernetes use, which cannot resolve in public DNS. Once the TLS default
        // started asking "can somebody untrusted sit on this wire" instead of "is this loopback", the
        // fixture stopped standing for what the test claims to check. A test about cloud hosts has to
        // use a host that looks like the cloud.
        for (input, expect) in [
            (
                "postgres://u:p@db.example.com:5432/db?sslmode=verify-full",
                "postgres://u:p@db.example.com:5432/db?sslmode=require",
            ),
            (
                "postgres://u:p@db.example.com:5432/db?sslmode=verify-ca",
                "postgres://u:p@db.example.com:5432/db?sslmode=require",
            ),
            (
                "postgres://u:p@db.example.com:5432/db?sslmode=allow",
                "postgres://u:p@db.example.com:5432/db?sslmode=require",
            ),
            // Loopback keeps the old, harmless mapping: no wire, and a local PostgreSQL ships with
            // `ssl = off`.
            (
                "postgres://u:p@localhost:5432/db?sslmode=allow",
                "postgres://u:p@localhost:5432/db?sslmode=prefer",
            ),
            // A service name on a private network is treated like loopback for the DEFAULT, but an
            // explicit `verify-full` is still rewritten, because the driver cannot parse it either way.
            (
                "postgres://u:p@postgres:5432/db?sslmode=verify-full",
                "postgres://u:p@postgres:5432/db?sslmode=require",
            ),
            (
                "host=db.example.com user=u sslmode=verify-full",
                "host=db.example.com user=u sslmode=require",
            ),
            (
                "postgres://u:p@db.example.com/db?sslmode=require",
                "postgres://u:p@db.example.com/db?sslmode=require",
            ),
            // No `sslmode` at all used to pass through untouched, which left the driver default
            // `prefer` in force: TLS if the server offers it, plaintext if it declines, and anyone
            // on the wire can make it decline. A host out on the internet now gets `require`.
            (
                "postgres://u:p@db.example.com/db",
                "postgres://u:p@db.example.com/db?sslmode=require",
            ),
            ("postgres://u:p@localhost/db", "postgres://u:p@localhost/db"),
            (
                "host=db.example.com user=u dbname=d",
                "host=db.example.com user=u dbname=d sslmode=require",
            ),
            ("host=localhost user=u", "host=localhost user=u"),
        ] {
            assert_eq!(normalize_sslmode(input), expect, "input: {input}");
        }
        // The keyword form takes a SPACE, not `?`. Appending URL syntax to it produced a string no
        // driver can parse, which is why both dialects are asserted here.
        assert!(
            normalize_sslmode("host=db.example.com user=u dbname=d")
                .parse::<postgres::Config>()
                .is_ok(),
            "keyword form must still parse after the rewrite"
        );
        // after rewriting, the string MUST parse
        assert!(
            normalize_sslmode("postgres://u:p@db.example.com:5432/db?sslmode=verify-full")
                .parse::<postgres::Config>()
                .is_ok()
        );
    }

    /// `numeric` from the database must not lose digits on the way through JSON (avg(amount)
    /// 4.2006673312979002 came back as 4.2006673312979 — a quiet untruth in a number an agent reasons on).
    #[test]
    fn numeric_precision_survives_json_roundtrip() {
        let raw = r#"{"avg":4.2006673312979002,"big":12345678901234567890.123456789012345}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            raw,
            "utrata precyzji w round-tripie JSON"
        );
    }

    /// Truncation MUST be explicit in the response (and must not overstate returnedRows).
    #[test]
    fn truncation_is_reported() {
        let mut full = json!({"returnedRows": 3, "rows": [{"a":1},{"a":2},{"a":3}]});
        mark_truncation(&mut full, 2);
        assert_eq!(full["truncated"], json!(true));
        assert_eq!(full["returnedRows"], json!(2));
        assert_eq!(full["rows"].as_array().unwrap().len(), 2);
        assert_eq!(full["appliedLimit"], json!(2));

        let mut partial = json!({"returnedRows": 2, "rows": [{"a":1},{"a":2}]});
        mark_truncation(&mut partial, 5);
        assert_eq!(partial["truncated"], json!(false));
        assert_eq!(partial["returnedRows"], json!(2));
    }

    #[test]
    fn test_initialize_returns_server_info() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let resp = handle_request(&req);
        assert!(resp.get("result").is_some());
        let result = resp["result"].as_object().unwrap();
        // A client that names no revision gets the newest we implement; one that names an older
        // revision we support gets that one back, unchanged.
        assert_eq!(result["protocolVersion"], protocol::Rev::latest().as_str());
        let older = handle_request(&json!({"jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2025-06-18"}}));
        assert_eq!(older["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(result["serverInfo"]["name"], "postgres-mcp-hardened");
        assert!(result["capabilities"]["tools"].is_object());
    }

    #[test]
    fn test_tools_call_query_rejects_insert() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "query",
                "arguments": { "sql": "INSERT INTO users (name) VALUES ('hacker')" }
            }
        });
        // The same refusal, in whichever shape the negotiated revision calls for.
        let old = protocol::set_request_rev(Some(protocol::Rev::V20250618));
        let resp = handle_request(&req);
        assert_eq!(resp["error"]["code"], -32602);
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap()
                .contains("read-only"),
            "the reason belongs in the message: {resp}"
        );
        drop(old);
        // From 2025-11-25 it reaches the model as a tool execution error, so it can try again
        // (SEP-1303) — the audit entry is written either way, by the code that refused.
        let new = protocol::set_request_rev(Some(protocol::Rev::V20251125));
        let resp = handle_request(&req);
        assert_eq!(resp["result"]["isError"], json!(true));
        assert!(resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("read-only"));
        drop(new);
    }
}
