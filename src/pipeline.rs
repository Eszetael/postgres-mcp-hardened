//! The gates every request passes, whichever transport it arrived on.
//!
//! Gates that live inside one transport protect only that transport. stdio is what Claude Desktop
//! and Claude Code actually use, so leaving it outside would make the most common way to run this
//! server the least protected one: no rate limit, no per-client concurrency cap, no share of the
//! database pool, and no identity in the audit.
//!
//! Both transports call `gate` now. They differ only in how a refusal is spelled: HTTP has status
//! codes, stdio has JSON-RPC errors.

use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

use crate::audit;
use crate::db::DB_SEM;
use crate::http::METRICS;
use crate::ratelimit::{self, SlotGuard};

/// Why a request was turned away before any work happened.
pub(crate) enum Rejection {
    RateLimit,
    InFlight,
    Busy,
}

impl Rejection {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Rejection::RateLimit => "rate limit exceeded, slow down",
            Rejection::InFlight => "too many requests in flight from this client",
            Rejection::Busy => "server busy, retry shortly",
        }
    }
    pub(crate) fn decision(&self) -> &'static str {
        match self {
            Rejection::RateLimit => "denied_rate",
            Rejection::InFlight => "denied_busy",
            Rejection::Busy => "denied_busy",
        }
    }
}

/// Held for exactly as long as the work runs.
///
/// Both guards must travel to the thread that does the work, not stay with whatever is waiting for
/// it: when they were released as soon as an HTTP client disconnected, the query kept running with
/// its slot already handed to someone else, and the pool drained.
pub(crate) struct Guards {
    pub(crate) _slot: SlotGuard,
    pub(crate) _permit: OwnedSemaphorePermit,
}

/// The three gates as separate steps, because HTTP has to authenticate between the second and the
/// third: a request with a bad token must not first take a database permit. `gate` runs them in
/// order for stdio, where there is nothing to interleave.
pub(crate) fn gate_rate(key: &str, transport: &str) -> Result<(), Rejection> {
    if ratelimit::allow_for(key, transport) {
        return Ok(());
    }
    METRICS.denied_rate.fetch_add(1, Ordering::Relaxed);
    // Refusals belong in the durable chain, not only in a counter that dies with the process.
    audit(transport, Rejection::RateLimit.decision(), None);
    Err(Rejection::RateLimit)
}

/// Once the pool is under pressure the per-client cap tightens to one, so flooding needs as many
/// identities as there are slots rather than a quarter of that.
pub(crate) fn gate_in_flight(key: &str, transport: &str) -> Result<SlotGuard, Rejection> {
    let tight = DB_SEM.available_permits() <= (crate::db::MAX_DB_CONNS as usize) / 4;
    let cap = if tight { 1 } else { ratelimit::max_in_flight() };
    match ratelimit::acquire_slot_capped(key, cap) {
        Some(g) => Ok(g),
        None => {
            audit(transport, Rejection::InFlight.decision(), None);
            Err(Rejection::InFlight)
        }
    }
}

pub(crate) fn gate_pool(transport: &str) -> Result<OwnedSemaphorePermit, Rejection> {
    match DB_SEM.clone().try_acquire_owned() {
        Ok(p) => Ok(p),
        Err(_) => {
            audit(transport, Rejection::Busy.decision(), None);
            Err(Rejection::Busy)
        }
    }
}

/// Rate, per-client concurrency, and a share of the database pool — cheapest first.
pub(crate) fn gate(key: &str, transport: &str) -> Result<Guards, Rejection> {
    gate_rate(key, transport)?;
    let slot = gate_in_flight(key, transport)?;
    let permit = gate_pool(transport)?;
    Ok(Guards {
        _slot: slot,
        _permit: permit,
    })
}

/// How long a transport waits for one request before answering with an error instead.
///
/// The statement timeout is enforced by PostgreSQL, so it only helps while PostgreSQL is running.
/// A database that is paused, frozen by its host or behind a network that silently drops packets
/// enforces nothing, and the driver waits on the socket for ever: over stdio, where requests are
/// answered one after another, that hung the whole session (B4, `docker pause`, 2026-12-09). The
/// budget is the statement timeout plus the wait for a pooled connection plus a margin, which the
/// HTTP start-up check already requires `MCP_CONN_TIMEOUT_SECS` to exceed — so over HTTP the error
/// arrives before the connection clock would close the socket. A statement timeout of 0 (off) or
/// in a unit we do not read falls back to `MCP_CONN_TIMEOUT_SECS`.
pub(crate) fn request_budget() -> Duration {
    budget_for(
        &crate::tools::statement_timeout(),
        crate::conn_limit::timeout(),
    )
}

fn budget_for(statement_timeout: &str, fallback: Duration) -> Duration {
    match crate::startup::statement_timeout_ms(statement_timeout) {
        Some(ms) if ms > 0 => {
            Duration::from_millis(ms) + crate::db::POOL_GET_TIMEOUT + BUDGET_MARGIN
        }
        _ => fallback,
    }
}

/// Room for the work around the statement: the cost-guard `EXPLAIN`, session set-up, the answer.
const BUDGET_MARGIN: Duration = Duration::from_secs(5);

/// The error a client gets when its request outlived [`request_budget`].
pub(crate) fn timeout_response(budget: Duration) -> Value {
    METRICS.errors.fetch_add(1, Ordering::Relaxed);
    json!({ "error": { "code": -32000, "message": format!(
        "no answer from the database within {} s (the statement timeout plus the wait for a \
         connection), so the request was abandoned. The database may be paused, overloaded or \
         unreachable; it may still finish the work it was given.",
        budget.as_secs()
    ) } })
}

/// Runs `work` on its own thread and waits at most `budget` for its answer; past that, the caller
/// gets [`timeout_response`] and the thread is left to finish (or not) on its own.
pub(crate) fn run_with_budget(
    budget: Duration,
    transport: &str,
    who: Waiter,
    work: impl FnOnce() -> Value + Send + 'static,
) -> Value {
    let (tx, rx) = std::sync::mpsc::channel();
    let delivery = crate::audit_log::Delivery::new();
    let d = delivery.clone();
    let tool = who.tool.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("{transport}-request"))
        .spawn(move || {
            let _req = crate::audit_log::set_request(d.clone());
            let r = work();
            if d.finish(&tool) {
                let _ = tx.send(r);
            }
        });
    if spawned.is_err() {
        return json!({ "error": { "code": -32603, "message": "internal error: cannot start a worker thread" } });
    }
    match rx.recv_timeout(budget) {
        Ok(r) => r,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            if delivery.abandon() {
                who.record_timeout(transport, &delivery);
                return timeout_response(budget);
            }
            // The worker claimed the result a moment before the budget ran out: it is on its way.
            rx.recv_timeout(budget)
                .unwrap_or_else(|_| timeout_response(budget))
        }
        // The work panicked: the thread is gone and so is its answer.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            json!({ "error": { "code": -32603, "message": "internal error" } })
        }
    }
}

/// What the waiting side knows about a request, for its `timeout` record: the same caller and
/// statement fingerprint the worker's record would have carried.
#[derive(Clone, Default)]
pub(crate) struct Waiter {
    pub(crate) caller: Option<String>,
    pub(crate) sql: Option<String>,
    pub(crate) tool: String,
}

impl Waiter {
    pub(crate) fn of(req: &Value, caller: Option<String>) -> Self {
        let params = req.get("params");
        let tool = match req.get("method").and_then(|m| m.as_str()) {
            Some("tools/call") => params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("tools/call")
                .to_string(),
            Some(m) => m.to_string(),
            None => "-".into(),
        };
        let sql = params
            .and_then(|p| p.get("arguments"))
            .and_then(|a| a.get("sql"))
            .and_then(|s| s.as_str())
            .map(String::from);
        Waiter { caller, sql, tool }
    }

    pub(crate) fn record_timeout(&self, transport: &str, d: &crate::audit_log::Delivery) {
        let _who = crate::audit_log::set_caller(self.caller.clone());
        let mut extra = serde_json::Map::new();
        extra.insert("request_id".into(), json!(d.id));
        extra.insert("transport".into(), json!(transport));
        crate::audit_extra(&self.tool, "timeout", self.sql.as_deref(), extra);
    }
}

/// Who is calling over stdio.
///
/// There is no token here — the transport is a pipe from a process on the same machine — so the
/// honest identity is the operating system's, plus whatever the client chose to call itself.
/// `caller: "-"` on every record made the audit useless for exactly the deployment people run:
/// several agents, one laptop, one log.
pub(crate) fn stdio_caller() -> String {
    if let Ok(id) = std::env::var("MCP_CLIENT_ID") {
        let id = id.trim();
        if !id.is_empty() {
            return format!("client:{}", crate::strip_invisible(id));
        }
    }
    let uid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(String::from))
        })
        .unwrap_or_else(|| "?".into());
    format!("stdio:uid={},pid={}", uid, std::process::id())
}

/// A refusal shaped as JSON-RPC, for the transport that has no status codes.
pub(crate) fn rejection_response(r: &Rejection, id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32000, "message": r.message() }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rejection_has_a_message_and_an_audit_decision() {
        for r in [Rejection::RateLimit, Rejection::InFlight, Rejection::Busy] {
            assert!(!r.message().is_empty());
            assert!(r.decision().starts_with("denied_"));
        }
    }

    #[test]
    fn the_budget_is_the_statement_timeout_plus_the_pool_wait_and_a_margin() {
        let fallback = Duration::from_secs(120);
        assert_eq!(budget_for("30s", fallback), Duration::from_secs(40));
        assert_eq!(budget_for("5s", fallback), Duration::from_secs(15));
        assert_eq!(
            budget_for("1500ms", fallback),
            Duration::from_millis(11_500)
        );
        // Off, or a unit we cannot read: the HTTP connection budget instead of no bound at all.
        assert_eq!(budget_for("0", fallback), fallback);
        assert_eq!(budget_for("30 seconds", fallback), fallback);
    }

    /// B4: over stdio a paused database hung the session for as long as it stayed paused. Work that
    /// does not answer within the budget now gets an error, and the caller is free again.
    #[test]
    fn work_that_never_answers_gets_an_error_within_the_budget() {
        let started = std::time::Instant::now();
        let r = run_with_budget(
            Duration::from_millis(200),
            "test",
            Waiter::default(),
            || {
                std::thread::sleep(Duration::from_secs(30));
                json!({ "result": "too late" })
            },
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "waited past the budget"
        );
        let msg = r["error"]["message"].as_str().unwrap_or_default();
        assert!(msg.contains("no answer from the database"), "{r}");
        // Work that answers in time is returned as it is.
        let r = run_with_budget(
            Duration::from_secs(5),
            "test",
            Waiter::default(),
            || json!({ "result": 1 }),
        );
        assert_eq!(r, json!({ "result": 1 }));
    }

    /// The label an operator reads in the log has to say which client, not merely that there was one.
    #[test]
    fn stdio_identity_is_never_a_dash() {
        std::env::remove_var("MCP_CLIENT_ID");
        let auto = stdio_caller();
        assert!(auto.starts_with("stdio:uid="), "{auto}");
        assert!(auto.contains("pid="));
        std::env::set_var("MCP_CLIENT_ID", "ada-laptop");
        assert_eq!(stdio_caller(), "client:ada-laptop");
        std::env::remove_var("MCP_CLIENT_ID");
    }
}
