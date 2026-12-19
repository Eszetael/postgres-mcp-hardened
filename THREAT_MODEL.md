# Threat model

## What this server is, and what it is not

It is a **privilege reducer and a witness**. It narrows what an AI agent can do to a database, and
it writes down what was attempted. It is not a firewall, and it is not a substitute for the database
refusing things itself.

That distinction is not modesty. Over three rounds of adversarial review, protection built on
"we will reject the bad query" was defeated four separate ways — a row cast to text, a qualified
wildcard inside a function argument, a column name assembled from `chr(112)`, a positional alias
list that renames columns without ever naming them. Each time the validator was extended; each time
a neighbouring shape got through. SQL has more ways to name a value than any filter can enumerate.

So the design changed. The controls that matter are the ones the server **cannot undo**: a privilege
the connected role does not hold. Everything else is depth, and this document says which is which.

## What we are protecting

| Asset | Why it matters |
|---|---|
| Row data | The obvious one, and the reason redaction exists at all. |
| Schema knowledge | Table and column names are reconnaissance; they are also how an agent works. |
| Database availability | A query that never ends is an outage. |
| Credentials | The connection string, the bearer token, the audit key. |
| **The audit log itself** | If it can be rewritten, everything above becomes deniable. |

## Trust boundary

```
  user ── LLM ── MCP client │ transport │ THIS SERVER │ PostgreSQL
                            └── untrusted ──┘         └── the real boundary
```

Everything left of the server is untrusted, including the model. **Especially** the model: it is the
component an attacker reaches by putting text in a row.

Everything the server returns is untrusted too, in the other direction — database content is wrapped
in a `trusted="false"` block precisely because a cell can contain instructions.

## Adversaries

**A. An agent under prompt injection — the primary one.** A row, a web page or a document tells the
model what to do next. It has legitimate credentials, unlimited patience, and perfect recall of SQL
syntax. It is not trying to break the transport; it is asking politely, in a shape nobody listed.
Everything in this project that looks paranoid exists because of this adversary.

**B. A curious legitimate user.** No malice; will still read the salary column if asked to "check
the data". Redaction and the surface allowlist address this one, and for them name-based filtering is
genuinely useful — an honest person does not go looking for `to_jsonb(t) ->> 'password'`.

**C. A network attacker on an exposed port.** Addressed by refusing to start unauthenticated on a
non-loopback address, by `Origin`/`Host` checks, and by rate and concurrency limits.

**D. An insider with a valid token.** Scope enforcement narrows what the token can do; the audit
records who did what. This is the case the identity fields exist for.

**E. Someone who can write to the host filesystem.** **Out of scope**, with one exception: if
`MCP_AUDIT_HMAC_KEY` is held off the host, they can destroy the log but cannot forge it. Everything
else on a compromised host is lost, and we do not pretend otherwise.

**F. A malicious dependency.** Addressed by `cargo audit`, `cargo deny`, a pinned toolchain and
`--locked` builds. Partially: this is a real risk we mitigate rather than eliminate.

**G. A database superuser.** **Out of scope.** If the connection role is a superuser, this server is
one bug away from irrelevant — which is why it refuses to expose one to the network at all.

## What the operator must make true

These are not recommendations. They are the assumptions the rest of this document rests on, and the
server checks each one rather than assuming it.

| Assumption | How to make it true | How you know |
|---|---|---|
| The role cannot write | `--print-setup-sql` | refuses to start on a network listener otherwise |
| Sensitive columns are unreadable | table-level `REVOKE` + column `GRANT` (generated) | startup check names every table where they are still readable |
| The transport is authenticated when exposed | `MCP_BEARER_TOKEN` or OAuth | refuses to start on a network listener otherwise |
| The audit cannot be rewritten | `MCP_AUDIT_HMAC_KEY` off the host, `--expect-last` anchor | `--verify-audit` |
| Traffic to the database is encrypted | `sslmode=verify-full` | certificate verification is always on |

## Controls, and what defeats each

| Control | Where | What defeats it |
|---|---|---|
| AST read-only validation | `validate.rs` | a construct the parser models differently than PostgreSQL executes it, or a second variant of a construct the rules were written for (`FROM LATERAL f()` is not the node `FROM f()` is, and `EXPLAIN (ANALYSE)` is not spelled `ANALYZE`). This is the class that has been defeated before. Since 0.1.11 the `TableFactor` match has no catch-all arm and a test checks every denied function at every call site |
| Hidden-character refusal | `validate.rs` | nothing known, but it is a rule about *rendering*, and rendering is a moving target: it asks the standard library's Unicode tables rather than listing characters, because two earlier attempts each missed the next character along |
| Deny-listed function families | `validate.rs` | a function that takes SQL as text and is not in a denied family (this is why `*_to_xml*` is denied wholesale). `ts_stat`, `ts_rewrite`, `crosstab*`, `connectby` and `xpath_table` are listed by name since 0.1.11. For extensions this is a list of names and will not be complete |
| `BEGIN TRANSACTION READ ONLY` + rollback | `db.rs` | functions that write outside transactional control (`pg_import_system_collations` and relatives — hence the family denial above) |
| Column redaction | `validate.rs`, `db.rs` | **name-based filtering, defeated four ways in review, and again in 0.1.11 through a `*` in a set operation, a whole row used as a value and `ORDER BY` by position. Depth, not a boundary.** The boundary is the column privilege. |
| Role privileges | PostgreSQL | a `SECURITY DEFINER` function, which runs as its owner — the one thing that defeats even this, and the reason the surface allowlist refuses functions it cannot see inside. The start-up gate and the re-check count table and column writes only: USAGE on a sequence (`nextval`) and CREATE on a schema or the database are reported as notes in the posture report (0.1.14), while EXECUTE on a `SECURITY DEFINER` function that writes and ownership of a materialized view or a large object are not checked at all. The read-only transaction and the validator stop every one of them; the gate does not |
| Surface allowlist | `surface.rs`, the query plan | anything the plan does not name: a function body is opaque to the planner, so calls outside `pg_catalog` are refused while an allowlist is active, and so are operators whose function lies outside it and code reached through a type or a view: a domain's `CHECK`, a cast function, a default operator class, a type's input and output (0.1.12). Functions of the extensions in `MCP_TRUSTED_EXTENSIONS` count as built-in. Row-level security policies are not checked: they are the table owner's control |
| Start-up gate | `posture.rs` | an operator setting `i-accept-the-risk` — recorded in the audit. Since 0.1.14 the question is asked again every `MCP_POSTURE_RECHECK_SECS` (default 60 s), on a connection of its own: any privilege beyond what the role held when serving began (a write grant, `SUPERUSER`, `CREATEROLE`, a membership) stops data requests within one interval and `/ready` answers 503 until it is revoked; a check that keeps failing or stops finishing refuses too. Inside one interval only the validator stands between a caller and the new privilege; `MCP_ALLOW_EXCESSIVE_ROLE` makes the re-check report-only |
| Cost guard and timeouts | `tools.rs`, session settings, `pipeline.rs` | a query cheap to plan and expensive to run; `statement_timeout` is the backstop. A database that stops answering without closing the connection (paused, frozen host) enforces no timeout at all, so since 0.1.14 both transports give up after the statement timeout plus 10 s and answer with an error; the abandoned worker keeps its pool slot until the database answers, so a hung database cannot collect unbounded threads |
| Rate and concurrency limits | `ratelimit.rs`, `pipeline.rs` | many source addresses; per-IP limiting does not isolate an actor, and we say so in the code. With `MCP_TRUST_PROXY=1` the key is the last `X-Forwarded-For` entry across all lines, so it is only as honest as the proxy that appends it |
| Connection bounds | `conn_limit.rs` | many addresses. One address holds at most `MCP_MAX_CONNECTIONS_PER_IP` connections and its idle ones make room for its new ones; enough addresses can still fill `MCP_MAX_CONNECTIONS`. Put a reverse proxy with its own limits in front of a public listener |
| Provenance wrapper | `tools.rs` | a client that renders `structuredContent` straight into a prompt — off by default, documented |
| Hash-chained audit | `audit_log.rs` | truncating the tail, unless an anchor is kept elsewhere. Without `MCP_AUDIT_HMAC_KEY` anyone who can write the file recomputes the chain. With it, an unsigned entry after a signed one, a log that does not start at entry 1 (by the verifier), a sidecar with no valid MAC and a missing sidecar are all reported (0.1.12); a host that holds the key defeats it. Since 0.1.14 the log is fail-closed: a request whose record cannot be written is refused and `/ready` answers 503 until a write succeeds, and a line cut short by a full disk is removed again so the chain stays valid. `MCP_AUDIT_FAIL_OPEN=1` turns that off — then a full disk means results without durable records, which is what 0.1.13 and earlier did |
| Request/header agreement | `protocol.rs` | nothing, for a gateway that authorises on `Mcp-Method`/`Mcp-Name` — but only from `2026-07-28`, where those headers exist. Earlier revisions have no such headers, so a gateway on those transports must read the body |
| Scope enforcement | `authz.rs` | a token issued with more scope than its holder needs — we check the scope, not the wisdom of whoever minted it. It now covers `resources/*` as well as `tools/call`: schema reads are data |
| Origin refusal | `http.rs` | a non-browser client, which never sends `Origin` — this defends against a page in someone's browser reaching a loopback server, not against a program |

## Residual risks, unfixed and named

- **The cost guard is the most expensive part of a request, and a caller sets the price.** Found
  2026-08-17, re-measured properly 2026-08-18 after an outside review, and the first two measurements
  were both wrong in the same direction: too small, and in the wrong process.

  **Growth is not linear in the constant. It is multiplicative in the nesting depth**, and thirteen
  more characters buy a thousand times the memory:

  | statement | plan size |
  |---|---|
  | `SELECT repeat('x',1000)` | 1.3 kB |
  | `SELECT repeat(repeat('x',1000),1000)` | 1 MB |
  | `SELECT repeat(repeat(repeat('x',1000),1000),1000)` | **1 GB** |

  That last one is **49 bytes of SQL**, and it costs the PostgreSQL backend **5.9 GB** of resident
  memory (measured) and about fourteen seconds of CPU. `MAX_SQL_LEN` is 100,000 characters, which is
  three orders of magnitude more room than the attack needs.

  **`statement_timeout` does not reliably stop it.** The cost guard sets 5 s; the statement above ran
  for 13.7 s and completed. A single large `repeat` *is* cancelled, so the interrupt check exists, but
  it is not reached during the allocation that matters.

  **The damage is to the database, not to this server.** Driven through a live server the request came
  back as a timeout error and this process peaked at 9.9 MB. The backend still paid the 5.9 GB. Every
  control this server has is downstream of a cost the database has already paid, which is an
  uncomfortable shape for a component whose purpose is to protect that database.

  It is also not one function. `repeat`, `lpad`, `rpad`, `||`, `format`, `array_fill`, `translate`,
  `replace`, `encode(decode(...))` and `::text` all fold to their full size, so this is the class
  "any IMMUTABLE function with a large result", not a list of names. Arithmetic defeats a literal
  threshold on its own: `repeat('x', 10000 * 10000)` is folded before anyone looks at the number.

  The *result* is bounded and always was: the row is omitted server-side and 300 bytes come back.
  It is the guard, not the answer, that grows.

  **Correction, 2026-08-18: most of that cost is not ours, and dropping `VERBOSE` would not remove
  it.** PostgreSQL folds the constant in `eval_const_expressions` while planning, before any plan
  text exists. Measured as `VmHWM` of the PostgreSQL backend, one session, `repeat('x', 100000000)`:

  | statement | backend peak |
  |---|---|
  | `EXPLAIN SELECT repeat('x', 10)` (baseline) | 31.8 MB |
  | `EXPLAIN SELECT repeat('x', 100000000)` — no VERBOSE | **210 MB** |
  | `EXPLAIN (VERBOSE) SELECT repeat('x', 100000000)` | 374 MB |

  So the earlier framing was wrong about where the money goes. `VERBOSE` roughly doubles it and adds
  the plan text we then parse, but a caller can spend 200 MB of the database's memory through a
  guard that has not yet decided anything, and no client-side repair reaches that. The only fix that
  would is refusing the statement before it is planned at all.

  That makes a fourth attempt worth stating, since it is the one a reader will suggest first:
  **reject an integer literal above a threshold in the expansion functions** (`repeat`, `lpad`,
  `rpad`, `generate_series`) at the AST, before `EXPLAIN`. It is the only option that also protects
  the backend. It was not taken because it is a name-based filter over a function list, which is the
  exact shape of control this project criticises three sections above, and it is trivially routed
  around by arithmetic (`repeat('x', 10000 * 10000)`) or by a value the planner folds from somewhere
  else. Cheap, partial, and honest about being partial: it may still be worth doing, and it is not
  done yet.

  **Status in 0.1.13: done, and still partial.** The validator now refuses, before anything is
  planned, a constant expression whose folded size it can estimate past the result cap, for
  `repeat`, `lpad`, `rpad`, `array_fill`, `replace` and `||`. A constant count is evaluated through
  numeric strings, scientific notation, casts, typed literals, signs, arithmetic, common numeric
  functions and a scalar `SELECT const`, and a constant count it cannot evaluate is refused. It
  remains a list of names with a size model, and an independent review of 0.1.13 built 200 MB in
  the backend on PostgreSQL 17 with forms it does not cover:

  | form | why the estimate misses it |
  |---|---|
  | `format('%200000000s', 'x')`, `format('%*s', 200000000, 'x')` | `format` is not on the list; the width lives inside a format string |
  | `regexp_replace(repeat('x', 5000), 'x', repeat('y', 5000), 'g')` | not on the list (`replace` is) |
  | `repeat(md5('x'), 7000000)`, `repeat(version(), 1000000)`, `repeat(format('%1000s', 'x'), 200000)` | the unit is a call the estimate does not know; it assumes such a call is about the size of its arguments, which `md5`, `version()` and `format` with a width are not |
  | `repeat('x', (ARRAY[200000000])[1])` | an array subscript is treated like a column reference, i.e. as a run-time value |
  | `repeat('x', (SELECT max(g) FROM generate_series(200000000, 200000000) g))` | a subquery over any relation, a set-returning function included, is treated as run time |

  Also outside it: `translate`, `overlay`, `concat_ws` with a large separator, `to_char` with a large
  pattern, and run-time growth such as `string_agg` over `generate_series` (bounded by the statement
  timeout, not by this check). The structural fix, refusing by the planner's own notion of a constant
  rather than by function name, is planned for 0.1.14; until then the memory limit below is what
  bounds it.

  **Status in 0.1.14: a fail-closed model, as defence in depth; the database limit is the
  guarantee.** The validator sizes plan-time constants against a model and refuses, before anything
  is planned, a statement whose constants it estimates past the result cap (8 MB a value, 32 MB a
  statement) or that calls a function it has no bound for over constants only (refused by name;
  `MCP_ALLOW_FUNCTIONS` accepts it). The model sizes every expression node, a list of built-ins
  with upper bounds on their results (`format` widths, `regexp_replace`, `regexp_match` groups,
  quoting of nested arrays and rows, numbers with exponents in literals and in text cast to a
  numeric type, `char(n)`, `bit(n)`, `bytea`), and calls in `FROM`. A column reference to a derived
  table, a CTE, a `VALUES` list or a `LATERAL` subquery, which PostgreSQL pulls up and folds, is
  sized through its definition where the validator can bind the name: an unqualified name that a
  stored table in the same `FROM` might also supply takes the constant definition found further
  out. A column of a set-returning function, and the recursive term of a recursive CTE, are run
  time. The N2 queries of the 0.1.13 review and the reproducers of both 0.1.14 review rounds are
  refused before they reach PostgreSQL 17.

  It is a model, and each review round so far has found shapes it did not have; a bound in it can
  be wrong, and it does not bound growth at **run time** from values that come from rows
  (`repeat(col, n)`, `string_agg` over many rows, a recursive CTE that doubles a string). Nothing on
  this side of the connection can: dropping `VERBOSE`, planning a pruned wrapper, or reading the
  width from a cheap plan were each tried and either blinded the cost guard and the surface check
  or measured nothing (`Plan Width` is 32 for any text). **What bounds memory is the database, and
  it remains required:** `statement_timeout`, `work_mem`, and a memory limit on the backend
  (`--memory` on the container, a cgroup, `MemoryMax=` under systemd). A listener without
  authentication is refused anyway, so the caller is someone you gave a token to — but a token is
  not a promise of good arithmetic.

- **A parse failure is not a control, and we relied on one without knowing.** Upgrading `sqlparser`
  from 0.49 to 0.62 showed that several writes were being refused because the old library could not
  parse them, not because any rule here rejected them. The rules have since been fixed, but the
  lesson generalises: anywhere this validator's safety depends on the parser *failing*, a better
  parser removes the protection. The fuzz harness is the only thing that finds these, and it finds
  them only for constructs someone thought to mutate.

- **A new tool is a new way round every gate the old ones pass through.** `simulate_index` planned
  the caller's query on its own connection and so never reached the cost guard, which is where the
  surface allowlist lives — it would happily plan against a table the allowlist forbids and hand back
  the table name, its columns, the filter and the planner's row estimates. The identical hole had
  been found and closed for EXPLAIN months earlier. It is fixed, and the lesson is structural: the
  controls are attached to a code path, not to the server, so anything that opens a new path has to
  be walked against the list of them deliberately.

- **A gateway that authorises on headers, on an older revision.** `Mcp-Method`/`Mcp-Name` only
  exist from `2026-07-28`. If you put an authorising proxy in front of this server on `2025-11-25`
  or `2025-06-18`, the proxy has nothing to route on but the body — and if it decides without
  parsing it, it is deciding about a request it has not seen. We refuse the mismatch where the
  headers exist; we cannot invent them where they do not.

- **Side channels, and the shape of what they actually reach.** Any predicate a caller can express
  is a one-bit oracle: `SELECT CASE WHEN (subquery) THEN 1/0 ELSE 1 END` answers yes or no by
  erroring or not, and timing answers a slower version of the same question. Unaddressed, because
  addressing it properly would mean refusing arithmetic.

  What it reaches is narrower than that sounds, and worth stating precisely rather than leaving as a
  general worry. Tested 2026-09-04 with `MCP_REDACT_COLUMNS=ssn`: every form of the oracle aimed at
  the redacted column is refused before it runs — through `WHERE`, through `EXISTS`, through
  division, and through the `JOIN … USING` route that was itself a bypass until 0.1.8. The oracle
  works only over columns the caller may already `SELECT`, where it tells them nothing they could
  not have asked for directly.

  So the residual risk is real but bounded by the same name-based rules as everything else: it is a
  way to read what you can already read, one bit at a time. It becomes a leak exactly when those
  rules have a hole — which is the argument for the role and the transaction being the boundary, not
  this.
- **`EXPLAIN` output.** A plan contains row estimates for tables the caller can see. This is
  inherent to giving anyone a planner.
- **The model downstream.** Once data reaches the model, this server has no say in where it goes.
  Redaction and the surface allowlist are the only levers, and both act before the data leaves.
- **Reconnaissance without an allowlist.** With no surface allowlist configured, `query` reaches
  everything the role can see, including `pg_catalog`.
- **Expensive but legitimate queries.** The cost guard uses estimates; a bad estimate is exactly
  when it fails, and bad estimates are common on databases nobody has analysed.
- **Valid read-only SQL that the parser does not accept is refused.** Found by the 0.1.16 compatibility
  run; none of these is a security gap, and each has a rewrite the validator allows (checked with
  `--validate`):
  - `(expr).*`, the expansion of a composite value, for example `SELECT (each(attrs)).* FROM t`,
    `SELECT (jsonb_each(meta)).* FROM customers`, `SELECT (ST_Dump(g)).* FROM t`. Write the set-returning
    function in `FROM`: `SELECT e.key, e.value FROM t, LATERAL each(t.attrs) AS e`,
    `SELECT k.key, k.value FROM customers c CROSS JOIN LATERAL jsonb_each(c.meta) AS k`,
    `SELECT d.path, d.geom FROM t, LATERAL ST_Dump(t.g) AS d`. Naming the fields,
    `SELECT (r).a, (r).b FROM ...`, is accepted.
  - `TABLE t`. Write `SELECT * FROM t` (`TABLE t LIMIT 2` becomes `SELECT * FROM t LIMIT 2`).
  - The `SEARCH` and `CYCLE` clauses of a recursive CTE (PostgreSQL 14 and later). Carry the depth or
    the path in a column of the CTE and order by it:
    `WITH RECURSIVE t(n, depth) AS (VALUES (1, 0) UNION ALL SELECT n+1, depth+1 FROM t WHERE n < 10) SELECT n FROM t ORDER BY depth`,
    or `path || (n+1)` with `NOT (n+1) = ANY(path)` in the recursive term in place of `CYCLE`.
- **Functions called with only constant arguments are refused, built-ins included.** The rule is not
  limited to user-defined and extension functions: a built-in that is not on the validator's size list
  is refused the same way, for example `txid_current_snapshot()`, `json_value('..')` and
  `array_sort(ARRAY[..])` (also `JSON_ARRAY(..)`, `show_chunks`, `approximate_row_count`,
  `postgis_version()`, `hstore(..)`). The message names the function and says to apply it to a column
  or to set `MCP_ALLOW_FUNCTIONS=<name>`; with the name listed the call is allowed.
- **Functions are refused under an allowlist.** Not narrowed — refused, unless named in
  `MCP_ALLOW_FUNCTIONS`. A function body does not appear in a query plan, so there is nothing to
  check; a review used one to read a table the role had been explicitly denied. This is a real cost
  of turning the allowlist on, and it is the honest price of the guarantee.
- **Views need their base tables allowed too.** The plan names base tables, not the view, so allowing
  only the view refuses the query. Allow both — and let the database privileges keep the base table
  unreachable directly, which is the boundary anyway. Verified by running it, after this document
  claimed the opposite.

## What would change our mind

Every claim here is meant to be falsifiable, and the corpus in `tests/adversarial/` exists so that
falsifying one is a pull request rather than an argument. If you can make this server return a value
from a redacted column against a role that has been set up as `--print-setup-sql` describes, that is
not a bug report — it is a hole in this document, and we would like to know.

What the strict redaction check does and does not establish: at start-up and on each posture re-check, `MCP_REDACT_REQUIRE_REVOKE=1` confirms the role holds no
SELECT on any listed column, on a generated column computed from one, or on any view or
materialized view that reads one (by column or whole row) and is not `security_invoker`. It does
not cover code that runs with someone else's privileges where PostgreSQL records no column
dependency: `SECURITY DEFINER` functions, foreign tables and other server-side credentials, and
copies of the data under other names. Objects created between re-checks are covered from the next
re-check and served until then. "Verified" means the listed privileges were absent when checked. In strict mode the
start-up log also lists the `SECURITY DEFINER` functions (outside `pg_catalog`) the role can
execute and the foreign tables it can read, so they can be revoked where not needed.

Reports: see `SECURITY.md`. An accepted report becomes a line in the corpus, credited.

## History

- **2026-07-26** — first version, written after three adversarial rounds moved the design from
  "reject bad queries" to "hold fewer privileges, and prove it".
- **2026-11-13** — round 0.1.11, our own audit of the published 0.1.10. Three bypasses of the main
  control: the function deny-list was skipped by `FROM LATERAL f()`, because the parser gives that
  construct a different node from `FROM f()`; two built-in functions outside the `*_to_xml` families
  (`ts_stat`, `ts_rewrite`) run a query given as text; and `EXPLAIN (ANALYSE)` executed the
  statement because only the American spelling was refused. Redaction could also be walked around
  with a `*` in a set operation, a whole row used as a value and `ORDER BY` by position. A failed
  `SHOW` or `EXPLAIN` left a pooled connection in an aborted transaction, and a host name beginning
  with `fd` or containing four numbers was taken for a private address and excused from TLS. What
  remains: the list of functions that run text as SQL is a list of names, so for extensions it
  cannot be complete.
- **2026-11-23**, round 0.1.12, our own second audit of the published 0.1.11: a read of the modules
  the first audit skipped and 618 live probes over PostgreSQL 13 to 18, without extensions installed. No new way
  to read a redacted column. What it found was around the controls: a rate-limit key read from the
  first `X-Forwarded-For` line only, a session table that cleared itself for everybody, a connection
  password reaching the audit log in six spellings, an audit verifier that took unsigned entries as
  valid when a key was given, a redaction check that said "verified" without reaching the database,
  a start-up gate blind to column grants, sequences and `NOINHERIT` memberships, and no bound on slow
  connections. Each had a copy of a fix that was applied somewhere else. An independent review before
  the tag found one more, older than the round: an operator over a `SECURITY DEFINER` function passed
  the surface allowlist, as it had since the allowlist existed, and so did the rest of that class:
  a domain whose `CHECK` calls such a function (`150::dpeek` answered with a row or an error, an
  oracle on the value), a cast `WITH FUNCTION`, a default operator class, a view that calls one.
  Operators are now resolved and judged like the functions they call, and the code a statement
  reaches through its types and views is found in the catalogue before the query is planned.
  What remains:
  without a surface allowlist `pg_settings` and `SHOW ALL` show configuration (with one, both are
  refused); `current_setting` is checked for a literal name in any spelling, not for a name a
  function builds; a short shared token leaves a short
  fingerprint in the log (a warning, not a refusal); the host that holds the audit key can still
  rewrite the log.
