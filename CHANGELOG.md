# Changelog

## 0.1.16 — 2026-12-19 — signed container image, role pre-flight, operations documents

No security fix in the server; nothing changes in what it allows or refuses. Upgrade at your
convenience.

- **The container image is now signed.** The README said the release signatures covered the image;
  they covered only the release files. A `sign-image` job signs the image
  index and each platform image by digest with the same keyless identity, and verifies the
  signature before finishing. Images of 0.1.15 and older stay unsigned: pin them by digest, or use
  the signed release binary.
- **Role pre-flight, `scripts/preflight_role.sql`** (and the wrapper `scripts/preflight_role.sh`).
  Run it before the first start, as a superuser or `pg_monitor` member, against the client's
  database. It checks the server's role and prints PASS/FAIL/WARN/MANUAL for the deployment record:
  no write or CREATE/TEMP privilege, no SECURITY DEFINER EXECUTE, readable tables and schemas against
  an allowlist, the role limits, the replica, and whether a redacted column can be read in any way
  the server knows of (directly, generated columns, views by column or whole row, foreign tables,
  SECURITY DEFINER functions). It is read-only and ends in ROLLBACK. CI runs it on PG 13 and 17.
- Operations documents in `docs/operations/`: runbook, rollback and incident procedure, monitoring,
  deployment record template.
- rustls 0.23.49, tokio 1.54.2, tokio-postgres 0.7.19. rustls deprecates its ring provider (no
  post-quantum key exchange); we keep ring, now chosen explicitly when the TLS configuration is built.
- Rust 1.100.1 for CI, the release binaries and the container alike. Since 0.1.13 the container
  had been built with a newer compiler than the release binaries, because the base image was bumped
  alone.

## 0.1.15 — 2026-12-15 — redaction through views and generated columns, connection lifetime

### Security — read before upgrading

- **Releases up to and including 0.1.14 return the values of generated columns computed from a
  redacted column.** Redaction matches column names, and a generated column has its own name. With
  `MCP_REDACT_COLUMNS=ssn` and a column `ssn_last4 GENERATED ALWAYS AS (right(ssn, 4))`,
  `SELECT ssn_last4 FROM emp` returned the last four digits; `ssn_copy GENERATED ALWAYS AS (ssn)`
  returned the whole value; `WHERE ssn_last4 = '6789'` and `JOIN ... USING (ssn_last4)` answered as
  oracles. `MCP_REDACT_REQUIRE_REVOKE=1` did not help: a role that could read `ssn_last4` but
  not `ssn` was reported as "verified" and served. Affected: every release with `MCP_REDACT_COLUMNS`
  (0.1.0 to 0.1.14), on PostgreSQL 12 or later (generated columns), when a table has a generated
  column whose expression reads a redacted column and the role can SELECT that column. Not affected:
  deployments without such columns.
  Now, at start-up, the server asks each database (`pg_depend`, same table, followed transitively)
  which generated columns are computed from a redacted column and redacts them too, by name, like
  the configured ones: the validator refuses them, results mask them, `describe_table` marks them,
  and the start-up log names each one. Data is not served until this has been resolved once, and it
  is refreshed on the posture re-check schedule (`MCP_POSTURE_RECHECK_SECS`). Under
  `MCP_REDACT_REQUIRE_REVOKE=1` a role that can read a derived column is refused, with the `REVOKE`
  and `GRANT` that fix it. Being name-based, a column with the same name in another table is
  redacted as well.
- **Releases up to and including 0.1.14 return redacted values through views, including under
  `MCP_REDACT_REQUIRE_REVOKE=1`.** A view runs with its owner's privileges, so after
  `CREATE VIEW v AS SELECT id, ssn AS s FROM emp` and `GRANT SELECT ON v`, `SELECT s FROM v` returned
  every value even to a role with no privilege on `emp.ssn`, and the start-up check, which looked
  for columns named `ssn`, printed "verified". A view that only filters on the column
  (`WHERE ssn LIKE '123%'`) answered questions about it; materialized views and views of such views
  did the same. Affected: every release with `MCP_REDACT_COLUMNS` (0.1.0 to 0.1.14), any PostgreSQL
  version, whenever the role can SELECT from a view or materialized view whose definition reads a
  redacted column. Now each such view is found through `pg_depend` (directly, as a whole row, or
  through other views, and over the generated columns above), named once in the start-up log,
  marked in `list_tables` and `describe_table`, and every query that names it is refused, whatever
  it selects. Under `MCP_REDACT_REQUIRE_REVOKE=1` a role that can SELECT from one is refused, with a
  `REVOKE SELECT ON <view> FROM <role>` for each. A `security_invoker` view (PostgreSQL 15 and later)
  is checked by PostgreSQL with the caller's own privileges, so it does not fail the start-up check;
  queries naming it are still refused, which is the simpler rule. Discovery runs at start-up and on
  the posture re-check schedule, and no data is served until it has run once. A whole row
  (`e::text`, `to_jsonb(e)`, `(SELECT x FROM emp x ...)`) leaves no dependency of its own in
  PostgreSQL when the view also names a column of the table (it records a whole-table dependency
  only when the view names none), so a view counts as soon as it reads
  a table with a redacted column and contains any whole-row reference; a view with a whole-row
  reference to some other table in the same definition is refused too. A view that names no
  column at all (`SELECT count(*) FROM emp`) is not refused.
- **What strict mode establishes.** At start-up and on each posture re-check, `MCP_REDACT_REQUIRE_REVOKE=1` confirms the role holds no
  SELECT on any listed column, on a generated column computed from one, or on any view or
  materialized view that reads one (by column or whole row) and is not `security_invoker`. It does
  not cover code that runs with someone else's privileges where PostgreSQL records no column
  dependency: `SECURITY DEFINER` functions, foreign tables and other server-side credentials, and
  copies of the data under other names. Objects created between re-checks are covered from the next
  re-check and served until then. "Verified" means the listed privileges were absent when checked. In strict mode the
  start-up log also lists the `SECURITY DEFINER` functions (outside `pg_catalog`) the role can
  execute and the foreign tables it can read, so they can be revoked where not needed.
- **What to check now, on any version.** In psql, as a superuser, with your `MCP_REDACT_COLUMNS`
  list and your server's role, this lists every view and materialized view that reads a redacted
  column and whether the role can read it; revoke SELECT on each one marked `true`:

  ```sql
  WITH RECURSIVE dv AS (
    SELECT r.ev_class AS view FROM pg_rewrite r
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
         AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> r.ev_class
    JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum > 0
         AND (a.attnum = d.refobjsubid OR r.ev_action::text LIKE '%:varattno 0 %')
    WHERE lower(a.attname) = ANY (ARRAY['ssn'])          -- your MCP_REDACT_COLUMNS
    UNION
    SELECT r.ev_class FROM dv
    JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.refobjid = dv.view
    JOIN pg_rewrite r ON r.oid = d.objid AND r.ev_class <> dv.view)
  SELECT DISTINCT dv.view::regclass AS view,
         has_table_privilege('mcp_reader', dv.view, 'SELECT')        -- your server's role
           OR has_any_column_privilege('mcp_reader', dv.view, 'SELECT') AS role_can_read
  FROM dv JOIN pg_class c ON c.oid = dv.view WHERE c.relkind IN ('v', 'm');
  ```

  Generated columns computed from a redacted column show up with
  `SELECT attrelid::regclass, attname FROM pg_attribute WHERE attgenerated <> ''` and a look at
  their expressions.
- **Upgrade note.** A deployment with `MCP_REDACT_REQUIRE_REVOKE=1` whose role can read such a
  column or view will refuse to start after upgrading until the printed statements are run.
  `MCP_REDACT_REQUIRE_REVOKE=1` together with `MCP_POSTURE_RECHECK_SECS=0` now refuses to start:
  views and generated columns are found at start-up and on each re-check, so with the re-check off
  one created later would be served until restart. With the re-check on, an object created between
  two re-checks is served until the next one (60 s by default).

### Fixes

- **A connection's lifetime no longer cuts a request in progress.** A connection lives at most ten
  `MCP_CONN_TIMEOUT_SECS` budgets. At that point the server returned I/O errors on the socket
  whatever it was doing, so a request that had arrived just before was dropped: the client got
  `RemoteDisconnected` or `BrokenPipe` instead of the answer, while the query may have run and its
  audit record said `allowed`. A 48-hour soak with `MCP_CONN_TIMEOUT_SECS=60` lost four or five
  requests every ten minutes this way. Now the lifetime ends a connection only between requests. A
  request whose first byte arrived before the end of life is finished under its own budget, which
  still bounds a client that dribbles the request or reads the response slowly, so a connection
  lives at most one budget past its lifetime. Responses written in the last keep-alive wait before
  the end (15 s, or the budget if smaller) carry `Connection: close`, and the server closes the
  connection after the response, so a keep-alive client opens a new connection instead of sending
  its next request into one that is about to close. A connection idle at its end of life is closed
  as before. The slow-client limits from 0.1.12 (dribbled headers and bodies, slow reads, idle
  keep-alive, per-address and global caps) are unchanged. Measured with a keep-alive client sending
  back-to-back requests on one connection for 3 minutes at `MCP_CONN_TIMEOUT_SECS=5`: 0.1.14 lost a
  request at every 50 s boundary; now there are no transport errors and the connection is recycled
  with `Connection: close`.
- **`describe_table` works for a role with column-level `SELECT`.** It checked the table privilege,
  so a table the role could read only through column grants (the setup `--print-setup-sql` writes
  when `MCP_REDACT_COLUMNS` is set) was reported as "not found or not visible to this role". It now
  checks each column and lists only the columns the role can read; a column it cannot read is left
  out, name and type included. The same rule applies to the column a foreign key points at. A
  redacted column the role can still read is listed and marked as before. A generated column's
  expression is shown only when the role can read every column it is computed from; otherwise
  `column_default` is null, and the new `is_generated` field still says the column is generated
  (`right(ssn, 4)` named `ssn` to a role that could not read it). `list_tables` and
  `resources/list` now list tables readable through column grants as well.
- **`Expect: 100-continue` near the end of a connection's life.** Sending `100 Continue` counted as
  the start of the response, so a body that arrived after the end of life was refused, and a
  dribbled body got a second budget. The interim response now leaves the request in progress and
  its clock running.

## 0.1.14 — 2026-12-11 — readiness

The release that makes the server safe to run in front of a customer's database: the constant-folding
size check is rebuilt as a model over every constant subtree, the audit log and the posture check
fail closed, and a database that stops answering no longer hangs a session. An independent review
went through the branch in three rounds and found constant shapes the first version of the model
missed: a constant pulled up from a derived table, CTE or `VALUES`; exponents inside array and
jsonb literals; `regexp_match` capture groups; `bit(n)` text; nested array quoting (round one);
an outer reference from a nested subquery, escaped exponents and `ST_Buffer` (round two). Each made
a PostgreSQL 17 backend run out of memory. The first two are also in 0.1.13 and earlier, as part of
the constant-folding class its advisory (GHSA-v95g-m94v-r9fq) names as only partly covered; all are
fixed here, and round three found nothing new.

### Behaviour changes — read before upgrading

- **Functions called with only constant arguments are refused unless listed.** A user-defined or
  extension function whose arguments are all constants (`SELECT my_fn(1)`, `SELECT hstore('a=>1')`)
  is refused by name, because the validator has no upper bound for what it returns and PostgreSQL may
  fold it while planning. Add it to `MCP_ALLOW_FUNCTIONS` (for example `MCP_ALLOW_FUNCTIONS=my_fn`).
  Calls that read a column, a parameter or a stored relation are not affected. Extension functions on
  the built-in size list (PostGIS, pgvector, pgcrypto, fuzzystrmatch, pg_trgm, unaccent, uuid-ossp)
  are sized only when written unqualified: the schema an extension lives in is unknown at validate
  time. A name qualified with any schema other than `pg_catalog` (`public.upper`) is not the built-in
  and takes the same refuse-unless-listed path.
- **The audit log is fail-closed.** With `MCP_AUDIT_LOG` set, a request that can return data is
  refused while the log is not writable, and its result is withheld if its own record did not reach
  the file. `MCP_AUDIT_FAIL_OPEN=1` restores 0.1.13 behaviour (announced at start-up).
- **The role is re-checked every 60 s.** `MCP_POSTURE_RECHECK_SECS` (default 60, `0` off, all
  transports). The baseline is the set of findings when serving began; any new finding (a write
  privilege on a new relation, `SUPERUSER`, `CREATEROLE`, `BYPASSRLS`, `REPLICATION`, `CREATEDB`, a
  new membership) refuses data requests and `/ready` answers 503 until it is revoked. A role that
  already writes at start-up (stdio, loopback) is refused once it gains write on a new relation,
  until restart. The check fails closed: three failures in a row, or no success for two intervals
  plus the request budget, also refuse. `MCP_ALLOW_EXCESSIVE_ROLE` keeps it report-only.
- **Setup SQL grants `CONNECTION LIMIT 17`** (pool of 16 plus the re-check's connection). A role
  created by an earlier setup with a lower limit needs `ALTER ROLE ... CONNECTION LIMIT 17`.
- **A hung database is bounded.** A paused or frozen database enforces no `statement_timeout`; both
  transports now give up after statement timeout plus 10 s (`MCP_CONN_TIMEOUT_SECS` when the
  timeout is off) and answer with an error. stdio no longer blocks for ever. The abandoned worker
  keeps its pool permit and in-flight slot until the database answers, so threads cannot pile up.
  `/ready` is bounded to 3 s.
- **Requests that do not reach the database take no in-flight slot:** `initialize`, `ping`,
  `tools/list`, `prompts/list`, `server/discover` and notifications pass the rate limit only. With
  four requests stuck on a paused database, `tools/list` used to be refused as "too many in flight".

### Plan-time constant folding

PostgreSQL folds constant expressions while planning, so `SELECT repeat('x', 100000000)` makes the
cost guard's own `EXPLAIN` hold the folded value. 0.1.13 sized a list of five amplifiers; the N2
review of 0.1.13 built about 200 MB with `format()` widths, `regexp_replace`, `repeat(md5())`,
array-subscript and `generate_series` counts. Now, in an expression that reads no column, parameter
or stored relation:

- every node is sized: operators, `CASE`, scalar subqueries, `substring`/`trim`/`overlay`, arrays,
  casts that pad (`char(n)`, `bit(n)`, `bytea` as `\x` plus two hex digits per byte);
- a call is sized only from an allowlist with a bound as a function of its argument sizes (`format`
  widths including `*`, `regexp_replace`, `regexp_match` as input times groups, `translate`,
  `overlay`, `concat_ws`, `to_char`, JSON builders, `normalize`, `casefold`, `jsonb_pretty`,
  `jsonb_path_query_array`, `ST_Buffer` per input vertex and `quad_segs`); an unlisted call is
  refused by name, or accepted through `MCP_ALLOW_FUNCTIONS`;
- arrays and rows as text can double per nesting level and are sized so (2 x sum + 3 per element
  + 24);
- exponents in literals count, however written: `'[1e131071, ...]'::jsonb`, `{1e131071}` arrays,
  behind backslash escapes, and in text the planner builds (a cast of a concatenation to a numeric
  type counts one widest numeric, 147.5 kB, per element);
- a column that refers to a derived table, a CTE, a `VALUES` list or a `LATERAL` subquery is sized
  through its definition, as PostgreSQL pulls these up and folds them; an unproven name is searched
  outward and takes the constant definition (fail closed); counts are evaluated through them; a
  set-returning function's columns and the recursive term of a recursive CTE are run time;
- a constant array subscript is evaluated, and a count from a subquery over `generate_series`,
  `VALUES` or a constant CTE is evaluated or refused;
- the limits are 8 MB per value and 32 MB per statement (all folded constants added up, which also
  stops thousands of small constants and quadratic `||` chains).

Which CTEs are constant is now found in linear time (a 2900-CTE chain took 2.18 s).

This is defence in depth, not the guarantee. It is a model; each review round found shapes it did
not have, and it does not bound run-time growth from rows (`repeat(col, n)`, `string_agg` over many
rows, a recursive CTE that doubles a string). The guarantee is the database's own limit:
`statement_timeout`, `work_mem` and a memory limit on the backend (container `--memory`, a cgroup,
`MemoryMax=`). Running without one is not supported.

### Audit log

- Fail-closed, as above; `/ready` answers 503 (and probes for recovery) and the gauge
  `mcp_audit_log_writable` reports the state.
- A record is appended as one buffer; on any error the file is cut back to its previous length, so a
  full disk leaves whole lines only, and the chain state is rolled back so the next record links to
  the last entry actually in the file.
- Exactly one of "delivered" or "abandoned" wins per request. A transport that gives up first
  records `timeout` with caller, `sql_fp`, tool and `request_id`; the worker's late record becomes
  `completed_after_timeout` (with `decision_before_timeout`) and its result is not sent. Every
  record of a request carries `request_id`. Same on stdio and HTTP.
- Posture changes are recorded (`posture_changed`, `posture_restored`, `posture_unverified`,
  `posture_verified`).

### Posture and start-up

- A schema with 5000 or more relations no longer refuses a clean role (a network listener on exactly
  5000 tables was refused). Only relations the role could hold a write on are examined, the bound
  is 100000, and only more than the bound is a sample.
- Notes in the report, not refusals: `USAGE` on a sequence (`nextval`), `CREATE` on a schema, `CREATE`
  on the database, each with the `REVOKE` that removes it. The notes query guards
  `has_sequence_privilege` so it does not raise on a table.
- With `MCP_ALLOW_SCHEMAS` or `MCP_ALLOW_TABLES` set, installed extensions outside
  `MCP_TRUSTED_EXTENSIONS` are named at start-up with the value that would allow them. `dblink`,
  `postgres_fdw`, `file_fdw`, `adminpack`, `lo`, `plsh`, `http`/`pg_net` and untrusted procedural
  languages are named separately and never suggested.
- Message fixes: "can write to N tables (for example ...)" never named a table (the examples were
  decoded as null); the baseline line says report-only under `MCP_ALLOW_EXCESSIVE_ROLE`; pool-wait
  expiry no longer says "too many concurrent queries" while the database is paused; connection
  refused or timed out no longer gives TLS advice; SQLSTATE 57P01/57P02/57P03 and a connection lost
  mid-request are named; the "TLS: N trust anchors" line prints once.

### Validator speed

0.1.13 validated a 30000-term chain (`1+1+...`) in 20 to 60 s or overflowed the stack. The size
check now runs post-order with a per-scan memo; the same input takes about 0.15 s.

### Tests

The acceptance suite runs 465 checks (fifteen more than 0.1.13: audit-log, posture re-check and hung
database cases, and `tools/list` on a paused database). The adversarial corpus and the unit tests
cover each reproducer from the review; the realistic-query set and the 227-query corpus give the same
decisions as 0.1.13 outside constant subtrees.

## 0.1.13 — 2026-12-09 — sqlparser 0.64

The parser under the validator moves from sqlparser 0.63 to 0.64. A parser upgrade is the riskiest
change this project makes (0.63 quietly started accepting `ORDER BY ... USING OPERATOR(s.op)`, R15
of 0.1.12), so it was done as a review rather than a version bump: the changed AST types and the
parser's dialect hooks were read, syntax the new parser builds that PostgreSQL does not have is
refused by name, and 0.1.12 and this build were run side by side. The first round of that review
missed one parser change (typed literals, below) and closed one hole only half way (the size
estimate); an independent review of the branch found both, and this entry describes the state after
its fixes. Reading the joins found four holes that are in 0.1.12 and earlier, listed second.

### What sqlparser 0.64 changed, and what the validator does with it

- **`type 'literal'` for any name.** 0.63 parsed the typed-literal form only for types it knows by
  keyword (`int4 '5'`, `date '..'`, `regclass '..'`) and for `xml`. 0.64 parses it for any
  non-reserved name (`is_custom_type_typed_string`), so `vpeek '(1)'` built a value of a view's row
  type and `dpeek '150'` ran a domain's CHECK; the fuzzer found
  `/*a/*$$ #*/b*/ SELECT current_setting(E$$data_directory'--%' )` allowed (seed 90210331), where
  `E$$data_directory` is read as a type name. The form is now accepted only for built-in types:
  the keyword types 0.63 accepted, the reg* types (which keep their surface rule) and a short list
  of `pg_catalog` base types (`name`, `inet`, `xid8`, `tsvector`, the range types...), each also
  in its `pg_catalog.`-qualified and quoted spelling (`pg_catalog.date '..'`, `"date" '..'`).
  Any other type, an extension's included (`citext`, `hstore`, `vector`), is refused in this form
  with a message naming it and pointing to `CAST('..' AS t)` and `'..'::t`, which are unchanged.
- `IN` is one node, `Expr::In`, whose right-hand side is an `InTarget` (list, subquery, `UNNEST`,
  table). Lists and subqueries keep every rule they had. `IN UNNEST(..)` (BigQuery; PostgreSQL
  rejects it), `IN <table or table function>` and `GLOBAL IN` (both dialect-gated off) are refused by
  name. `IN ((SELECT ..), 2)`, a list whose element is a subquery, now parses.
- `JOIN .. USING (..) AS alias` (PostgreSQL 14) is a new `JoinConstraint` variant. The join rule
  matched constraints with a `_ => {}` arm, which would have waved it past the redaction check that
  `USING (ssn)` meets; that arm is gone, the alias form gets the same check, and the alias is a row
  reference (`to_jsonb(j)` returns the join columns as one value).
- `FROM ONLY t`, `FROM ONLY (t)` and `FROM t *` are an `inheritance` marker on the table instead of
  a misparse (see below). Index hints (MySQL, SQLite) share one field now; dialect-gated off and
  refused if they appear.
- `a IS b` for an arbitrary `b` (SQLite) is dialect-gated off and refused if it appears.
  `DataType::Collate`, `ArrayElemTypeDef::ParenthesisNotNull` and `DataType::Object` are gated off
  too; the reg* recogniser reads through the first two.
- `TABLE x` keeps its names as identifiers rather than strings. `(TABLE x)` now parses.
- Integer literals `0x1F`, `0o17` and `0b101` (PostgreSQL 16) are numbers; 0.63 made `0x1F` the bit
  string `X'1F'`. Every integer literal written in hex, octal, binary or with underscores is
  rewritten in decimal (`31`, `1000` for `1_000`) in each text this server sends to PostgreSQL: the
  canonical text, the paged form (`offset` > 0), the statement `explain_query` plans without
  `analyze`, the one `simulate_index` plans, and the operator probes. PostgreSQL 13 to 15 read
  `0x1F` as `0 AS x1F` and `1_000` as `1 AS _000`. Other numbers (`1.5`, `2e8`) read the same on
  every version and are sent as written. Verified on PostgreSQL 13, where `LIMIT 0x7FFFFFFF` was a
  database error and now runs; the paged form was found missing by the re-review and is covered by
  the fuzzer and an acceptance case now.
- Named arguments may be written `name := value`, like `=>`. The argument rule of
  `current_setting` now reads named arguments of either spelling, not only the first positional one.
- Other dialect hooks PostgreSQL turns on in 0.64, each read: `TRIM(FROM x, chars)`, a comparison as
  the low bound of `BETWEEN`, `~~`/`!~~` tokens, `AS [NOT] MATERIALIZED` CTEs, a bare `SELECT`,
  string literals no longer accepted as aliases; the rest (`CREATE GROUP`, `ALTER .. ATTACH
  PARTITION`, column `OPTIONS (..)`, `COPY .. FROM STDIN` data) belong to statements that are writes.
- Statements 0.63 could not parse and 0.64 can are all writes and stay refused: `REFRESH
  MATERIALIZED VIEW`, `CREATE RULE`/`AGGREGATE`/`FOREIGN TABLE`/`USER MAPPING`, `GRANT role`,
  `GRANT .. ON ROUTINE`, `ALTER DEFAULT PRIVILEGES`, `ALTER MATERIALIZED VIEW`, `ALTER TRIGGER`,
  `DROP RULE`, `BEGIN ATOMIC` bodies, `INSERT .. OVERRIDING`, `ON CONFLICT (..) WHERE`. Their
  refusal now names the statement kind instead of the leading keyword.
- Rendering: a prefix minus before an operator character gets a space. 0.63 wrote `SELECT - -1` as
  `SELECT --1`, which PostgreSQL reads as a comment; the round-trip gate refused it, so it was a false
  refusal rather than a bypass.
- The expression check now matches every `Expr` variant by name instead of ending in `_ => {}`.
  Forms of other dialects that the PostgreSQL dialect still builds (`a MEMBER OF(..)`,
  `a RLIKE b`, `CONVERT(x USING c)`, `PRIOR`, charset introducers, and the gated-off `MAP`,
  dictionary, lambda, `MATCH .. AGAINST`, `(+)`) are refused by name; until now they went through
  to fail in PostgreSQL. The other matches this release touched (join kinds, join constraints,
  `IN` targets, `FROM` items) have no `_` arm either. Older helpers behind these checks still have
  one: the read-only test of a query body (its `_` refuses), the `FROM`-item collector of the
  implicit-code check (its `_` refuses), the reg* recogniser and the operator-site collector; they
  were not re-audited arm by arm in this release.

### The folded-constant estimate: wider, and still partial

PostgreSQL folds a constant expression while planning, so `repeat('x', 200000000)` costs the
backend 200 MB before any limit here applies ([THREAT_MODEL.md, residual risks](THREAT_MODEL.md#residual-risks-unfixed-and-named):
49 bytes of SQL, 5.9 GB of backend memory). **Constant-folding amplification during planning is
only partly covered in 0.1.13**; a structural fix is planned for 0.1.14.

What changed: the estimate read a count only as a plain integer literal, so the same statement
written any other way went through and built 200 MB on PostgreSQL 17 (verified by the independent
review): `'200000000'`, `2e8::int`, `+200000000`, `int '200000000'`, `CAST('200000000' AS int)`,
`/`, `%`, `<<`, `abs()`, `greatest()`, `(SELECT 200000000)`, `repeat(repeat('x','10000'),'20000')`,
`lpad('x','200000000')` and `1_000_000_000`. For `repeat`, `lpad`, `rpad`, `array_fill` and
`replace`, a count is now evaluated through numeric strings, scientific notation, casts, typed
literals, signs, arithmetic, the common numeric functions and a scalar `SELECT const`. A count that
contains no column, parameter, array subscript, field access or subquery over a relation, and that
the estimate still cannot evaluate, is refused. Anything containing one of those is treated as a
run-time value and allowed, so `repeat('x', (ARRAY[200000000])[1])` and a count taken from
`generate_series` are not caught. The unit being repeated is sized when it is a literal, a
concatenation or a nested amplifier; any other constant call is assumed to be about the size of its
arguments, which is wrong for calls whose output is larger than their input.

Known gaps, each building about 200 MB on PostgreSQL 17 in the re-review and listed in
THREAT_MODEL.md: `format` widths (`format('%200000000s', 'x')`, `format('%*s', 200000000, 'x')`),
`regexp_replace` with a large replacement, a unit whose size the model gets wrong
(`repeat(md5('x'), 7000000)`, `repeat(version(), 1000000)`, `repeat(format('%1000s','x'), 200000)`),
array-subscript and `generate_series` counts, and `translate`, `overlay`, `concat_ws` and `to_char`.
Run-time growth (`string_agg` over `generate_series`) is bounded by the statement timeout, not by
this check. Until 0.1.14, a memory limit on the database is what bounds the rest.

### Found while reading the joins (present in 0.1.12 and earlier)

Each was reproduced against the 0.1.12 binary on PostgreSQL 17 by the independent review.

- **A `USING` or `NATURAL` join in a set-operation branch or in parentheses walked past the
  redaction rule.** The rule read the joins of a query's top-level SELECT only. With
  `MCP_REDACT_COLUMNS=password`, `SELECT 1 UNION ALL SELECT count(*) FROM staff JOIN guesses USING
  (password)` and `SELECT count(*) FROM (staff JOIN guesses USING (password))` answered whether a
  guessed value was present: the equality oracle 0.1.8 closed at the top level, needing no
  privileges. Every join of a query body is read now.
- **`FROM ONLY x` and `FROM ONLY (x)` were misread.** 0.63 read `ONLY x` as a table named `only`
  with the alias `x`, and `ONLY (x)` as a call to a function named `only`, so the rules looked up the
  word "only". As a superuser, `SELECT data FROM ONLY pg_largeobject`, `SELECT * FROM ONLY
  pg_statistic` and `SELECT * FROM ONLY (pg_toast.pg_toast_2619)` returned raw storage (those
  relations are readable only by a superuser by default, and the role `--print-setup-sql` creates is
  not one). With a surface allowlist, `SELECT * FROM ONLY vpeek` ran the function inside the view
  past the implicit-code check and returned the value it read. 0.64 parses the marker and every
  rule sees the name.
- **`.. UNION ALL TABLE v` ran a view's functions past a surface.** `TABLE v` is not a table factor,
  so the implicit-code check never listed its view: `SELECT 1 UNION ALL TABLE vpeek` returned the
  value the view's SECURITY DEFINER function read from a table outside the surface. `(TABLE v)`, new
  with 0.64, would have had the same gap; both are listed now.
- **`repeat('x', 20_000_000)` was not sized** (the underscore spelling), with the other spellings
  in the section above.

### Decisions that changed between 0.1.12 and this build

Over 18,728 statements (both versions' test literals, the fuzz seeds, the adversarial corpus, 227
ordinary queries and 20,000 fuzzer mutants) in three modes (redaction off, on, and a surface),
before the independent review's fixes: 40 statements went from refused to allowed, all PostgreSQL
syntax 0.63 could not parse (an empty `SELECT`, `(TABLE x)`, `t *`, `IN ((SELECT ..), 2)`,
`x::text COLLATE "C"`, `USING (..) AS alias`), and 8 without redaction and 17 with it went from
allowed to refused (the holes above, `IN UNNEST`, and a fuzzed `EXPLAIN ANALYZE` with an empty
`SELECT` that 0.63 misread as `EXPLAIN SELECT`). That first differential did not include typed
literals of user types, which the review found. After the fixes, the 227 ordinary queries give the
same decision as 0.1.12 in all three modes, and every change on the review's 646 attack runs
(statement and mode) against the first build is one of: a typed literal of a user type refused,
size amplification refused, `current_setting` through a named argument refused, and decimal
numbers in the canonical text, which now run on PostgreSQL 13.

Text that both versions accept reaches PostgreSQL differently in four observed cases, each closer to
what the caller wrote: `.. UNION ALL TABLE "VPeek"` (0.63 dropped the quotes, so PostgreSQL read
`vpeek`, another relation), `0x1F` and `0o17` (0.63 sent `X'1F'` and `0 AS o17`; now `31` and
`15`), and `ONLY (users)` (spacing only).

### Dependencies

- `rand` is no longer a direct dependency. It was used only by the tests, to generate RSA keys, and
  `rand` 0.10 implements `rand_core` 0.10, whose traits `rsa` 0.9 does not accept; the tests take
  `OsRng` from `rsa::rand_core` instead. Nothing at run time used `rand`: session ids and the
  per-process comparison key are UUID v4 from the operating system's generator (`getrandom`), and the
  fuzzer's generator is its own deterministic xorshift by design. `rand` 0.8 and 0.10 remain in the
  tree through `jsonwebtoken`, `rsa` and `postgres-protocol`.
- `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650 and -0659, published 2026-12-06), and `serde`,
  `sha2` and `pin-project-lite` off yanked releases. RUSTSEC-2026-0620 (`curve25519-dalek`, AVX-512
  backend) is recorded as an exception: the 4.x line `jsonwebtoken` needs has no fix, the backend is
  built only by a nightly compiler, and an RS256-only verifier never runs Ed25519.

## 0.1.12 — 2026-11-23 — a second audit of the published 0.1.11

Our own audit of the released 0.1.11, in two halves: a read of the modules the first audit left out
(transport, protocol, rate limiter, audit log, start-up, posture, setup SQL) and a live pass of 618
probes: 550 over PostgreSQL 13, 14, 15, 17 and 18, and 68 over 16. No extension was installed for
that pass. It found no new way to read a redacted column on any of those versions. The read of the code found what the live pass could
not: the controls around the controls.

The pattern is the one 0.1.11 named, one level up: a fix applied where the problem was reported and
not to its copies. The rate limiter lost its `clear()` and the session table kept one; the setup SQL
learned `comment_safe` and the repair text printed at start-up did not; `X-Forwarded-For` was read by
its first line and so were three other headers. An independent review before the tag found the same
pattern in the fixes themselves (a password masker that still stopped at `/`, a `reg*` check that
also caught a user's `region` type, a header rule that forgot its own `initialize` exception); what
it found is the last part of this entry, and each commit of that round names the copies it searched.

### Two `X-Forwarded-For` lines gave the client its own rate-limit bucket

With `MCP_TRUST_PROXY=1` the limiter read the first line of the header, and a proxy that appends its
own line (HAProxy `option forwardfor` does) leaves the client's line first. Two lines,
`X-Forwarded-For: 8.8.8.1` and `X-Forwarded-For: 203.0.113.99`, were six `200`s in a row at
`MCP_RATE_RPM=8 MCP_RATE_BURST=2`; now they are `200 200 429 429 429 429`. The same read of only the
first line applied to `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`; a repeated or unreadable
one is now a `400`, and a header that is not text no longer counts as absent.

### Filling the session table logged everybody out

When 10,000 sessions were live, the next `initialize` cleared the table. Anyone able to send 10,000
of them ended every other client's session (their next request: `404`). The rate limiter had the same
`clear()` fixed in 0.1.8. The table now drops its oldest quarter, and one identity on one client key may hold
64 sessions. A session is also looked up only after authentication and only for the identity that opened
it: another valid token presenting the id is told it does not exist, and cannot end it either.

### The password reached the audit log in six of seven spellings of `DATABASE_URL`

`?password=`, a password with an unencoded `@`, `password = x` with spaces, a quoted value with a
space, `?sslpassword=` and `?PassWord=` all put the secret into the `startup` record, which was
reproduced on 0.1.11. A keyword entry inside a `;`-separated `MCP_DATABASE_URLS` had the same fault
and is covered by a test. `strip_password` was a cut on characters; it is now a URL parser and a
tokenizer for libpq's keyword form.

### The audit chain: a key was given and the verifier did not use it

`--verify-audit` with `MCP_AUDIT_HMAC_KEY` accepted entries that had no `key_fp` as plain SHA-256. Cut
an entry out, strip `key_fp` from what follows, recompute with SHA-256, and the output was
`OK (HMAC-SHA256)`. That is the one attack the key exists to stop. An unsigned entry after a signed
one is now `TAMPERED`, a log with no signed entry at all is refused when a key was given, and the
mode in the output comes from the entries, not from the environment. Also in the chain:

- The sequence number was drawn before the chain lock, so concurrent requests could write `6` before
  `5` and the verifier called it a removal. Drawn under the lock now (8 threads, 800 entries, test).
- An empty `MCP_AUDIT_HMAC_KEY` (what compose makes of an unset `${VAR}`) hid `MCP_AUDIT_HMAC_KEY_FILE`
  and the log ran unkeyed with a key file beside it. A key file holding only a newline passed the
  start-up check and became no key.
- `<log>.hwm` is authenticated with the key when there is one. The removal of the log, a mark that
  does not match the log, and (with a key) a missing mark are reported in the chain's own `startup`
  record (`chain_anomaly`), not only on stderr. A log that does not start at entry 1 is refused by
  `--verify-audit`.
- A line is accepted only if it serialises back to itself, so `"caller":"alice"` placed before the
  real `"caller":"bob"` no longer verifies while a grep reads alice.

### Redaction verification said "verified" when it had not asked

If the catalogue query failed (database down, TLS error), the failure was skipped and the server
printed "verified against the database, the connected role cannot read those columns anywhere". With
`MCP_REDACT_REQUIRE_REVOKE=1` the check also ran in the background, so queries were served first.
Failures now mean "could NOT verify" and a retry every five seconds, and in strict mode no query is
answered, over HTTP or stdio, until the answer is in. The `REVOKE`/`GRANT` text it prints quotes
every name, and puts them through `comment_safe` inside comments.

### The start-up gate missed four ways to write

`GRANT UPDATE (status)`, an `UPDATE` on a sequence, a writable view, and membership of a role that can
`INSERT` (the generated role is `NOINHERIT`, and the check looked at the connected role's own
privileges only) all left a role "read-only as far as the database is concerned" and exposed on
`0.0.0.0`. The check now asks about every role the connected one may become and about column
privileges and sequences. `CREATE` on a schema is not part of the gate, because PostgreSQL 14 and
older give it to `PUBLIC` on `public` and every stock install would be refused; `--print-setup-sql`
checks it instead. On Apify the report no longer calls the platform-authenticated listener
anonymous.

### `--print-setup-sql`

The database name in the closing comment was not passed through `comment_safe`. The check that the
role owns nothing used `'Reader'::regrole`, which folds to `reader`. The checks now include `CREATE`
on schemas, with the one-line `REVOKE ... FROM PUBLIC` as a comment, not as a statement, because it
changes every role.

### Slow connections

Nothing closed a connection that sent a request one byte at a time: 2,000 of them were still open
five minutes later and the descriptor count grew one for one. Three settings bound it now.
`MCP_MAX_CONNECTIONS` (1024) caps open connections. `MCP_MAX_CONNECTIONS_PER_IP` (the larger of 8 and
an eighth of that) caps one TCP peer address; a new connection past it closes that address's
longest-idle one. `MCP_CONN_TIMEOUT_SECS` (120) is the time a started request has to produce its
first response byte, and the time a response may make no progress because the client is not
reading. A connection waiting for its next request is closed after 15 s, and none lives longer than
ten budgets. Many addresses can still fill the table; a public listener belongs behind a reverse
proxy with its own limits.

### Server configuration and existence, answered in one place

- `pg_show_all_file_settings()`, `pg_hba_file_rules`, `pg_ident_file_mappings`, `pg_get_replication_slots()`
  and `pg_config` each answered what a sibling was refused for. Of the 13 view/function pairs walked,
  these five were open on one side; they are now refused on both, by full name. The pairs open on
  both sides stay open. `pg_stat_statements` (the view and the function) and
  `postgres_fdw_disconnect`/`postgres_fdw_disconnect_all` are refused: the first returns the text of
  other sessions' statements, literals included.
- `current_setting('data_directory')` and the other names `SHOW` refuses are refused, in every
  spelling of the literal: `E''`, `$$..$$`, `U&''`, a cast, parentheses, `text('...')` and a
  concatenation of literals.
- With a surface allowlist: `to_regclass` and its siblings, `has_*_privilege`, `col_description`,
  `obj_description`, `shobj_description`, a cast to one of the eleven `reg*` types (also as an array,
  `'{secret.t}'::regclass[]`), the same lookup written as a call (`regclass('secret.t')`,
  `regclassin('secret.t')`), `currval('secret.t')` and `SHOW ALL` are refused. Each answered whether
  a relation outside the surface exists, or listed what `pg_settings` lists.
- `count(DISTINCT t.*)` is refused while redaction is on. `count(*)` and `count(t.*)` are not.
- A projection that only resembles a count (`count(*) OVER ()`, `count(*)` with `GROUP BY`,
  `EXISTS (...)` with a `FROM`) gets a `LIMIT`.

### Other

- JWT: `aud` may be a string or an array (RFC 7519); a token with `"aud": ["a", "b"]` was rejected
  before the audience was looked at. `scopes_supported` lists all three scopes.
- `MCP_BEARER_TOKEN` and `MCP_METRICS_TOKEN` shorter than 24 characters draw a warning: the audit
  log carries a short fingerprint of them.
- `sqlparser` 0.63. The one new `FROM` variant (`UNPIVOT <expr>`) is refused, and the join kinds
  PostgreSQL does not have are refused under redaction instead of skipped. The fuzzer gained a
  mutation that wraps a table function in `LATERAL`, `CROSS JOIN LATERAL` and `WITH ORDINALITY`.
- `release.yml` no longer carries `NODE_AUTH_TOKEN`; npm publishes by trusted publishing.

### Found by an independent review before the tag

The review re-ran every fix above against its own reproductions. What it found, each fixed with a
test and a case in `tests/acceptance.sh`:

- **An operator over a function outside `pg_catalog` passed the surface allowlist (also in 0.1.11
  and earlier).** With `MCP_ALLOW_SCHEMAS=public`, `SELECT public.peek(1,1)` was refused, but
  `CREATE OPERATOR public.### (LEFTARG=int, RIGHTARG=int, FUNCTION=public.peek)` made
  `SELECT 1 ### 1` return what the `SECURITY DEFINER` function read from a schema the role cannot
  see. The same went through `OPERATOR(ext.<<<)`, `ORDER BY ... USING` and, for an `IMMUTABLE`
  function, through `EXPLAIN`, whose plan printed the folded value. With an allowlist active, every
  operator a statement uses (written, or implied by `IN`, `BETWEEN`, `LIKE`, `CASE x WHEN`, `NULLIF`,
  `IS DISTINCT FROM`, `ANY`/`ALL`) is now resolved the way PostgreSQL resolves it, from the operand
  types PostgreSQL reports, and one whose function lies outside `pg_catalog` is refused unless that
  function is in `MCP_ALLOW_FUNCTIONS`. `=`, `<`, `||`, `@>`, `->>`, `~~`, `&&` and the range
  operators are unaffected, also when another schema defines the same symbol for other operand types
(tested with `citext` and `hstore` installed, and with `=`, `@>` and `~~` defined that way). An
  operator reached through an operator class (sorting or grouping a user-defined type) is not
  checked. The fuzzer then found that a comment glued to an operator (`1 ###/**/ 1`) reached the
  check as an operator named `###/**/`, while PostgreSQL ran `###`: the parser here reads an
  operator and a comment written without a space between them as one token. Such a statement is
  now refused with a message asking for the space.
- **Code reached without being named passed the surface allowlist too (also in 0.1.11 and
  earlier).** The same review class as the operator, found while closing it: with
  `CREATE DOMAIN dpeek AS int CHECK (public.peek(VALUE, 1) > VALUE)`, `SELECT 50::dpeek` returned a
  row and `SELECT 150::dpeek` failed with "violates check constraint", an oracle on the value the
  `SECURITY DEFINER` function read; also as `dpeek(150)`, `'{150}'::dpeek[]`, a domain over that
  domain, a composite with such a field, a `VALUES` row and a column list of `jsonb_to_record`. A
  cast `WITH FUNCTION` (`'...'::text::mood`), a default btree operator class of a user type
  (`ORDER BY`, `DISTINCT`, `GROUP BY`, `UNION` ran its comparison function) and a view calling the
  function (`SELECT * FROM vpeek`) ran it as well. With an allowlist active, the relations and types
  a statement uses are now followed through the catalogue before the query is planned (views and
  the relations behind them, base types, array elements, composite fields, range subtypes), and any
  function they reach outside `pg_catalog` is refused: a domain's `CHECK`, a cast function, type
  input/output, range helpers, default btree/hash operator classes, the comparison operators of a
  type that is not built in, and a view's calls. Functions of the extensions in the new
  `MCP_TRUSTED_EXTENSIONS` (default `pgcrypto`, `citext`, `hstore`, `pg_trgm`, `uuid-ossp`,
  `ltree`, `cube`, `earthdistance`) count as built-in, for function calls and operators as well;
  `citext` and `hstore` queries that the allowlist refused before now pass. User-defined aggregates
  and window functions were already refused by name. Row-level security policies are not checked,
  and a generated column runs nothing when read (both tested).
- **A password with `/`, `?`, `#` or `;` reached the audit log.** PostgreSQL's driver takes the
  credentials up to the first `@` of the whole string, so `postgres://u:Zm9v/YmFy+cXV4@host/db`
  connects, and the masker, which stopped at `/`, wrote it out. Of the 37 spellings in the review,
  10 leaked; none does now, and a property test checks that whatever the driver accepts loses the
  password the driver reads. `;` separates entries only in `MCP_DATABASE_URLS`, and parameter names
  are percent-decoded before they are compared (`?pass%77ord=`).
- **One address held every connection.** 1,024 connections from one client, each sending
  `GET /health` every few seconds, kept the table full and `/health` unanswered. Now `/health`
  answers throughout (the per-address cap above). A client that pipelined requests and never read
  the answers outlived its budget, because the clock was looked at only while reading; it is closed
  within the budget now.
- **Strict redaction refused the handshake over stdio.** With `MCP_REDACT_REQUIRE_REVOKE=1` an
  `initialize` sent at once got `-32000`. Only methods that reach data wait for the check now;
  `initialize`, `ping`, `tools/list` and notifications are answered.
- **Deleting `<log>.hwm` hid a truncation even with a key.** A keyed log whose mark is missing is now
  an anomaly. The opposite false alarms are gone too: a new log file, a key configured on an existing
  log, a key rotation with the old key in `MCP_AUDIT_HMAC_KEYS_OLD`, and a keyed log written by
  0.1.11 no longer report tampering (the second and fourth are a `chain_note`).
- **Another identity on the same address pushed a session out.** Under OAuth, 70 calls to
  `initialize` by bob removed alice's session. The 64-session cap counts one identity on one address.
- **A cast to an array of `regclass` and `regclass('x')` still answered existence**, and a user's
  type named `region` was refused as a `reg*` type. The list is exact, arrays count, and the name
  checks run before the query is planned.
- **A query allowed to run longer than `MCP_CONN_TIMEOUT_SECS` was cut off without an answer.** Over
  HTTP the budget must now exceed the statement timeout by more than 10 s, or the server does not
  start.
- `server/discover` with the owner's own session id was a `404`; an `initialize` with a repeated
  `MCP-Protocol-Version` was a `400`; an `X-Forwarded-For` line that is not text moved the client to
  the peer's rate-limit bucket; `ORDER BY ... USING OPERATOR(s.op)`, which `sqlparser` 0.63 parses
  and 0.62 did not, was accepted; the `pg_config` and `pg_stat_statements` entries were prefixes and
  refused a user's `public.pg_configs` as a "side-effect function". All fixed.

### Advisories, upgrade advice and what was published

- The advisory for this release is
  [GHSA-cxv3-jw58-9gr9](https://github.com/Eszetael/postgres-mcp-hardened/security/advisories/GHSA-cxv3-jw58-9gr9).
  If you run 0.1.11 or older, upgrade. Older audit logs carry the database password in six spellings
  of `DATABASE_URL` (see above): **if you shipped audit logs from 0.1.11 or older to a log collector,
  rotate the database password.**
- The advisory for 0.1.10,
  [GHSA-xjfm-h4wm-qmp6](https://github.com/Eszetael/postgres-mcp-hardened/security/advisories/GHSA-xjfm-h4wm-qmp6),
  stayed a draft after 0.1.11 shipped; it is published now.
- The lesson of this release: PostgreSQL runs code the query does not name. A check over the words of a
  statement cannot see a domain constraint or a cast, so with an allowlist active, types and views
  that carry user code are refused before planning, and the message names the type and the function.
  Extensions in `MCP_TRUSTED_EXTENSIONS` count as built-in.
- The independent review before the tag found 17 faults in the first round of these fixes; they are
  listed in the previous section, each with its query.
- Published as for earlier releases: binaries for five platforms with checksums, Sigstore signatures
  and build provenance; `.mcpb` bundles; an image on `ghcr.io`; a package on npm from GitHub Actions
  through trusted publishing; and an entry in the official MCP registry.
- Still documented and not solved, in `THREAT_MODEL.md`: 49 bytes of SQL make PostgreSQL fold a
  constant into 5.9 GB of backend memory during planning, and enough client addresses can fill the
  connection table; put a reverse proxy with its own limits in front of a public listener.
- Everything here is 0.1.x because nobody outside this project has run it against their own data.

### What this release does not claim

`SELECT 1 x UNION ALL TABLE seq` is not a serialisation fault: PostgreSQL rejects it because a
sequence has three columns. Without a surface allowlist `pg_settings` and `SHOW ALL` still show server
configuration (documented), and a name built by a function, `current_setting(lower('DATA_DIRECTORY'))`,
is not read by the check; the surface allowlist closes both by refusing the function and the view. `pg_get_backend_memory_contexts()` and
the other server-internals functions that return no user data are unchanged.

## 0.1.11 — 2026-11-14 — our own audit of the published 0.1.10

These findings come from an audit of the released 0.1.10 binary by its maintainers, run against a
live PostgreSQL 16, not from an outside report. Three of them are bypasses of the main read-only
control. The rest is a connection that stayed broken after one bad statement, a TLS exemption that
trusted a host name, and a supply chain that had been red for three weeks.

What the three bypasses share: each rule was written for one variant of the syntax tree, and the same
thing has a second variant in the grammar. The answer is a class, not an example. A test now takes
eleven denied functions and tries each at 28 places a call can stand, and the match over `FROM` items
has no catch-all arm, so a variant added by a parser upgrade stops the build instead of passing.

### `FROM LATERAL f()` skipped the whole function deny-list

`SELECT * FROM LATERAL pg_read_file('/etc/hostname') x` returned the file, because the parser gives
`FROM LATERAL f()` a different node from `FROM f()` and only the second had its name read. The same
gap hid `dblink_exec`, `pg_sleep` and, with a surface allowlist, a `SECURITY DEFINER` function
reading a schema the role was not allowed to see. All variants are read now, and the `PIVOT`-like
forms that PostgreSQL does not have are refused instead of ignored.

### `ts_stat` and `ts_rewrite` run a query given as text

`SELECT * FROM ts_stat('select to_tsvector(''simple'', s::text) from staff s')` returned a redacted
column as words, and with `pg_read_file(..)` inside it returned a server file. These two built-ins
take SQL as a string, like the `query_to_*` family that was already denied, but under names nobody
would put in a family. They are denied by name together with `crosstab*`, `connectby` and
`xpath_table`. For extensions this stays a list of names and cannot be complete.
`MCP_ALLOW_FUNCTIONS` remains the way out for an operator who accepts that.

### `EXPLAIN (ANALYSE)` executed the statement

PostgreSQL accepts the British spelling as the same option, the parser hands the name back as
written, and the check compared against `analyze` only. A 50,000 by 50,000 cross join ran until
`statement_timeout`, past the cost guard. Options are now an allowlist (`verbose`, `costs`,
`settings`, `generic_plan`, `buffers`, `summary`, `memory`, `format`) and anything else is refused.

### Redaction could be walked around by position and by whole row

With `password` redacted, `SELECT 0 AS a, 'x' AS b, 'y' AS c UNION ALL SELECT * FROM staff` returned
the passwords under the key `c`, and `SELECT (s.*)::text FROM staff s` returned them as one string.
Also closed: a `*` in a subquery compared by position, `ORDER BY 3` and `DISTINCT ON (3)` over a `*`, and `TABLE staff` as a
branch of a set operation. With redaction on, those shapes now ask you to name the columns.
`SELECT *`, `SELECT t.*`, `count(*)` and `EXISTS (SELECT * ...)` work as before.

With redaction on, a `U&'...'` literal is refused outright, because its escapes can spell a redacted
column name (`U&'\0070assword'`) without the name appearing in the text. Other literal forms are unaffected.

### `TABLE x` skipped the raw-storage rules

`SELECT 1 UNION ALL TABLE pg_largeobject` was allowed while `SELECT * FROM pg_largeobject` was
refused. The parser keeps the name of `TABLE x` as plain strings, so the relation rules never ran.

### One failed `SHOW` or `EXPLAIN` broke the next requests for ten seconds

The connection went back to the pool inside an aborted transaction, and every request that drew it
failed with `db error` until the idle timeout. `SHOW no_such_setting` followed by `SELECT 1` was
enough. Every path now rolls back before the session is reset.

### A host name could pass for a private address and skip TLS

`fd-prod.example.com` was read as an IPv6 unique-local prefix, and `10.0.0.5.db.example.com` as an
IPv4 address, so a connection string without `sslmode` fell back to `prefer`, which is plaintext.
An address now has to parse as one; anything else is judged as a name.

### Supply chain

`rustls-webpki`, `webpki-roots` and `ctutils` are updated, which clears three of the four advisories
that had turned CI red for every pull request. The fourth, `crypto-bigint` (RUSTSEC-2026-0387), remains
as a documented exception: it is reached only through the ECDSA code of `jsonwebtoken`, this server
verifies RS256 only, and it holds no private key. The container image moves to distroless on Debian 13,
which clears a `libssl3` finding in the old base that this binary does not load anyway.

## 0.1.10 — 2026-09-04 — the rest of the outside review

0.1.8 and 0.1.9 closed the six bypasses an outside review found in a draft article. Three of its
findings were left open at the time. They are closed here, and the last one turned out to need
describing rather than fixing.

### The allowlist governed queries and nothing else

With `MCP_ALLOW_SCHEMAS=public`, `SELECT * FROM secret.salaries` was refused — and
`describe_table(schema: "secret", table: "salaries")` returned every column, type and default, while
`list_tables(schema: "secret")` named the table. `THREAT_MODEL.md` lists schema knowledge as a
protected asset; the catalogue tools were handing it over.

A named relation is now refused. Lists are **filtered** rather than refused, which is a deliberate
difference: an agent that cannot discover what it MAY read starts guessing, and the operator turns
the allowlist off.

### The most ordinary connection string sent everything in the clear

`postgres://user:pass@db.example.com/mydb` carries no `sslmode`, and the driver's default is
`prefer`: TLS if the server offers it, plaintext if it declines. Measured against a non-loopback
database with `ssl = off` — `pg_stat_ssl` reported `ssl: false`. Every query and every result in the
clear, silently. The start-up gate refused only an explicit `sslmode=disable`, which catches the
operator who said the dangerous thing out loud and misses the one who said nothing.

A host that can be reached across somebody else's equipment now gets `require`. The refusal says
outright that *we* raised the requirement and why, rather than leaving a handshake error about
certificates nobody configured.

The first version of that rule drew the line at loopback, and it was too blunt by a wide margin: it
took down six PostgreSQL version jobs, the conformance run, the container check and the adversarial
corpus in a single push. All of them reach the database the way ordinary deployments do —
`postgres://user:pass@postgres:5432/db`, a service name on a private network with no TLS in sight.
Docker Compose, Kubernetes and a database on the same VPC are not the public internet, and a server
that demands TLS from a container on a bridge network is a server people disable entirely.

So the question is now "can somebody untrusted sit on this wire", not "is this loopback". Loopback,
Unix sockets, RFC1918 and carrier-grade NAT ranges, IPv6 unique-local and link-local, single-label
host names (which cannot resolve in public DNS) and the usual private suffixes keep the driver
default. Everything else gets `require`. A real socket to a PostgreSQL reachable only by service name
is in the TLS suite, because a rule about networks should be tested over a network rather than pinned
as a string rewrite.

Fixing this broke the keyword form (`host=h user=u`) on the way — `?sslmode=require` is URL syntax no
driver parses, and `host=localhost` stopped reading as local, which would have failed every first
run on a developer machine. Caught before release by probing both dialects instead of assuming one
shape of input. Both are asserted now.

### `MCP_SSLROOTCERT` extended the trust anchors instead of replacing them

An operator pointing this at their RDS bundle, believing they had pinned trust to one issuer, still
trusted **242** public authorities for that connection — anyone able to obtain a certificate for the
database host from any of them could sit in the middle. It is also not what the name means anywhere
else: libpq's `sslrootcert` names the file verification is done against.

Now the only anchor. `tests/tls.sh` counts them (1 with a private CA, 242 without), because "more
trusted roots is surely better" is a plausible-sounding change for somebody who has not read the
comment, and a number a test is watching is harder to revert.

### The side channel needed describing, not fixing

Any predicate a caller can express is a one-bit oracle: `CASE WHEN (subquery) THEN 1/0 ELSE 1 END`
answers by erroring or not. Tested against a redacted column through `WHERE`, `EXISTS`, division and
the `JOIN … USING` route: every form is refused before it runs. It works only over columns the caller
may already `SELECT`, where it reveals nothing they could not ask for directly. `THREAT_MODEL.md`
says that precisely now instead of leaving it as a general worry.

### Also

A dependency we ship was **withdrawn by its own author**: `chacha20 0.10.1`, reached through `rand`,
was yanked from crates.io and our lockfile still pinned it. Updated to `0.10.2`.

The way that was found is worth more than the fix. `cargo deny check` passed on the machine it was
written on and failed in CI from the identical lockfile, and the difference was not the tool or the
toolchain — both were the same version. Detecting a yank needs a current crates.io index, and a
cached index answers "all clear" for as long as it stays cached. The local check had been quietly
lying. The pre-push gate now forces the index refresh before asking, and skips the check outright
without a network rather than blocking a push on a train.

The archived server's download figure aged out of tolerance on its own and Control G caught it:
437k when it was written, 391k today. Corrected. That control exists because a number is only true
on the day it was measured.

152 unit tests, 317 acceptance cases, 121 adversarial corpus cases, 600,000 fuzz mutations per run,
7 TLS scenarios, 11 documentation controls.

## 0.1.9 — 2026-08-18 — the 0.1.8 mitigation had a one-word bypass

0.1.8 refused a constant expression that folds to more than the server could ever return, which
closed `SELECT repeat('x', 100000000)` and its nested forms. It did not close this:

```sql
SELECT repeat(repeat(repeat(chr(120),1000),1000),1000)
```

Same 1 GB plan, verified against a live server. `chr(120)` is a function call rather than a string
literal, so the size estimate could not read it and gave up, and giving up meant allowing.

Found within the hour by running the published 0.1.8 through `npx` from a clean container instead of
trusting the local build, which is the only reason it is a same-day fix rather than a report from a
stranger.

Adding `chr` to a list would have invited `md5`, then `upper`, then whatever came next. The rule that
holds is the one PostgreSQL itself uses to decide whether to fold an expression at all: **is it
constant?** A constant unit whose size cannot be read now counts as one byte and is multiplied out;
a unit that comes from a column is left alone, because the planner cannot fold that either and
nothing is built at plan time. `repeat(chr(45), 80)` is still a separator, and
`repeat(name, 3) FROM t` is still an ordinary query.

148 unit tests, 312 acceptance cases, 121 adversarial corpus cases, 600,000 fuzz mutations per run,
11 documentation controls.

## 0.1.8 — 2026-08-18 — security

**Six bypasses, all present in 0.1.7, all found by an outside review of a draft article rather than
by the person who wrote the code.** That is the honest headline. Two days of walking every axis I
could think of had come back mostly clean, and four independent reviewers reading the same project
found these in an afternoon. Passing the tests you thought to write is not the same as looking.

Every one below was reproduced against a running server before being fixed, and pinned afterwards.

### An oracle over a redacted column, needing no privileges at all

With `MCP_REDACT_COLUMNS=ssn`:

```sql
SELECT count(*) FROM people JOIN (SELECT '123-45-6789' AS ssn) g USING (ssn);
-- 1000 when that value is in the table, 0 when it is not
```

`SELECT ssn FROM people` is refused. This is not, because the column arrives through the `USING`
list, which is a `Vec<Ident>` in the syntax tree and never reaches the expression visitor. Repeat
with any candidate value and the count answers whether it is present.

This one matters more than the four redaction bypasses fixed in 0.1.7 (`get_raw_page`, `pg_stats`,
TOAST, `pg_largeobject`): those all need superuser. **This runs as the least-privilege reader this
project tells operators to configure.** `NATURAL JOIN` is refused too while redaction is on, because
which columns it joins on is decided by a schema this validator cannot see.

### `db_is_local` compared a substring of the whole URL

```
postgres://u:p@real.example.com/db?application_name=@localhost
```

matched `@localhost`, and that predicate is what excuses a connection from TLS. A remote database
could be dressed as loopback by a parameter nobody thinks of as security-relevant. It parses the host
now, with tests for a password containing `@`, an explicit port, IPv6 in brackets, and
`localhost.evil.com`.

### An oracle over the structure of a schema the caller was refused

Two routes, both closed. `WHERE false` folds the branch to a `Result` node with a one-time filter, so
the plan named no relation at all and an empty relation list was being read as consent. No rows
escape that way, but "0 rows" and `column "x" does not exist` are different answers about a table
nobody was allowed to touch. The second route was earlier still: PostgreSQL analyses a statement
before planning it, so the column error arrived before a plan existed for the allowlist to read.
Schema-qualified names are now checked before `EXPLAIN` is sent.

### `X-Forwarded-For` was read from the left

Proxies append, so the list grows to the right and the leftmost entry is whatever the caller wrote.
With `MCP_TRUST_PROXY=1` — the configuration the feature exists for — varying that header gave a
fresh rate-limit bucket and a fresh concurrency slot on every request. Both limits bypassed by a
header the client controls.

An existing unit test asserted the old behaviour, so it was green for exactly as long as the
vulnerability existed. That is the least useful thing a test can be, and it is now written down next
to the fix.

### The memory bound was also the rate-limit reset

At `MAX_KEYS` the limiter called `clear()`, which bounded memory and handed everyone a full bucket at
the same moment, including whoever caused the flood. It evicts the oldest quarter now: the opposite
end of the map from an attacker who is hammering right now.

### The cost guard failed open

`.unwrap_or(0.0)` meant a plan whose shape we did not recognise — a different PostgreSQL version, a
renamed field — scored zero and passed the cost limit with nothing in the log to say the guard had
abstained. A guard that cannot read the cost has not measured a cheap query; it has failed to
measure.

### Constant folding, measured properly this time

0.1.7 documented this as a residual risk and got the numbers wrong in both directions: too small, and
in the wrong process.

| statement | plan | backend memory |
|---|---|---|
| `repeat('x',1000)` | 1.3 kB | — |
| `repeat(repeat('x',1000),1000)` | 1 MB | — |
| `repeat(repeat(repeat('x',1000),1000),1000)` | **1 GB** | **5.9 GB** |

That last one is 49 bytes of SQL. It ran for 13.7 s under a 5 s `statement_timeout` that did not stop
it. The MCP process is unharmed and peaks at 9.9 MB; the database pays. Growth is multiplicative in
nesting depth, not linear in the constant, and `repeat` is one of a dozen functions that fold.

Refused now on a principle rather than a threshold: this server can never return a value larger than
`MAX_RESULT_BYTES`, so a query asking the database to build one is asking for work whose result is
unreachable by construction. The estimator folds arithmetic, because `repeat('x', 10000 * 10000)` is
the first thing anyone tries against a check on a literal. It is a partial control and says so where
it is implemented: it reasons about a list of function names, and `repeat(column, 100000000)` is not
covered.

### Also

One reviewer claim was tested and rejected: positional `ORDER BY` is not a leak, because PostgreSQL
refuses a position outside the select list, and naming the column is already refused.

146 unit tests, 312 acceptance cases, 117 adversarial corpus cases, 600,000 fuzz mutations per run
across three seeds, 11 documentation controls.

## 0.1.7 — 2026-08-17

Two days of walking every path this project documents, as a stranger would, from an empty directory.
Seven defects, and not one of them in the security core: that survived eight redaction bypasses, five
TLS scenarios, every startup gate and the whole audit chain without a scratch. Every defect was on
the surface — in a path somebody described and never walked to the end.

- **One-click install never worked.** The `.mcpb` manifest had existed since July and nobody had ever
  packed it, so nobody discovered that it fails the official schema validation: `repository` was a
  string where an object is required. The release workflow now validates the manifest and packs a
  bundle per platform from the binary it has just built, and `docs_claims.sh` validates it on every
  commit. The README leads with it, because "open this file" is a lower bar than "edit this JSON".
- **A correctly configured local server could not reach grade A, whatever the operator did.** Startup
  accepts an unencrypted connection to a database on this machine — the threat is somebody on the
  wire, and a loopback socket has no wire — but the posture grader did not know that rule and
  reported it as a finding, suggesting `sslmode=verify-full`, which breaks a local PostgreSQL that
  has no certificate. One predicate, `db_is_local`, now answers that question for both.
- **A password containing `@` sent the operator to check their firewall.** The message about
  percent-encoding hung off a parse failure, and a password with `@` does not fail to parse: the
  driver takes the last `@` as the separator and fails at connect time instead. Named outright now,
  with `MCP_PASSWORD_FILE` offered as the way to avoid the question.
- **TLS demanded from a local database blamed a missing CA.** A local PostgreSQL ships with
  `ssl = off` — the official Docker image and the distribution packages all do — and our own VS Code
  example demanded `sslmode=verify-full` from `localhost`, so it did not work as written.
- **Two example configurations were unusable as written.** `claude_desktop_config.json` named
  `/usr/local/bin/postgres-mcp-hardened`, which nothing in the documentation puts there, producing the
  `ENOENT` this project criticises in the server it replaces. The compose file's own header omitted
  the bearer token that the same file configures.
- **Every tool parameter now carries a description.** An external review of the tool surface scored
  the four tools with undescribed parameters lowest of the ten, every time for the same reason: a
  bare `{"type": "string"}` tells an agent nothing about where the value comes from. Each parameter
  now says, and each tool names a sibling and when to prefer it — `query` says outright not to
  hand-write catalog queries, because `list_tables` and `describe_table` already return that.
- **The README named the wrong current protocol revision** for ten days after `2026-07-28` became the
  default, and the stale sentence had already been copied into a published article.

Everything above is now pinned by a test. The suite grew from 280 acceptance cases to 288 and gained
two controls: one that verifies claims about *other people's* repositories (every cited issue must
exist; a drifted reaction count warns rather than failing, because that is the world moving and not
a defect here), and one that validates the `.mcpb` manifest against the official schema.

Key rotation and the audit sidecar — the two strongest promises the project makes — had no test at
all until now. Both do.

### Then the same walk was taken through what this project *says*, and it went worse

The security core had held under every attack. The claims about it had not. Four figures that a
reader is invited to verify were wrong, and the invitation is what makes that serious — a number
nobody can check is merely unsupported, while a number that fails when checked discredits the ones
that would have held.

- **The opening sentence of the README overstated the archived server's downloads by 39,000** —
  "~476k a month" against npm's 437,210. Nobody had lied; the figure was measured once and quietly
  aged. That sentence is the project's whole justification and directories copy it verbatim.
  `docs_claims.sh` now has Control G, which fetches the real figure on every run and fails on drift
  beyond 8%. Tolerance, because npm moves a few percent by itself and a check that has to be muted
  costs more than it saves.
- **The binary was 18.9 MB, not the 11 MB claimed, and it is not static.** The number had never been
  measured on a release build, because this crate had no `[profile.release]` at all — so five
  megabytes of debug symbols went out to every user who downloaded it. Setting `strip`, `lto` and
  `codegen-units = 1` brings it to 9.2 MB. `panic` stays at `unwind` deliberately: aborting would
  shrink it further, but the audit chain's integrity depends on `Drop` running when a request handler
  panics, and no megabyte is worth a hash chain that stops one entry short of the truth. "Static" was
  never true of any of the five published targets, none of which is a `musl` build.
- **The headline demonstration could be disproved in thirty seconds.** The claim that
  `pg_import_system_collations()` "inserted 874 rows" inside a read-only transaction is true, but the
  function imports the collations that are *missing* — so on an untouched database it inserts nothing
  and still raises no error. Anyone taking up the invitation to check would have seen a zero. The
  README now states the precondition and gives the exact SQL: with 200 collations removed, `DELETE`
  inside `BEGIN READ ONLY` is refused with `SQLSTATE 25006` while the import writes 200 rows that
  survive `COMMIT`. That asymmetry is the argument; the row count never was.
- `gin_clean_pending_list()` and `pg_backup_start()` were re-tested rather than trusted, and both
  hold: 10 index pages cleaned inside a read-only transaction, and backup mode surviving
  `DISCARD ALL`. The denial list carries the pre-15 spellings `pg_start_backup`/`pg_stop_backup`, but
  the `pg_backup_` prefix covers the modern names — verified through `--validate`, not by reading.

### And then, finally, one in the guard itself

Every defect above is on the surface. This one is not, and it is the reason the fresh adversarial
round was worth running after a day of everything coming back clean:

**`SELECT cron.schedule('nightly', '0 0 * * *', 'DROP TABLE users')` was allowed.** `pg_cron`
schedules arbitrary SQL to run later, outside any transaction this server opens, as whoever owns the
job — and it is offered by RDS, Supabase and Neon (checked against their own documentation on 2026-08-18), so this is not an exotic setup.
`repack.repack_table`, which rewrites a table in place, went through the same hole.

**And the same round, pushed further, found a redaction bypass — the more serious of the two.**
`SELECT get_raw_page('people', 0)` returns 8192 bytes of the table as the disk holds it. Every value
on that page is in those bytes, including a column the operator redacted. This was demonstrated end
to end rather than argued: with `MCP_REDACT_COLUMNS=ssn`, `SELECT ssn FROM people` came back
"column ssn is redacted by configuration", and the raw page came back carrying both social security
numbers in plain ASCII. Redaction reasons about column names. A page of bytes has no column names,
so there was nothing for it to catch.

`pageinspect` and its relatives are now a verdict of their own, `RawStorage`, with a message that
says what actually went wrong — "it returns pages or tuples as bytes, which column controls cannot
inspect" — because that is a different failure from "this writes" and an operator deserves to know
which one they hit. These functions need superuser, and the start-up gate refuses superuser roles
for network listeners; over stdio it does not, that being the ordinary desktop setup, and the README
already said that a superuser connection leaves you relying on the validator alone. This is the
validator doing that job.

**The quieter version of the same bypass was one query away.** PostgreSQL's planner keeps a sample
of each column's real values, and `pg_stats` publishes it. `SELECT * FROM pg_stats WHERE
tablename='people'` returned `{123-45-6789,555-00-1111,987-65-4321}` from a 3,000-row table while
`SELECT ssn FROM people` was refused — and that query does not name the redacted column anywhere, so
a name-based rule had nothing to act on. `pg_statistic.stavalues1` is the same thing one layer down.

The fix is deliberately narrow. Denying `pg_stats` outright would have been one line and would have
broken the index advice this project documents, which is built from `n_distinct`, `null_frac` and
`correlation` — ten columns that carry no values, to fix four that do. So the value-bearing columns
join the operator's redaction list, and only when the operator configured one: switching redaction
on is the statement that values matter here.

**Two more doors opened on the same room.** A value too long for its row is stored in a TOAST table
that is readable by name — `SELECT chunk_data FROM pg_toast.pg_toast_16384` returned the redacted
text in the clear, and a TOAST chunk carries no column name because at that level columns no longer
exist. `pg_largeobject` is the same idea for large objects: the bytes underneath `lo_get`. These are
relations rather than functions, so they needed a rule of their own, with a message that says what
they are. They are refused whether or not redaction is configured, because reading physical storage
is not something a question about data ever needs; by the time it is needed, somebody is doing
database forensics rather than talking to an agent. What merely *describes* the database is
untouched: `pg_tables`, `pg_stat_activity`, `pg_largeobject_metadata`, and the statistics columns the
index advice is built from — each pinned by a test, because a control that quietly takes away
legitimate reads gets switched off, and then it protects no one.

Taken together the four findings describe the feature's limit better than any list of patches could:
a column filter protects columns, so anything reading underneath columns is outside what it can
promise. Raw pages, planner samples, TOAST chunks and large-object bytes are four doors into that
space, all four found in one afternoon once the search stopped being about names and started being
about the shape. The honest assumption is that there are more — which is why the role and the
transaction, not this, are the boundary.

The same sweep found the schema hole was wider than `pg_cron`. TimescaleDB and PostGIS install into
`public`, so `drop_chunks(...)` — which deletes data — reads like any other call and matched nothing;
`AddGeometryColumn` and `DropGeometryColumn` are thin wrappers over `ALTER TABLE`. `pg_partman`,
`pglogical` (subscriptions to somewhere else entirely) and `pg_squeeze` each have a schema of their
own. All refused now, while the read-only halves survive and are pinned by a test:
`timescaledb_information` views, `ST_AsText`, and `SELECT * FROM cron.job`.

The cause is worth stating precisely, because it says something about how the deny list was
conceived. Every rule in `validate.rs` reasons about the *catalog namespace* — `pg_*`, `lo_*`,
`dblink*`. Extensions do not live there. `pg_cron` installs into a schema of its own, so its
functions are called `schedule` and `alter_job`, names that match nothing at all. The list was
guarding a room the intruder had no reason to enter.

The read-only transaction does stop these, and that was verified rather than assumed: a PL/pgSQL
function that INSERTs raises `cannot execute INSERT in a read-only transaction` even when called
from inside a `SELECT`. That is precisely why this was worth fixing instead of shrugging at. The
whole argument of this project against the server it replaces is that one layer is not enough.

The fix denies by *schema*, not by name, and judges function calls only. `SELECT * FROM cron.job` is
an ordinary read of an ordinary table and stays allowed; a control that takes a legitimate read away
and buys nothing gets switched off, and then it is protecting no one. Six cases went into the
adversarial corpus (82 to 88) and three unit tests, one of which exists to make sure a schema that
merely resembles a denied one — `cronjobs`, `crony` — is not caught.

Running that corpus turned up one more thing, in the invitation to run it: the README's example
omitted `ADV_TABLE2`, which then kept its default of `film`, a table from the Pagila sample
database. Following the documentation exactly produced three "mismatches" that were a missing
relation and nothing else. The harness now checks all three relations up front and names the wrong
one, because a security corpus that reports a typo as a failed control teaches its reader to ignore
the failures that matter.

One more path was walked to its end before it could ship, and it was broken: **the one-click bundle
would not have started on Windows.** The release copies `postgres-mcp-hardened.exe` into the bundle
on that platform, while the manifest named `bin/postgres-mcp-hardened` for all three, with no
platform override — so the client would have been told to run a file that is not in the archive.
`.mcpb` bundling is new in this release, so nobody has hit it, and now nobody will. Control F could
not have caught it: the official schema validator passes the broken manifest, because a manifest
naming a file that is not there is still valid JSON. Control J compares what the manifest runs
against what the release actually puts in the bundle, per declared platform, and was verified by
removing the fix and watching the schema validator say "passes" while the control said no.

Then the remaining figures were measured rather than repeated, and three more gave way:

- **Idle memory was 7.7 MB, not the 5.2 MB claimed.** Five separate starts under identical conditions
  landed within 0.1 MB of each other, so the old number is not noise — it is a different measurement
  whose method was never written down, which makes it neither defensible nor repeatable. Every figure
  in that table now carries how it was obtained. The first reading taken today said 3.8 MB and was
  false: `pgrep` had matched a different process. Hence five runs, not one.
- **The overhead is 5.5 to 7.3 ms per query, not "about 4 ms".** The driver floor moved with it —
  0.28 ms then against 0.43 ms now for the same lookup — so this was the machine talking. Before
  changing the number the obvious suspect was checked, this release's own build settings: the 0.1.6
  binary, built before `lto` was switched on, measures within 0.4 ms of the new one on this machine
  within the same hour. The release profile halved the binary and cost nothing. The structural claim
  — that the overhead is nearly constant and does not grow with query cost — was re-confirmed and
  stands, because that, not the magnitude, is the argument.
- **The Testing section said the acceptance suite checks 43 behaviours. It checks 290.** Nobody
  updates prose when adding a test. The suite now verifies that sentence against its own final count
  before printing it, because only the suite knows the true number — counting from outside would be
  guesswork when cases are generated in loops.

Two claims were re-tested and held: the fuzz harness really does run 200k mutants (three seeds of
them, in fact, on every change), and the four `--validate` examples in the README print exactly what
the README says they print — verified from a clean `node:22-slim` container over `npx`, with nothing
from this repository present. Control H now checks those four on every run, and was itself checked by
making one of them lie.

Three more surfaced once the remaining prose was walked the same way:

- **The README was wrong by one revision about the specification itself.** It said HTTP+SSE was
  replaced by Streamable HTTP in `2025-06-18`; the specification's own changelog records that in
  `2025-03-26`. The sentence appears in a paragraph criticising other servers for shipping a
  deprecated transport, in a project whose pitch is protocol correctness. The rest of that section
  was checked against the source and holds: `2026-07-28` really is the newest revision, it really is
  the largest break MCP has had (sessions, the `initialize` handshake and `ping` are all removed by
  its changelog), and the missing-header fallback really is `2025-03-26` in both revisions that
  define one, which this server deviates from on purpose and says so.
- **Conformance was being checked against a client one minor version behind the ecosystem.** The
  entire value of that job is that somebody else's code talks to us; a stale lockfile quietly
  undermines it. On SDK 1.30.0, all fifteen checks pass over stdio and Streamable HTTP.
- **"A twelve-minute soak left resident memory flat"** was true of everything after the first few
  seconds and not true of the number. Measured: 51,499 requests, file descriptors 15 at the start
  and 15 at the end, memory 8.1 MB to 11.2 MB — of which 8.1 to 10.7 happened inside the first 400
  requests and the remaining 51,000 added 0.5 MB along a flattening curve. An allocator settling, not
  a leak. The paragraph now gives the numbers, and `tests/soak.sh` exists so the invitation to
  reproduce it points at something real. Descriptors are its assertion; memory is reported but not
  thresholded, because a threshold there would fire on allocator behaviour and end up switched off.

The pattern is worth naming, because it is the opposite of the one above it: the code was right every
time it was pushed, and ten separate statements about the code were wrong. Rigour applied to a
program and withheld from the sentences describing it is not rigour.

## 0.1.6 — 2026-08-15

The first outside environment to run this server found two defects in an afternoon, and both had
the same shape: the server was hostile to being *inspected*. Every catalogue, registry and gateway
starts a server with no database attached, puts `mcp-proxy` in front of it, and asks `initialize`,
`tools/list`, `resources/list` before a human ever sees it. This server failed that sequence twice,
which is why it could not be listed anywhere — including in the directory that reported it.

- **Somebody else's environment variable no longer stops startup.** `mcp-proxy` exports
  `MCP_PROXY_DEBUG`; 0.1.5 saw an unknown `MCP_*` name and exited 2 before reading a request. The
  check that did this is worth keeping — `MCP_REDACT_COLUMN`, one letter short of the real setting,
  would start the server with redaction silently off — so the two cases are now separated by the
  distinction the code was already computing. A near miss of a known setting (edit distance ≤ 3)
  is still fatal and still names the intended spelling. A name that resembles nothing we define is
  reported and ignored. `MCP_X_*` was supposed to cover this, but a reservation only helps programs
  that have read our source, and `mcp-proxy` never will.
- **`resources/list` answers when the database does not.** It returned a protocol error, which a
  host reads as a dead server. It now returns an empty list with the reason under a namespaced
  `_meta` key. This is not a claim that the schema is empty: `initialize` already reports that the
  database has not answered, `security_posture` gives the detail, and the reason now travels with
  the list itself. A database that answers and *refuses* — a missing privilege, say — is still an
  error, because reporting "no resources" for a permission problem is exactly the silent failure
  this project refuses everywhere else.
- **The acceptance suite now runs that inspection.** One case drives the whole sequence with
  `MCP_PROXY_DEBUG` set and a connection string pointing at a closed port, and asserts the empty
  list carries its reason. A second case asserts the misspelling still exits 2, so the fix cannot
  quietly loosen the check it came from.
- Worth recording, because it is the argument for publishing at all: none of this was findable from
  here. Six releases, 113 unit tests, an adversarial corpus and 2.4 million fuzzed mutations all
  passed on a machine where the environment was ours and the database was up. The defects needed
  somebody else's environment, and they appeared within a day of asking for one.

## 0.1.5 — 2026-08-09

Three releases were spent discovering the registry's rules one refusal at a time. This one stops
that: the rules were read out of the registry's own validator source and encoded as a check that
runs on every commit.

- **The OCI package carries its version in the identifier**, `ghcr.io/…/postgres-mcp-hardened:0.1.5`,
  and no longer has a `version` field — the registry refuses one that does.
- **The registry job now waits for the container job.** It *downloads* the image to read the
  ownership label, so the image for the version being released has to exist; with `needs: [npm]` it
  started while arm64 was still compiling under emulation, and would have failed on an image that
  was not there yet. Found by reading the job graph, not by spending a fourth version on it.
- **`check_registry_identity.py` now encodes the full rule set** for both package types: forbidden
  fields, supported registries, the image tag matching the released version, and the ownership
  markers. Each rule was verified to fail on its own violation.
- Worth recording, because it looks like a control and is not: `POST /v0/validate` answered
  `valid: true` for the manifest publishing rejected. It runs schema and semantic checks; the
  per-registry rules only run during publish. A green there is necessary, not sufficient.

## 0.1.4 — 2026-08-09

The registry has three ownership checks, not one. 0.1.3 fixed the first and was refused by the
second; the third was found by reading the specification instead of waiting for the next tag.

- **`mcpName` in the published npm package.** The registry reads the marker from the package on
  npm, not from this repository — and npm packages are immutable, so a missing field costs a whole
  version number. That is what happened to 0.1.3.
- **`io.modelcontextprotocol.server.name` on the container image.** Same proof, different carrier:
  a `LABEL` in the Dockerfile rather than a flag in the workflow, so a build from any context
  carries it. Verified empirically that it survives alongside the labels the release adds.
- **`scripts/check_registry_identity.py` now checks all three markers** — manifest name, npm
  `mcpName`, image label — against one source, on every commit.

## 0.1.3 — 2026-08-09

The registry entry 0.1.2 promised, and a defect the registry failure led me to while I was in there.

- **The registry manifest names the account that may publish it.** `0.1.2` reached npm, was signed,
  and was then refused by the MCP registry: the manifest said `io.github.eszetael`, the permission
  reads `io.github.Eszetael`. One capital letter, and the only check that knew the rule ran on a
  tag — after the version number was already spent. `scripts/check_registry_identity.py` now runs on
  every commit and compares the manifest against the repository itself, along with the versions in
  `Cargo.toml`, `npm/package.json` and every package entry.
- **A rehearsal no longer moves the container tag people pull.** `type=raw,value=latest` carried no
  condition, so every `-rc` run retagged `latest`: on 9.08 it pointed at `0.1.2-rc3`. The npm job
  had the guard and a comment explaining it — the rule existed and was applied to one of the three
  channels we publish through. `scripts/check_prerelease_guards.py` now checks all of them on every
  commit, and fails just as loudly if a channel disappears from the file entirely.
- **The generated `setup.sql` gives the role a `search_path` that resolves.** Every schema is now
  its own literal. Joining them — `SET search_path = 'a,b'` — is accepted by PostgreSQL and names a
  single schema called `a,b`; the role then fails every unqualified query with "relation does not
  exist", which reads as a missing grant or an empty database. Verified against PostgreSQL 16 both
  ways. Anyone with one schema never saw it: the defect needs a comma to exist.
- **A quote in `MCP_SEARCH_PATH` is doubled, not deleted.** Deleting it produced a statement that
  PostgreSQL accepts and that names a *different* schema than the one configured — `we"ird` silently
  became `weird`, and the queries then answered from the wrong data without an error anywhere.
  Startup already refuses such a value, so no shipped build could reach this; it is fixed as the
  second layer, because the first one is a single call site that a future early-return would skip.

## 0.1.2 — 2026-08-09

- **Every GitHub Action is pinned to a commit, not a tag.** These workflows hold `contents: write`
  and publish binaries under our name; a tag can be moved to a different commit by whoever controls
  the action, which makes it an unreviewed dependency with permission to publish. Dependabot still
  proposes the bumps — they now arrive as reviewable pull requests instead of arriving silently.
  Pinned to the versions already in use (checkout 4.3.0, upload-artifact 4.6.2 and so on), verified
  against each action's own `package.json`: this is a pin, not a hidden upgrade.
- **The release now registers itself with the official MCP registry**, authenticated by OIDC rather
  than a stored secret, and only after the npm registry confirms the version is installable.

## 0.1.1 — 2026-08-09

Everything here was found on the day 0.1.0 went out, by reading the code rather than by a test
noticing. None of it changes what the server refuses; all of it changes what it tells you.

- **Resource URIs encode the names they carry.** A table named `a/b/schema` was listed as
  `postgres:///db/app/a/b/schema/schema` and then refused with "unknown resource" — a resource
  offered and immediately withdrawn. Names are percent-encoded on the way out and decoded on the way
  in; a malformed escape is refused rather than guessed at, because a guessed name reads a different
  table.
- **`cargo install postgres-mcp-hardened` was in the README and does not work** — the crate is not
  on crates.io. Removed from both places it appeared, and the installation section now describes the
  three routes that do exist.
- **Release path took every artefact of the run**, not just the binaries. Which artefacts exist
  depends on what has finished, so a re-run saw one more than the first attempt and stopped before
  publishing. Both the signing and the npm jobs now name what they need.

## 0.1.0 — 2026-08-09

First release — a secure, read-only PostgreSQL MCP server in Rust; a hardened
alternative to the deprecated `@modelcontextprotocol/server-postgres`.

- **Speaks three MCP revisions, newest by default:** `2026-07-28` (current — stateless, no
  handshake, no session header; every request carries its version in `_meta`), `2025-11-25`
  (refusals arrive as tool execution errors, so the model rewrites the query instead of the user
  seeing a broken call) and `2025-06-18`. `server/discover` answers under every revision, and
  carries the security posture as structured data — so a client can learn it is talking to a
  superuser connection before it sends a query.

  `MCP_PROTOCOL_PREVIEW` gated the newest revision while it was a draft. Upstream cut
  `schema/2026-07-28` on 2026-08-03 — the released schema differs from the draft we had verified
  against in four documentation URLs and nothing else — so the switch is retired and the revision
  is the default. A client speaking it was being negotiated *down* to `2025-11-25` until then,
  which is the behaviour we exist to replace. The variable stays recognised so an existing config
  line is not reported as a misspelling; startup says once that it no longer does anything.

- **The handshake is exempt from the header requirement, never from header agreement.** From
  `2026-07-28` a Streamable HTTP POST must carry `Mcp-Method`. Applying that to `initialize` closes
  a loop: `initialize` is where a client learns what the server speaks, so refusing it for breaking
  a rule of the revision it is still negotiating leaves the client no way to find out. Headers that
  *are* sent must still match the body — a gateway that authorises on `Mcp-Method` while we execute
  something else is the hole that check exists to close.

- **Unknown command-line options are refused, and `--help`/`--version` answer.** The binary used to
  scan for the flags it knew and ignore the rest: `--version` started an HTTP listener instead of
  printing a version, and a typo in `--stdio` turned a local stdio server into a network listener —
  a hang to the client that spawned it, and an unasked-for open port on a shared machine.
- **Runs on a container platform without code changes (Apify Standby).** The assigned port is read
  from `ACTOR_WEB_SERVER_PORT` and wins over `MCP_ADDR` — said out loud on stderr, because binding
  elsewhere means the run is never marked ready and the symptom is an unexplained timeout. `GET /`
  answers the readiness probe without touching the database. Authentication there belongs to the
  platform, which checks the caller's token before routing; the server stops demanding its own only
  when **both** `APIFY_IS_AT_HOME` and `ACTOR_WEB_SERVER_PORT` are present, and then reports
  `"type": "apify-platform"` instead of claiming a lock it does not hold. One marker alone changes
  nothing, and the refusal to expose a role that can write is untouched.
- **`Mcp-Method`/`Mcp-Name` are checked whenever they are sent, not only from the revision that
  requires them.** The reason the check exists — a proxy authorising on the header while the server
  runs the body decides about a different request — does not depend on which revision is in force,
  yet the check did. Requiring the headers early would break every current client, so they are held
  to agreement rather than presence: send them and they must match, send none and nothing changes.
- **The command-line gates exit with the verdict they print.** `--validate` printed `REJECT:` and
  exited `0`, so `if server --validate "$sql"` read a refused write as permitted; `--canon` did the
  same on an error. `--verify-audit tampered.log | head -1` exited `0` as well, because a closed pipe
  was treated as "the reader has seen enough" without asking what the verdict had been — silently
  passing in the one case where the answer matters most.
- **The generated setup script can no longer be turned into arbitrary DDL.** `--print-setup-sql`
  writes SQL an operator pastes into `psql` as a superuser. A schema name went into the
  `search_path` line as a raw single-quoted literal, so `--schemas "public'; DROP DATABASE postgres; --"`
  produced a script containing a live `DROP DATABASE`. Two other sites in the same file already
  escaped correctly — the pattern was known and applied to some of them. Escaping now goes through
  one function, and names carrying a quote, a semicolon or a backslash are refused outright: the
  escaping is the fix, the character check is the second lock.
- **A truncated write-check no longer passes as a clean bill of health.** The query behind "this role
  cannot write" stops at 5 000 relations and has no `ORDER BY`, so the sample is arbitrary — yet the
  verdict ignored whether it had been truncated. A role writable only to tables outside that
  arbitrary subset was reported as a reader, and the server exposed itself to the network on the
  strength of it. Absence of a finding meant "we did not find", and it was reported as "there is
  none". The unverified case is now named as unverified.
- **Membership in a *custom* role with dangerous attributes is seen.** The check asked about eight
  built-in role names and nothing else, while role attributes stop being un-inherited the moment a
  user types `SET ROLE` — the same reasoning already written down for `NOINHERIT`, applied to a list
  and not to the rest of the database. Both found by an independent reviewer, both proved against a
  live database rather than by reading the query.
- **The version refusal carries `requested`, not only `supported`.** The finalized draft puts both in
  `data`, and the shape matters more than it looks: its backward-compatibility rules tell a client to
  recognise a *modern* server by recognising this error object. A value carried only in the message is
  a value a client cannot read — leaving it out would have made this server look legacy to exactly the
  clients that arrived speaking the new revision.
- **An unsupported protocol version is refused, not downgraded.** `MCP-Protocol-Version:
  not-a-date` used to get `200` and the oldest contract; the transport specification makes `400 Bad
  Request` a MUST here, and for good reason — the client goes on believing it negotiated something
  the server never agreed to, and nothing in the exchange says otherwise. The refusal carries the
  list of revisions the server does speak. Falling back is for a header that is absent, not one
  that disagrees.
- **The server card advertises what the server speaks.** `/.well-known/mcp/server-card.json` named
  `2025-06-18` while the server has spoken `2025-11-25` since it shipped, so a registry or an agent
  reading the card had no way to learn otherwise. It now reports the newest revision and the full
  list, and takes its version from the package manifest instead of a literal that drifts.
- **A session remembers what it negotiated.** A client that agreed on a revision at `initialize` and
  then omitted the `MCP-Protocol-Version` header used to be served the oldest contract instead.
  The transport specification allows that default only when the server has no other way to
  establish the version, and names the session as exactly that other way; the session now carries
  the negotiated revision and the header-less request is answered under it. Only a request with
  neither header nor session falls back, and it falls back to the oldest revision this server
  implements rather than to a revision it does not.
- **Two of the draft's rules are treated as security controls:** `Mcp-Method`/`Mcp-Name` must
  agree with the request body, and a mismatch is refused and audited — the headers exist so a
  gateway can authorise without parsing the body, and if the two may disagree then whatever
  authorised and whatever runs saw different requests. A protocol version we do not implement is
  refused rather than silently served under a contract nobody agreed to.
- **The audit notices being shortened, not only altered:** a hash chain proves entries were not
  rewritten, but a log with its tail cut off is internally consistent and recomputing it finds
  nothing wrong — the previous code even carried a comment claiming otherwise, while reading its
  resume state from the very file it was guarding. A sidecar `<log>.hwm` now records the last
  sequence number and hash the server wrote, updated only after the entry is durably appended, and
  a mismatch at startup is reported: entries missing from the end, a rewritten last entry, or a log
  that has gone. Separately, a missing audit file and an unreadable one no longer share a code path
  — deleting the trail used to be indistinguishable from a first run.
- **The catalog path streams:** `describe_table`, `list_tables`, `explain_query` and the other
  non-SELECT tools buffered every row before the byte ceiling was applied, so the ceiling trimmed
  the answer while the peak stayed unbounded. They now stream through a portal like the query path
  and stop at the limit.
- **Signed releases:** every artefact is signed with Sigstore keyless signing, verifiable with
  `cosign verify-blob` against the workflow identity; public releases additionally carry SLSA
  build provenance. Release actions are pinned to commit hashes, not moving tags.
- **Index tuning without write access:** `simulate_index` uses hypopg to ask the planner what a
  query would cost if an index existed, then throws the hypothesis away. The tool takes a table and
  columns rather than DDL, and builds the definition from catalogue-verified, PostgreSQL-quoted
  identifiers.
- **One authorisation policy, not one per mechanism:** the same methods require credentials whether
  the deployment uses a shared token or OAuth. `resources/read` and `resources/list` need a read
  scope, because table and column names are data. The single exception is `server/discover`, which
  the specification expects clients to probe before they know whether a token is wanted — and which
  therefore never carries the security posture when authentication is configured.
- **Nothing hidden in a statement:** characters that are invisible, or that look like a space
  without being one, are refused outside string literals — `setval\u{2060}(...)` reads as `setval(`
  to a person and parses as something else, which is how a write function walks past a rule that
  names it. Inside a literal they are left alone, because a zero-width joiner is how emoji are
  built and honest queries contain them. Refused rather than stripped: editing the statement would
  mean validating one text and executing another.
- **Read-only, enforced three ways:** every query runs inside an explicit
  `BEGIN TRANSACTION READ ONLY` that is always rolled back, so nothing this server does
  can ever be committed — on top of the AST validation and the session flag.
- **Read-only, enforced twice:** SQL parsed to an AST (`sqlparser`) — only
  `SELECT`/`WITH`/`EXPLAIN`/`SHOW` pass, multi-statement rejected at the *token*
  level (no parser grammar can swallow a trailing statement), and the read-only
  rules are applied to **every** query node, including derived tables and
  subqueries — plus the DB session set `default_transaction_read_only = on`.
- **Canonical-form gate:** the exact text sent to the database is re-validated
  before execution, so the server can never validate one statement and run another.
- **Deterministic fuzz harness** (`--fuzz`): the corpus of known writes is mutated
  with semantics-preserving transformations (comments, whitespace, case,
  dollar-quoting, invisible Unicode, parentheses); a mutant that becomes allowed,
  a panic, or an unsafe canonical form fails the build.
- **Anti-DoS:** a per-client token-bucket rate limit applied *before* token
  verification (so a flood of bad tokens cannot burn CPU on signature checks),
  a concurrency cap, enforced `statement_timeout` + `idle_in_transaction_session_timeout`,
  auto-injected `LIMIT`, and an `EXPLAIN (FORMAT JSON)` cost guard that rejects
  expensive plans before execution.
- **Audit verification built in:** `--verify-audit <file>` walks the chain with the same code
  that wrote it, names the first modified line, spots removed entries through a sequence gap,
  verifies across key rotations, and prints the last hash as an off-host anchor
  (`--expect-last` then catches a truncated or wiped log). A tamper-evident log you cannot
  check is a claim, not a control — and one that hides its own limits is worse.
- **TLS to PostgreSQL** (rustls, no OpenSSL): accepts every `sslmode` a cloud provider hands you
  (`require`, `verify-ca`, `verify-full`, `allow`), honours it, always verifies the
  server certificate, and accepts a private CA bundle via `MCP_SSLROOTCERT`.
- **Fair-use limits:** per-client request rate *and* a cap on concurrent in-flight
  requests, so one client cannot occupy the whole connection pool with slow queries.
- **Honest results:** `truncated` / `appliedLimit` are reported, `numeric` keeps full
  precision, and the untrusted-output block is escaped without altering the data.
- **Prompt-injection aware:** row data wrapped in a `trusted="false"` provenance
  block with delimiters escaped. Optional MCP `structuredContent`
  (`MCP_STRUCTURED_CONTENT=1`) carries the same provenance marker inside the object,
  because a client reading structured output never sees the text block.
- **Written for agent callers:** every tool has a `title`, the full 2025-06-18 annotation
  set, and a description that states its limits up front — the row cap, the `offset`
  needed to page past it, that `description` is null until somebody writes a
  `COMMENT ON`, and which of `top_queries`/`explain_query` answers which question.
- **Diagnostics that mean what they say:** index duplicates are grouped by the actual
  partial-index predicate and uniqueness (indexes over disjoint rows are no longer
  called duplicates, and a `UNIQUE` index is never offered up as a redundant copy);
  connection counts are scoped to the current database; an abandoned transaction is
  reported as idle-in-transaction rather than as a multi-hour running query; every check
  respects the caller's table privileges; and sequences the role cannot read are declared
  instead of silently dropped from the results.
- **No schema leaks:** database errors mapped to structured, non-leaking messages.
- **OAuth 2.1** (RS256 JWT: signature + `exp` + `aud` + `iss` + scope), optional.
- **Tamper-evident audit log** (hash-chained), **Prometheus `/metrics`**,
  **`/health` + `/ready`** probes.
- **Transports:** Streamable HTTP + stdio. Ships as a distroless, non-root container.
- **Sensitive-column redaction** (`MCP_REDACT_COLUMNS`): values masked in results and the column
  refused if referenced under any alias or expression.
- **Shared bearer token** (`MCP_BEARER_TOKEN`) for deployments without an identity provider.
- **Operational tools**: `explain_query` (optionally with real timings), `database_health`,
  `analyze_indexes`, `top_queries`.
- **Configurable** query timeout, `search_path`, and a password read from a file rather than the
  connection string.
- **Several databases from one server** (`MCP_DATABASE_URLS`) — every tool takes an optional
  `database`, resources span all connections and their URIs carry the database name, so a
  production and a development connection can never be confused.
- **Schema as MCP resources** — every table and view is readable as
  `postgres:///<schema>/<table>/schema`, matching what the deprecated server offered and adding
  comments, primary keys and foreign keys.
- Tools: `query`, `list_schemas`, `list_tables`, `describe_table` (parameterized).
  `describe_table` surfaces `COMMENT ON` documentation, primary keys and defaults —
  the cheapest available cure for a model guessing what a column means.
- **Session lifecycle** per Streamable HTTP: sessions are issued on `initialize`, unknown
  or expired ids get `404`, and `DELETE /mcp` terminates a session explicitly.
