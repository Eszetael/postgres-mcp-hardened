//! Query validator — the security core.
//! We trust the AST (sqlparser), not regexes: comments and obfuscation disappear when the tree is built.
use once_cell::sync::Lazy;
use sqlparser::ast::{
    BinaryOperator, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, GroupByExpr,
    InTarget, Join, JoinConstraint, JoinOperator, LimitClause, ObjectName, OrderBy, OrderByKind,
    Query, SelectItem, SetExpr, Statement, TableAlias, TableFactor, TableWithJoins, Value, Visit,
    Visitor,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};
use std::fmt;
use std::ops::ControlFlow;

/// Deliberately not a legal SQL identifier, so nothing can allowlist it by accident.
const UNREADABLE_NAME: &str = "<unreadable name part>";

/// The last part of a qualified name, lowercased — or `None` when the parser did not model it as
/// an identifier at all.
///
/// `sqlparser` 0.62 introduced `ObjectNamePart::Function`: a name part that is a *function call*
/// returning an identifier. Older versions could not represent that, so this file was written
/// assuming every part is an `Ident`. It cannot assume that any more, and the difference matters
/// more than it looks — every rule here reasons about a name: side-effect functions, denied
/// families, the redaction list, the surface allowlist. Skipping a part we cannot read would let a
/// name expressed as a function walk past all of them, which is the same shape as the bypasses
/// that have already beaten this validator four times.
///
/// Callers must treat `None` as "unreadable, therefore refuse", never as "nothing to check".
fn last_part_name(name: &ObjectName) -> Option<String> {
    Some(name.0.last()?.as_ident()?.value.to_lowercase())
}

/// True when any part of the name is something other than a plain identifier.
fn name_has_unreadable_part(name: &ObjectName) -> bool {
    name.0.iter().any(|p| p.as_ident().is_none())
}

/// Hard cap on SQL length — rejects pathologically long input (defence against stack overflow from
/// very deep or long nesting; no legitimate MCP query comes near this size).
const MAX_SQL_LEN: usize = 100_000;
/// Parser recursion limit — deep nesting yields RecursionLimitExceeded (caught), not an overflow.
const PARSE_RECURSION_LIMIT: usize = 64;

#[derive(Debug, PartialEq)]
pub enum ValidationError {
    NotParseable(String),
    MultiStatement,
    NotReadOnly(String),
    /// A column the operator declared sensitive was referenced.
    Redacted(String),
    /// A construct that would carry a redacted column past the name-based checks.
    RedactionEvasion(String),
    /// A constant the planner would materialise into something this server could never return.
    /// Separate from `NotReadOnly` because it is not about writing: telling an operator that
    /// `repeat('x', 100000000)` is "a non-read-only statement" sends them looking for the write.
    OversizedConstant(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedConstant(m) => write!(f, "{}", m),
            Self::NotParseable(e) => write!(f, "SQL parse error: {}", e),
            Self::MultiStatement => write!(f, "multiple statements are forbidden"),
            Self::NotReadOnly(s) => write!(f, "non-read-only statement: {}", s),
            Self::Redacted(c) => write!(
                f,
                "column {} is redacted by configuration and cannot be referenced",
                c
            ),
            Self::RedactionEvasion(what) => write!(
                f,
                "{} — while MCP_REDACT_COLUMNS is configured this is refused, because it would carry \
                 a redacted value past a check that matches on column names. Select the columns you \
                 need explicitly",
                what
            ),
        }
    }
}

fn parse(sql: &str) -> Result<Vec<Statement>, ValidationError> {
    if sql.len() > MAX_SQL_LEN {
        return Err(ValidationError::NotParseable(format!(
            "SQL too long ({} bytes, limit {})",
            sql.len(),
            MAX_SQL_LEN
        )));
    }
    Parser::new(&PostgreSqlDialect {})
        .with_recursion_limit(PARSE_RECURSION_LIMIT)
        .try_with_sql(sql)
        .and_then(|mut p| p.parse_statements())
        .map_err(|e| ValidationError::NotParseable(e.to_string()))
}

/// ONLY allowed: Query (SELECT/WITH), EXPLAIN, SHOW*. Everything else is rejected. No multi-statement.
pub fn validate_readonly(sql: &str) -> Result<(), ValidationError> {
    // 0. Multi-statement detection on TOKENS, before trusting how the parser split the input. Some
    //    sqlparser grammars (e.g. `SHOW <variable>`) swallow the rest of the input as part of their own
    //    statement — then `ast.len() == 1` despite a `;` in the middle, and the concatenated text would
    //    reach the database. The tokenizer understands literals and comments, so `SELECT ';'` is safe.
    if has_trailing_statement(sql) {
        return Err(ValidationError::MultiStatement);
    }
    let ast = match parse(sql) {
        Ok(a) => a,
        // A statement our parser does not know is still refused — but say WHY correctly. Telling a
        // user "SQL parse error" for `REFRESH MATERIALIZED VIEW` sends them hunting for a typo,
        // when the real answer is that this server never performs writes.
        Err(e) => {
            return Err(match leading_write_keyword(sql) {
                Some(kw) => ValidationError::NotReadOnly(format!("{} is a write operation", kw)),
                None => e,
            })
        }
    };
    if ast.len() > 1 {
        return Err(ValidationError::MultiStatement);
    }
    if ast.is_empty() {
        return Err(ValidationError::NotParseable("empty statement".into()));
    }
    // 0. Nothing invisible outside a literal. Before any rule that reasons about a name, because
    //    every one of them compares text a hidden character can quietly change.
    reject_invisible_outside_literals(sql)?;
    // 0. No comment glued to an operator. sqlparser lexes `###/**/` and `>--` as one operator, while
    //    PostgreSQL ends the operator where `/*` or `--` begins and reads the rest as a comment: the
    //    operator checks then looked up a name that exists nowhere (`1 ###/**/ 1` ran `###`), and a
    //    `--` comments out whatever this server puts after it on the same line. Found by the fuzzer
    //    in the 0.1.12 review round.
    reject_comment_in_operator(sql)?;
    // 1. The statement shape must be purely read-only (SELECT/WITH/EXPLAIN/SHOW).
    structural_readonly(&ast[0])?;
    // `ORDER BY x USING OPERATOR(s.op)`: sqlparser 0.63 parses it (0.62 did not), and it calls the
    // operator's function on every comparison of the sort. One outside pg_catalog is refused
    // always, with or without a surface (R15 of the 0.1.12 review).
    if let Some((op, schema)) = order_by_using_operators(sql)
        .into_iter()
        .find_map(|(o, s)| s.filter(|s| s != "pg_catalog").map(|s| (o, s)))
    {
        return Err(ValidationError::NotReadOnly(format!(
            "ORDER BY ... USING OPERATOR({schema}.{op}) sorts with an operator outside pg_catalog, \
             whose function this server cannot see inside"
        )));
    }
    // 2. Defence in depth: functions with SIDE EFFECTS (setval, dblink_exec, lo_export, pg_read_file…).
    //    We scan the AST (Expr::Function nodes and relation/table-function names in FROM), NOT the text —
    //    we read `ident.value`, so how a literal is rendered (quotes, $$…$$, E'…') and where comments sit
    //    is irrelevant. A text-based scan was defeated three times (quoting → dollar-quote → E-string);
    //    moving to the AST eliminates that entire class of bypass.
    // 3. Structural defence in depth: the same rules as for the top-level Query, applied to EVERY Query
    //    node in the tree (derived tables, subqueries in WHERE, CTEs inside subqueries). Checking only
    //    the top level let `SELECT * FROM (SELECT ... FOR UPDATE) t` and writable CTEs hidden one level
    //    down slip through.
    // The whole-row check needs the names in FROM before the projection is examined, and the visitor
    // walks the projection first — hence a separate collecting pass. It runs only when redaction is
    // configured, so the common path is unchanged.
    let row_refs = if redaction_configured() {
        let mut c = RowRefCollector::default();
        let _ = ast[0].visit(&mut c);
        c.names
    } else {
        std::collections::HashSet::new()
    };
    let mut scanner = SecurityScanner {
        hit: None,
        redacted: None,
        redaction_on: !row_refs.is_empty() || redaction_configured(),
        row_refs,
        evasion: None,
        oversized: None,
        folded: FoldedTotal::default(),
        body_selects: Vec::new(),
    };
    let scope = ConstantCteScope::enter(&ast[0]);
    let _ = ast[0].visit(&mut scanner);
    drop(scope);
    if let Some(m) = scanner.oversized {
        return Err(ValidationError::OversizedConstant(m));
    }
    if let Some(c) = scanner.redacted {
        return Err(ValidationError::Redacted(c));
    }
    // A view runs with its owner's privileges, so a view over a redacted column hands the value out
    // under another name (`SELECT s FROM v` where `s` is `ssn`), or answers a WHERE about it. Refused
    // whole, whatever the query selects from it; `security_invoker` views included, which is simpler
    // than proving the role's own privileges would stop it.
    if let Some(v) = names_derived_view(&ast) {
        return Err(ValidationError::RedactionEvasion(format!(
            "the {} reads the redacted column {}, so querying it would carry that value out under \
             another name",
            v.place, v.source
        )));
    }
    if let Some(e) = scanner.evasion {
        return Err(ValidationError::RedactionEvasion(e));
    }
    if let Some(f) = scanner.hit {
        return Err(ValidationError::NotReadOnly(f));
    }
    Ok(())
}

/// The leading keyword when it is unmistakably a write/maintenance command. Used only to explain a
/// rejection better — the rejection itself already happened, this just replaces a misleading message.
fn leading_write_keyword(sql: &str) -> Option<&'static str> {
    const WRITE_KEYWORDS: &[&str] = &[
        "REFRESH",
        "CLUSTER",
        "VACUUM",
        "ANALYZE",
        "REINDEX",
        "CHECKPOINT",
        "LOCK",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "SECURITY",
        "LISTEN",
        "UNLISTEN",
        "NOTIFY",
        "DISCARD",
        "RESET",
        "DEALLOCATE",
        "PREPARE",
        "EXECUTE",
        "DECLARE",
        "FETCH",
        "MOVE",
        "CLOSE",
        "COPY",
        "IMPORT",
        "CALL",
        "DO",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
        "SET",
        "ALTER",
        "CREATE",
        "DROP",
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "COMMENT",
        "REASSIGN",
    ];
    let first = sql
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()?
        .to_ascii_uppercase();
    WRITE_KEYWORDS.iter().find(|k| **k == first).copied()
}

/// Characters that are invisible when rendered but change what the parser sees.
///
/// Refused rather than stripped. Stripping would mean validating one text and executing another,
/// which is the exact split the canonical-form gate exists to prevent.
fn is_invisible(c: char) -> bool {
    // Control characters, except the four that are ordinary SQL whitespace. A newline in a query is
    // formatting; a NUL or a backspace in an identifier is someone making two readers disagree.
    if c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\u{000B}' | '\u{000C}') {
        return true;
    }
    // Whitespace that is not the whitespace SQL means. U+00A0 renders as a space, is NOT treated as
    // one by the tokenizer, and therefore turns `lowrite` into an identifier that no rule about
    // `lowrite` will ever match. Same for U+2007, U+202F, U+3000 and the rest of the family. This is
    // a rule rather than a list on purpose: it asks the standard library's Unicode tables instead of
    // enumerating what a fuzz run happened to find. An enumeration is complete only until the next
    // character along.
    if c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{000B}' | '\u{000C}') {
        return true;
    }
    matches!(c,
        // Unicode category Cf (Format) — the whole category, not the handful that showed up in a
        // fuzz run. Enumerating what an attacker has already used is how you get a second finding
        // with the next character along; the fuzz harness found three of these one after another.
        '\u{00AD}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061C}'
        | '\u{06DD}'
        | '\u{070F}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08E2}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{110BD}'
        | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}'
        // Tag characters. They render as nothing at all and can spell out a whole word invisibly —
        // this is what hid `pg_read_file` and `pg_notify` from the rules that name them.
        | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}'
        // Variation selectors: no glyph of their own, and legal inside an identifier as far as the
        // tokenizer is concerned.
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{E0100}'..='\u{E01EF}'
        // Characters that render as nothing without being FORMAT characters, so neither the Cf list
        // above nor `is_whitespace` catches them. An independent review named these; a live
        // PostgreSQL then showed none of them is an escape route — `setval\u{3164}` is simply a
        // function that does not exist, and the database says so. They are refused anyway, because
        // the claim we make is that a statement contains nothing a reader cannot see, and the
        // reader we care about includes a person looking at the audit log.
        | '\u{115F}' | '\u{1160}'   // Hangul choseong/jungseong fillers
        | '\u{3164}'                // Hangul filler
        | '\u{FFA0}'                // halfwidth Hangul filler
        | '\u{2800}'                // braille pattern blank
        | '\u{17B4}' | '\u{17B5}'   // Khmer inherent vowels, invisible in most fonts
    )
}

/// Refuses invisible characters anywhere they are not data.
///
/// Inside a string literal they may legitimately be data — a zero-width joiner is how emoji
/// sequences are built, and refusing those would reject honest queries. Anywhere else they have no
/// purpose except to make two readers disagree about the same text: `setval\u{2060}(...)` looks
/// like `setval(` to a person and parses as something else, which is how a side-effect function
/// walked past the rule that names it.
///
/// The exempt list is the literal token kinds, deliberately, so that a token variant added by a
/// future parser version falls through to being CHECKED. A new literal kind would then produce a
/// false rejection — annoying, visible, fixable. The other direction would produce a bypass.
fn reject_invisible_outside_literals(sql: &str) -> Result<(), ValidationError> {
    if !sql.chars().any(is_invisible) {
        return Ok(()); // the overwhelmingly common case, one scan, no tokenising
    }
    let tokens = match Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize() {
        Ok(t) => t,
        // Unlexable input is rejected by the parser a moment later with a better message.
        Err(_) => return Ok(()),
    };
    for t in &tokens {
        let exempt = matches!(
            t,
            Token::SingleQuotedString(_)
                | Token::DoubleQuotedString(_)
                | Token::TripleSingleQuotedString(_)
                | Token::TripleDoubleQuotedString(_)
                | Token::DollarQuotedString(_)
                | Token::SingleQuotedByteStringLiteral(_)
                | Token::DoubleQuotedByteStringLiteral(_)
                | Token::TripleSingleQuotedByteStringLiteral(_)
                | Token::TripleDoubleQuotedByteStringLiteral(_)
                | Token::SingleQuotedRawStringLiteral(_)
                | Token::DoubleQuotedRawStringLiteral(_)
                | Token::TripleSingleQuotedRawStringLiteral(_)
                | Token::TripleDoubleQuotedRawStringLiteral(_)
                | Token::NationalStringLiteral(_)
                | Token::EscapedStringLiteral(_)
                | Token::UnicodeStringLiteral(_)
                | Token::HexStringLiteral(_)
        );
        if exempt {
            continue;
        }
        if let Some(c) = t.to_string().chars().find(|c| is_invisible(*c)) {
            return Err(ValidationError::NotReadOnly(format!(
                "character U+{:04X} outside a string literal — invisible or a space that is not a \
                 space, refused because it makes the text a reader sees and the text the parser \
                 sees disagree",
                c as u32
            )));
        }
    }
    Ok(())
}

/// See the call site: an operator token that contains `/*` or `--` means two different statements
/// to sqlparser and to PostgreSQL.
fn reject_comment_in_operator(sql: &str) -> Result<(), ValidationError> {
    let Ok(tokens) = Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize() else {
        return Ok(()); // unlexable input is rejected by the parser
    };
    for t in &tokens {
        let Token::CustomBinaryOperator(text) = t else {
            continue;
        };
        if text.contains("/*") || text.contains("--") {
            return Err(ValidationError::NotParseable(format!(
                "the operator {text:?} runs into a comment; PostgreSQL would end the operator where \
                 the comment starts and read the rest differently. Put a space before the comment"
            )));
        }
    }
    Ok(())
}

/// Is there a `;` outside literals and comments with any further token after it?
/// The sqlparser tokenizer shares the parser lexis, so quoting cannot be used to sneak past this.
fn has_trailing_statement(sql: &str) -> bool {
    let tokens = match Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize() {
        Ok(t) => t,
        Err(_) => return false, // niepoprawna leksyka → i tak padnie na parse
    };
    let mut seen_semicolon = false;
    for t in tokens {
        match t {
            Token::Whitespace(_) => {}
            Token::SemiColon => seen_semicolon = true,
            _ if seen_semicolon => return true,
            _ => {}
        }
    }
    false
}

/// Is the top-level statement a Query (SELECT/WITH/VALUES/TABLE)? Used by the fuzzer to check the
/// cost-routing invariant (a Query must canonicalise to a row query, or it bypasses the cost guard).
pub fn is_query_stmt(sql: &str) -> bool {
    matches!(parse(sql).as_deref(), Ok([Statement::Query(_)]))
}

/// The text of a string literal, in every spelling that carries one, so the list of variants lives
/// in one place. `U&'..'` is returned undecoded; the scanner refuses that spelling before it gets here
/// when redaction is on, so the undecoded text is never matched against a column name.
fn string_literal_text(v: &Value) -> Option<&str> {
    match v {
        Value::SingleQuotedString(s)
        | Value::EscapedStringLiteral(s)
        | Value::NationalStringLiteral(s)
        | Value::DoubleQuotedString(s)
        | Value::UnicodeStringLiteral(s) => Some(s),
        Value::DollarQuotedString(d) => Some(&d.value),
        _ => None,
    }
}

/// Does a query body hand back `*` (or `t.*`) columns? Fail-closed: a body this does not recognise
/// counts as yes. `TABLE t` is `SELECT * FROM t`, and it carries its name as a plain `String`, so
/// `RowRefCollector` never saw it either; refusing it here is what covers that route under redaction.
fn projects_wildcard(se: &SetExpr) -> bool {
    match se {
        SetExpr::Select(s) => s.projection.iter().any(|i| {
            matches!(
                i,
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..)
            )
        }),
        SetExpr::Query(q) => projects_wildcard(&q.body),
        SetExpr::SetOperation { left, right, .. } => {
            projects_wildcard(left) || projects_wildcard(right)
        }
        SetExpr::Values(_) => false,
        _ => true,
    }
}

fn is_number_literal(e: &Expr) -> bool {
    matches!(e, Expr::Value(vs) if matches!(vs.value, Value::Number(..)))
}

/// Walks the AST and detects a denylisted function by the NAME IN THE TREE (Expr::Function and
/// relation/table-function names), regardless of how literals or comments are rendered as text —
/// and checks the read-only shape of EVERY Query node, not just the top level.
struct SecurityScanner {
    hit: Option<String>,
    redacted: Option<String>,
    /// Table names and aliases in this statement, lower-cased. Only collected when redaction is on.
    row_refs: std::collections::HashSet<String>,
    oversized: Option<String>,
    folded: FoldedTotal,
    /// For each query being walked, its body when that is a plain SELECT (see `pre_visit_query`).
    body_selects: Vec<Option<usize>>,
    evasion: Option<String>,
    redaction_on: bool,
}

/// A column alias list renames columns BY POSITION, so `(SELECT * FROM staff) AS x(c1, …, c9, …)`
/// hands back the ninth column under the name `c9`. The redacted name never appears in the statement
/// and never appears as a key in the result, so neither the reference check nor the masking has
/// anything to match. Refused while redaction is configured — there is no way to tell which position
/// is which without the catalog, and guessing wrong here means handing over the secret.
fn alias_renames_columns(alias: Option<&TableAlias>) -> bool {
    alias.is_some_and(|a| !a.columns.is_empty())
}
impl SecurityScanner {
    /// `TABLE x` as a query body or a set-operation branch is `SELECT * FROM x`, but the parser keeps
    /// its name as two `String`s, not an `ObjectName`, so `pre_visit_relation` never ran for it:
    /// `SELECT 1 UNION ALL TABLE pg_largeobject` was allowed while `SELECT * FROM pg_largeobject`
    /// was refused as raw storage. The same two rules are applied here.
    fn table_branches(&mut self, se: &SetExpr) -> ControlFlow<()> {
        match se {
            SetExpr::Table(t) => {
                // `Ident` since sqlparser 0.64 (a `String` before); `.value` is the name as written,
                // without quotes, which is what the comparisons below were always made against.
                let Some(table) = t.table_name.as_ref().map(|i| i.value.as_str()) else {
                    self.hit =
                        Some("a TABLE statement with no readable name — refused unread".into());
                    return ControlFlow::Break(());
                };
                let parts: Vec<String> = t
                    .schema_name
                    .iter()
                    .map(|s| s.value.to_lowercase())
                    .chain([table.to_lowercase()])
                    .collect();
                if let Some(r) = raw_storage_parts(&parts) {
                    self.hit = Some(format!(
                        "raw-storage relation: {} — it holds physical storage rather than columns, \
                         so column controls (redaction, projection) cannot inspect it",
                        r
                    ));
                    return ControlFlow::Break(());
                }
                let lowered = table.to_lowercase();
                match classify_function(&lowered) {
                    FnVerdict::SideEffect => {
                        self.hit = Some(format!("side-effect function: {}", lowered));
                        return ControlFlow::Break(());
                    }
                    FnVerdict::ServerConfig => {
                        self.hit = Some(server_config_refusal(&lowered));
                        return ControlFlow::Break(());
                    }
                    _ => {}
                }
                ControlFlow::Continue(())
            }
            SetExpr::Query(q) => self.table_branches(&q.body),
            SetExpr::SetOperation { left, right, .. } => {
                self.table_branches(left)?;
                self.table_branches(right)
            }
            _ => ControlFlow::Continue(()),
        }
    }

    /// Redaction masks a value by the KEY it comes back under, so what has to be closed is every way
    /// of moving a column to a key the operator did not list.
    ///
    /// A set operation takes its column names from the FIRST branch and matches the rest by position:
    /// `SELECT 0 AS a, 'x' AS b, 'y' AS c UNION ALL SELECT * FROM staff` returned the password column
    /// under the name `c`. `INTERSECT` and `EXCEPT` do not move the value but answer "is this value
    /// in the column" as a row count. `ORDER BY 3` and `GROUP BY 3` over a `*` name a column that
    /// the statement never writes. All of it is refused while redaction is on and a `*` is involved;
    /// naming the columns instead is the price, and the message says so.
    fn positional_evasion(&mut self, q: &Query) -> ControlFlow<()> {
        if !self.redaction_on {
            return ControlFlow::Continue(());
        }
        if let SetExpr::SetOperation { left, right, .. } = q.body.as_ref() {
            if projects_wildcard(left) || projects_wildcard(right) {
                self.evasion = Some(
                    "`*` inside UNION/INTERSECT/EXCEPT — a set operation matches columns by \
                     position and takes their names from the first branch, so a redacted column \
                     would come back under another name (name the columns instead)"
                        .into(),
                );
                return ControlFlow::Break(());
            }
        }
        if !projects_wildcard(&q.body) {
            return ControlFlow::Continue(());
        }
        if let Some(OrderBy {
            kind: OrderByKind::Expressions(exprs),
            ..
        }) = &q.order_by
        {
            if exprs.iter().any(|o| is_number_literal(&o.expr)) {
                self.evasion = Some(
                    "ORDER BY <position> together with `*` — it orders by a column that is never \
                     named (name the columns instead)"
                        .into(),
                );
                return ControlFlow::Break(());
            }
        }
        if let SetExpr::Select(s) = q.body.as_ref() {
            // Same idea as ORDER BY <position>: `DISTINCT ON (3)` keeps one row per value of a column
            // the statement never names, and which row survives is an answer about that column.
            if let Some(Distinct::On(exprs)) = &s.distinct {
                if exprs.iter().any(is_number_literal) {
                    self.evasion = Some(
                        "DISTINCT ON (<position>) together with `*` — it deduplicates by a column \
                         that is never named (name the columns instead)"
                            .into(),
                    );
                    return ControlFlow::Break(());
                }
            }
            if let GroupByExpr::Expressions(exprs, _) = &s.group_by {
                if exprs.iter().any(is_number_literal) {
                    self.evasion = Some(
                        "GROUP BY <position> together with `*` — it groups by a column that is \
                         never named (name the columns instead)"
                            .into(),
                    );
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    }

    /// A join can name a redacted column without ever writing it as an expression.
    ///
    /// `SELECT count(*) FROM people JOIN (SELECT '123-45-6789' AS ssn) g USING (ssn)` was ALLOWED
    /// until 0.1.8, and it is a working equality oracle: the count says whether that value is in the
    /// table. Unlike the reads that go *underneath* columns (raw pages, planner statistics, TOAST),
    /// this one needs no privileges at all — an ordinary least-privilege reader can run it.
    ///
    /// The column list of `USING` is a `Vec<Ident>` inside `JoinConstraint`, not an `Expr`, so
    /// `pre_visit_expr` never saw it. `NATURAL JOIN` is worse: it names nothing, and which columns
    /// it joins on depends on the schema, which this validator does not have. Both are refused while
    /// redaction is configured. A natural join is a poor idea in a generated query anyway, because
    /// adding a column to a table silently changes what it means.
    ///
    /// Every join of the query's own body is read, not only those of a top-level SELECT: a branch
    /// of a set operation is a SELECT that is not a query of its own, and `(a JOIN b USING (ssn))`
    /// is a join inside a table factor. Both walked past this check until 0.1.13 (found while
    /// adding the `USING (..) AS alias` form of sqlparser 0.64).
    fn join_constraint_evasion(&mut self, q: &Query) -> ControlFlow<()> {
        if !self.redaction_on {
            return ControlFlow::Continue(());
        }
        let mut joins = Vec::new();
        joins_in_body(&q.body, &mut joins);
        for join in joins {
            let Some(constraint) = join_constraint(&join.join_operator) else {
                self.evasion = Some(
                    "a join kind PostgreSQL does not have, refused because no rule here \
                     was written for it while redaction is configured"
                        .into(),
                );
                return ControlFlow::Break(());
            };
            // No `_` arm here either. sqlparser 0.64 added `USING (..) AS alias` (PostgreSQL 14's
            // join_using_alias) as a variant of its own, and the `_ => {}` this match had would
            // have let `JOIN g USING (ssn) AS j` past the rule that `JOIN g USING (ssn)` meets.
            match constraint {
                JoinConstraint::Using(cols) | JoinConstraint::UsingAlias(cols, _) => {
                    for c in cols {
                        // An unreadable part is refused, like everywhere else in this file.
                        let n = last_part_name(c).unwrap_or_else(|| UNREADABLE_NAME.to_string());
                        if n == UNREADABLE_NAME {
                            self.evasion = Some("a USING column whose name cannot be read".into());
                            return ControlFlow::Break(());
                        }
                        if is_redacted(&n) {
                            self.evasion = Some(format!(
                                "joining on the redacted column `{}` with USING — the join \
                                 answers whether a value is present without ever selecting it",
                                n
                            ));
                            return ControlFlow::Break(());
                        }
                    }
                }
                JoinConstraint::Natural => {
                    self.evasion = Some(
                        "a NATURAL JOIN while redaction is configured — the columns it joins \
                         on are decided by the schema, so it can silently join on a redacted \
                         one"
                        .into(),
                    );
                    return ControlFlow::Break(());
                }
                // `ON` is an expression and goes through `pre_visit_expr`; a join without a
                // constraint (CROSS JOIN) names no column.
                JoinConstraint::On(_) | JoinConstraint::None => {}
            }
        }
        ControlFlow::Continue(())
    }
}

/// The constraint of a join PostgreSQL has, or `None` for a kind it does not have.
///
/// No `_` arm, and `None` is refused rather than skipped by the caller: the old `_ => continue`
/// meant a join kind added by a parser upgrade was waved through the very check that reads join
/// constraints, so the upgrade has to stop the build here and an unwritten rule must refuse.
fn join_constraint(op: &JoinOperator) -> Option<&JoinConstraint> {
    match op {
        JoinOperator::Join(c)
        | JoinOperator::Inner(c)
        | JoinOperator::Left(c)
        | JoinOperator::LeftOuter(c)
        | JoinOperator::Right(c)
        | JoinOperator::RightOuter(c)
        | JoinOperator::FullOuter(c)
        | JoinOperator::Semi(c)
        | JoinOperator::LeftSemi(c)
        | JoinOperator::RightSemi(c)
        | JoinOperator::Anti(c)
        | JoinOperator::LeftAnti(c)
        | JoinOperator::RightAnti(c)
        | JoinOperator::CrossJoin(c)
        | JoinOperator::StraightJoin(c) => Some(c),
        JoinOperator::CrossApply
        | JoinOperator::OuterApply
        | JoinOperator::AsOf { .. }
        | JoinOperator::ArrayJoin
        | JoinOperator::LeftArrayJoin
        | JoinOperator::InnerArrayJoin => None,
    }
}

/// The joins written in a query body, without descending into a nested query (that one is visited
/// as a query of its own): each SELECT of a set operation, and the joins inside a parenthesised
/// `(a JOIN b ...)` in any FROM item.
fn joins_in_body<'a>(se: &'a SetExpr, out: &mut Vec<&'a Join>) {
    match se {
        SetExpr::Select(sel) => {
            for twj in &sel.from {
                joins_in_from(twj, out);
            }
        }
        SetExpr::SetOperation { left, right, .. } => {
            joins_in_body(left, out);
            joins_in_body(right, out);
        }
        // A nested query gets its own `pre_visit_query`; VALUES and TABLE have no joins; the
        // writes are refused by `setexpr_is_readonly` before any of this matters.
        SetExpr::Query(_)
        | SetExpr::Values(_)
        | SetExpr::Table(_)
        | SetExpr::Insert(_)
        | SetExpr::Update(_)
        | SetExpr::Delete(_)
        | SetExpr::Merge(_) => {}
    }
}

fn joins_in_from<'a>(twj: &'a TableWithJoins, out: &mut Vec<&'a Join>) {
    joins_in_factor(&twj.relation, out);
    for j in &twj.joins {
        out.push(j);
        joins_in_factor(&j.relation, out);
    }
}

fn joins_in_factor<'a>(tf: &'a TableFactor, out: &mut Vec<&'a Join>) {
    if let TableFactor::NestedJoin {
        table_with_joins, ..
    } = tf
    {
        joins_in_from(table_with_joins, out);
    }
}

/// The folded constants of one statement, added up. Each stays under the result cap on its own in
/// `SELECT repeat('x', 8000000), repeat('x', 8000000), ...`, and four thousand of them fit in the
/// 100 kB a statement may have: the planner builds them all. So does `length(repeat('x', 5000000))`,
/// whose result is a number: every intermediate value is built and kept while planning, so every
/// constant node counts, except parentheses and a collation, which build nothing, and a cast, which
/// counts only what it adds. The limit is `FOLDED_TOTAL_CAP`: each value is already held to the
/// result cap, so this only has to stop the multiplication, not a value someone could have had.
const FOLDED_TOTAL_CAP: u64 = 4 * crate::db::MAX_RESULT_BYTES as u64;

#[derive(Default)]
struct FoldedTotal {
    bytes: u64,
}

impl FoldedTotal {
    fn add(&mut self, expr: &Expr, bytes: u64) -> Option<String> {
        let built = match expr {
            Expr::Nested(_) | Expr::Collate { .. } => 0,
            Expr::Cast { expr: inner, .. } => match size_of(inner) {
                Ok(Sz::Bytes(i)) => bytes.saturating_sub(i),
                _ => bytes,
            },
            _ => bytes,
        };
        self.add_bytes(built)
    }
    fn add_bytes(&mut self, built: u64) -> Option<String> {
        self.bytes = self.bytes.saturating_add(built);
        (self.bytes > FOLDED_TOTAL_CAP).then(|| {
            format!(
                "constant expressions that together fold to about {} MB, past the {} MB this \
                 server lets one statement have PostgreSQL build during planning, before any \
                 limit here applies",
                self.bytes / 1_048_576,
                FOLDED_TOTAL_CAP / 1_048_576
            )
        })
    }
}

impl Visitor for SecurityScanner {
    type Break = ();
    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
        // The scopes column references are sized in (`ColDef`): the CTEs now, the FROM of each
        // SELECT when it is reached. A plain SELECT body keeps its scope until the query's
        // ORDER BY and LIMIT have been walked, since those can name its columns too.
        if let Some(w) = &q.with {
            push_cte_frame(w);
        }
        self.body_selects.push(match q.body.as_ref() {
            SetExpr::Select(sel) => Some(sel.as_ref() as *const sqlparser::ast::Select as usize),
            _ => None,
        });
        self.table_branches(&q.body)?;
        if self.redaction_on {
            if let Some(w) = &q.with {
                for cte in &w.cte_tables {
                    if !cte.alias.columns.is_empty() {
                        self.evasion = Some(format!(
                            "renaming columns by position in the CTE `{}`",
                            cte.alias.name
                        ));
                        return ControlFlow::Break(());
                    }
                }
            }
        }
        // FOR UPDATE/SHARE and data-modifying CTE / SELECT INTO at any depth.
        if !q.locks.is_empty() {
            self.hit = Some("row locks (FOR UPDATE/SHARE) in subquery".into());
            return ControlFlow::Break(());
        }
        if !setexpr_is_readonly(&q.body) {
            self.hit = Some("non-read-only subquery (data-modifying CTE / SELECT INTO)".into());
            return ControlFlow::Break(());
        }
        self.join_constraint_evasion(q)?;
        self.positional_evasion(q)?;
        ControlFlow::Continue(())
    }
    fn post_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
        if let Some(Some(_)) = self.body_selects.pop() {
            pop_scope();
        }
        if q.with.is_some() {
            pop_cte_frame();
        }
        ControlFlow::Continue(())
    }
    fn pre_visit_select(&mut self, sel: &sqlparser::ast::Select) -> ControlFlow<()> {
        push_select_scope(sel);
        ControlFlow::Continue(())
    }
    fn post_visit_select(&mut self, sel: &sqlparser::ast::Select) -> ControlFlow<()> {
        let addr = sel as *const sqlparser::ast::Select as usize;
        if self.body_selects.last() != Some(&Some(addr)) {
            pop_scope();
        }
        ControlFlow::Continue(())
    }
    fn post_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        // A constant the planner will fold into something this server could never return. See
        // `folded_size_estimate`. Checked AFTER a node's operands (post-order), so each size is
        // worked out once, from sizes already known, and an operator chain 30000 deep is neither
        // walked again at every level nor recursed into at once.
        let estimate = match folded_size_estimate(expr) {
            Ok(e) => e,
            Err(why) => {
                self.oversized = Some(why);
                return ControlFlow::Break(());
            }
        };
        if let Some(bytes) = estimate {
            if bytes > crate::db::MAX_RESULT_BYTES as u64 {
                self.oversized = Some(oversized_message(bytes));
                return ControlFlow::Break(());
            }
            if let Some(m) = self.folded.add(expr, bytes) {
                self.oversized = Some(m);
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }
    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        // A redacted column may not even be NAMED. Filtering it out of the result would be a
        // false comfort: `SELECT password AS pw` renames it, `SELECT md5(password)` leaks it a
        // character at a time. Refusing the reference closes both, and masking the value in the
        // output still covers `SELECT *`, where the column is never named.
        // `'secret.salaries'::regclass` answers "does this relation exist, and in which schema" with
        // an error or a value, and `to_regclass` and friends do the same in function form (refused in
        // `cost_guard`). While a surface allowlist is configured and the catalogue is not opened,
        // that is a way to ask about relations the caller was told are not there.
        if crate::surface::active() && !crate::surface::catalog_allowed() {
            let cast_to = match expr {
                Expr::Cast { data_type, .. } => Some(data_type),
                Expr::TypedString(ts) => Some(&ts.data_type),
                _ => None,
            };
            if cast_to.is_some_and(is_reg_type) {
                self.hit = Some(
                    "a cast to a reg* type looks a name up in the catalogue; while a surface \
                     allowlist is configured the catalogue is out of reach (MCP_ALLOW_CATALOG=1 \
                     opens it)"
                        .into(),
                );
                return ControlFlow::Break(());
            }
        }
        // `type 'literal'` with a type sqlparser does not know by keyword. 0.63 parsed this only for
        // `xml`; 0.64 parses it for any non-reserved name (`is_custom_type_typed_string`), so
        // `vpeek '(1)'` builds a value of a view's row type and `dpeek '150'` runs a domain's
        // CHECK. The input function of a user type is code this server cannot read, so only the
        // built-in types below are accepted in this form (R1 of the 0.1.13 review). `CAST('..' AS t)`
        // and `'..'::t` are unchanged and meet the domain and surface rules as before.
        if let Expr::TypedString(ts) = expr {
            if let Some(t) = unlisted_typed_literal_type(&ts.data_type) {
                self.hit = Some(format!(
                    "a typed literal of type {t} (`{t} '..'`): only built-in PostgreSQL types are \
                     accepted in this form, because the input function of any other type (an \
                     extension's, a domain's, a composite's) is code this server cannot read; \
                     write CAST('..' AS {t}) or '..'::{t} instead, which meet the usual rules"
                ));
                return ControlFlow::Break(());
            }
        }
        match expr {
            Expr::Identifier(id) => {
                if is_redacted(&id.value.to_lowercase()) {
                    self.redacted = Some(id.value.clone());
                    return ControlFlow::Break(());
                }
                // A bare table name or alias used as a VALUE is the whole row. `t::text` flattens it
                // to a single string, `row_to_json(t)` and `json_agg(t)` nest it — in every case the
                // redacted column travels inside a value whose key is not its name, so neither the
                // name check above nor masking in the result can see it. One call returned the entire
                // password column this way.
                if !self.row_refs.is_empty() && self.row_refs.contains(&id.value.to_lowercase()) {
                    self.evasion = Some(format!(
                        "referencing the whole row `{}` as a value",
                        id.value
                    ));
                    return ControlFlow::Break(());
                }
            }
            // `t.*` inside an expression is a QualifiedWildcard, not an Identifier, so the whole-row
            // check above walked straight past `ROW(t.*)::text` and `to_jsonb(t.*)::text`, and
            // `(t.*)::text` and `VALUES (t.*)` after them: a record flattened into one value carries
            // the redacted column out under a key that is not its name. In a plain projection
            // `SELECT t.*` the columns keep their names and masking still applies, and that form is
            // a SelectItem, not an Expr, so it is unaffected. `count(*)` is a function argument.
            Expr::QualifiedWildcard(..) | Expr::Wildcard(..) if self.redaction_on => {
                self.evasion = Some("using a whole row (`t.*`) as a value".into());
                return ControlFlow::Break(());
            }
            // The column name as a STRING, not an identifier: `to_jsonb(t) ->> 'password'`,
            // `#>> '{password}'`, `jsonb_path_query(…, '$.password')`. The scanner matches
            // identifiers, so none of these looked like a reference to anything.
            // Every spelling of a string literal, not just the plain one: `E'\\160assword'`,
            // `$$password$$` and the national/unicode forms all name the same key.
            // `Expr::Value` carries a `ValueWithSpan` from sqlparser 0.62; the literal itself
            // sits in `.value`. Matching through it changes nothing about which spellings count.
            Expr::Value(vs) => {
                // `U&'\0070assword'` names `password` without ever spelling it, and decoding it
                // would be one more escape grammar to get wrong (`UESCAPE` moves the escape
                // character). Under redaction the form is refused instead of read.
                if self.redaction_on && matches!(vs.value, Value::UnicodeStringLiteral(_)) {
                    self.evasion = Some(
                        "a `U&'..'` literal, whose escapes could spell a redacted column name"
                            .into(),
                    );
                    return ControlFlow::Break(());
                }
                if let Some(s) = string_literal_text(&vs.value) {
                    if let Some(col) = redacted_name_inside(&unescape_sql_literal(s).to_lowercase())
                    {
                        self.evasion = Some(format!(
                            "naming the redacted column `{}` inside a string literal",
                            col
                        ));
                        return ControlFlow::Break(());
                    }
                }
            }
            // A subquery compared by POSITION: `(id, name, 'guess') IN (SELECT * FROM staff)` and
            // `ROW(..) = (SELECT * FROM staff)` ask whether a value is in a column nobody named, and
            // the answer comes back as a row count. EXISTS is left alone: `EXISTS (SELECT * ..)` is
            // how everybody writes it and it compares nothing.
            // sqlparser 0.64 folded `InList`/`InSubquery`/`InUnnest` into one `Expr::In` whose
            // right-hand side is an `InTarget`.
            Expr::In {
                target: InTarget::Subquery(subquery),
                ..
            }
            | Expr::Subquery(subquery)
                if self.redaction_on && projects_wildcard(&subquery.body) =>
            {
                self.evasion = Some("`*` in a subquery compared by position".into());
                return ControlFlow::Break(());
            }
            Expr::CompoundIdentifier(parts) => {
                if let Some(last) = parts.last() {
                    if is_redacted(&last.value.to_lowercase()) {
                        self.redacted = Some(last.value.clone());
                        return ControlFlow::Break(());
                    }
                }
            }
            // Forms of other dialects that sqlparser can build from PostgreSQL-dialect input
            // (`a MEMBER OF(..)`, `a RLIKE b`, `CONVERT(x USING c)`, `PRIOR`, `_utf8'..'`) or that
            // the dialect gates off today. PostgreSQL has none of them; no rule
            // here was written for them, so they are refused by name (0.1.13; until then the `_`
            // arm of this match let them through to fail in PostgreSQL).
            Expr::Struct { .. } => return refuse_unwritten(self, "STRUCT(..)"),
            Expr::Dictionary { .. } => return refuse_unwritten(self, "a {..} dictionary"),
            Expr::Map { .. } => return refuse_unwritten(self, "MAP {..}"),
            Expr::Lambda { .. } => return refuse_unwritten(self, "a lambda"),
            Expr::MatchAgainst { .. } => return refuse_unwritten(self, "MATCH .. AGAINST"),
            Expr::MemberOf { .. } => return refuse_unwritten(self, "MEMBER OF"),
            Expr::OuterJoin { .. } => return refuse_unwritten(self, "the (+) outer join"),
            Expr::Prior { .. } => return refuse_unwritten(self, "PRIOR"),
            Expr::RLike { .. } => return refuse_unwritten(self, "RLIKE / REGEXP"),
            Expr::Named { .. } => return refuse_unwritten(self, "a named struct field"),
            Expr::Prefixed { .. } => return refuse_unwritten(self, "a charset introducer"),
            Expr::Convert { .. } => return refuse_unwritten(self, "CONVERT(.. USING ..)"),
            Expr::JsonAccess { .. } => return refuse_unwritten(self, "a:b JSON access"),
            // No rule of their own in this match, listed so that a variant added by a parser
            // upgrade stops the build here instead of falling into a `_` arm:
            // - a whole row or `*` with redaction off, an `IN`/subquery that is not compared by
            //   position: the guarded arms above only apply under redaction;
            // - `IN` targets, `a IS b`, calls and typed literals have their rules after this match;
            // - every other node carries no name, literal or row of its own: its operands,
            //   arguments and subqueries are separate nodes this visitor reaches by itself, and
            //   operators are collected by `operator_sites`.
            Expr::QualifiedWildcard { .. }
            | Expr::Wildcard { .. }
            | Expr::In { .. }
            | Expr::Subquery { .. }
            | Expr::Function { .. }
            | Expr::TypedString { .. }
            | Expr::BinaryOp { .. }
            | Expr::AllOp { .. }
            | Expr::AnyOp { .. }
            | Expr::Array { .. }
            | Expr::AtTimeZone { .. }
            | Expr::Between { .. }
            | Expr::Case { .. }
            | Expr::Cast { .. }
            | Expr::Ceil { .. }
            | Expr::Floor { .. }
            | Expr::Collate { .. }
            | Expr::CompoundFieldAccess { .. }
            | Expr::Cube { .. }
            | Expr::Rollup { .. }
            | Expr::GroupingSets { .. }
            | Expr::Exists { .. }
            | Expr::Extract { .. }
            | Expr::ILike { .. }
            | Expr::Like { .. }
            | Expr::SimilarTo { .. }
            | Expr::Interval { .. }
            | Expr::IsDistinctFrom { .. }
            | Expr::IsNotDistinctFrom { .. }
            | Expr::IsFalse { .. }
            | Expr::IsNotFalse { .. }
            | Expr::IsTrue { .. }
            | Expr::IsNotTrue { .. }
            | Expr::IsNull { .. }
            | Expr::IsNotNull { .. }
            | Expr::IsUnknown { .. }
            | Expr::IsNotUnknown { .. }
            | Expr::IsJson { .. }
            | Expr::IsNormalized { .. }
            | Expr::Nested { .. }
            | Expr::Overlay { .. }
            | Expr::Position { .. }
            | Expr::Substring { .. }
            | Expr::Trim { .. }
            | Expr::Tuple { .. }
            | Expr::UnaryOp { .. } => {}
        }
        // Syntax sqlparser 0.64 can build that PostgreSQL does not have. None of it is reachable
        // through the PostgreSQL dialect today (`IN <table>` and `GLOBAL IN` are dialect-gated off,
        // `a IS b` for an arbitrary `b` likewise), and `IN UNNEST(..)` is a BigQuery form that
        // PostgreSQL rejects. `IN <table>(args)` would call a function no rule here reads, so the
        // whole family is refused by name, without a `_` arm, rather than left to the gating.
        if let Expr::In { target, global, .. } = expr {
            let unwritten = match target {
                InTarget::List(_) | InTarget::Subquery(_) => None,
                InTarget::Unnest(_) => Some("IN UNNEST(..)"),
                InTarget::Table { .. } => Some("IN <table or table function>"),
            };
            if let Some(what) = unwritten.or(global.then_some("GLOBAL IN")) {
                return refuse_unwritten(self, what);
            }
        }
        if let Expr::BinaryOp {
            op: BinaryOperator::Is | BinaryOperator::IsNot,
            ..
        } = expr
        {
            return refuse_unwritten(self, "IS [NOT] <expression>");
        }
        if let Expr::Function(f) = expr {
            // `SHOW data_directory` is refused; `SELECT current_setting('data_directory')` answered
            // the same question. Only a literal name can be read here (`current_setting('data_' ||
            // 'directory')` is not), which is why `cost_guard` also refuses the function itself
            // while a surface is configured, and why `pg_settings` is documented as the way round.
            if last_part_name(&f.name).as_deref() == Some("current_setting") {
                // Every spelling of a string literal counts (R11 of the 0.1.12 review: E'',
                // $$..$$, U&'', a cast to text and parentheses went through), and so does a
                // concatenation of literals.
                // Every argument, named (`setting_name := ..`, `=> ..`) or not (R4 of the 0.1.13
                // review): PostgreSQL's own function takes no names, but one in another schema may.
                {
                    for arg in all_arg_exprs(f) {
                        for name in literal_texts(arg) {
                            let name = name.to_lowercase();
                            if SENSITIVE_SHOW_VARS.contains(&name.as_str()) {
                                self.hit = Some(format!(
                                    "current_setting('{name}') reads server configuration, which SHOW {name} refuses too"
                                ));
                                return ControlFlow::Break(());
                            }
                        }
                    }
                }
            }
            // `t.*` as a function argument is a FunctionArgExpr, not an Expr, so the whole-row check
            // never saw `ROW(t.*)::text` or `to_jsonb(t.*)::text` — both of which flatten the record
            // into one string and carry the redacted column out inside it. In a plain projection
            // (`SELECT t.*`) the columns keep their names and masking still applies; that is a
            // SelectItem, not a function argument, so it is unaffected.
            if self.redaction_on {
                let args = match &f.args {
                    FunctionArguments::List(l) => l.args.as_slice(),
                    _ => &[],
                };
                let whole_row = args.iter().any(|a| {
                    matches!(
                        a,
                        FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(_))
                            | FunctionArg::Unnamed(FunctionArgExpr::Wildcard)
                            | FunctionArg::Named {
                                arg: FunctionArgExpr::QualifiedWildcard(_),
                                ..
                            }
                    )
                });
                // `count(*)` and `count(t.*)` count rows and carry no value out. `count(DISTINCT t.*)`
                // does: it counts DISTINCT rows, so it answers "are these two rows equal" over the
                // redacted column too, and a binary search on that is a read. DISTINCT turns the one
                // exception into a refusal.
                let distinct = matches!(&f.args, FunctionArguments::List(l)
                    if matches!(l.duplicate_treatment, Some(sqlparser::ast::DuplicateTreatment::Distinct)));
                let is_count = f
                    .name
                    .0
                    .last()
                    .and_then(|n| n.as_ident())
                    .is_some_and(|n| n.value.eq_ignore_ascii_case("count"));
                if whole_row && !(is_count && !distinct) {
                    self.evasion =
                        Some("serialising a whole row through a wildcard argument".into());
                    return ControlFlow::Break(());
                }
            }
            if name_has_unreadable_part(&f.name) {
                self.hit = Some(
                    "a function name built from another function call — refused because the name \
                     cannot be read, and every rule here is written about the name"
                        .into(),
                );
                return ControlFlow::Break(());
            }
            if let Some(msg) = qualified_function_rejection(&f.name) {
                {
                    self.hit = Some(msg);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    }
    /// A plain RELATION (table or view) — only the list of known side effects applies here.
    /// The default denial for unknown catalog names is NOT applied, because `pg_stat_activity`,
    /// `pg_tables` and the rest of the catalog are legitimate read-only views (a test caught that regression).
    fn pre_visit_relation(&mut self, name: &ObjectName) -> ControlFlow<()> {
        if name_has_unreadable_part(name) {
            self.hit = Some("a relation name built from a function call — refused unread".into());
            return ControlFlow::Break(());
        }
        if let Some(r) = is_raw_storage_relation(name) {
            self.hit = Some(format!(
                "raw-storage relation: {} — it holds physical storage rather than columns, so \
                 column controls (redaction, projection) cannot inspect it",
                r
            ));
            return ControlFlow::Break(());
        }
        if let Some(n) = last_part_name(name) {
            match classify_function(&n) {
                FnVerdict::SideEffect => {
                    self.hit = Some(format!("side-effect function: {}", n));
                    return ControlFlow::Break(());
                }
                FnVerdict::ServerConfig => {
                    self.hit = Some(server_config_refusal(&n));
                    return ControlFlow::Break(());
                }
                _ => {}
            }
        }
        ControlFlow::Continue(())
    }

    /// A TABLE FUNCTION in `FROM` (`FROM f(...)`) — recognised by the presence of arguments.
    /// Full classification applies here, including the default denial for unknown catalog functions;
    /// otherwise `SELECT * FROM pg_export_snapshot()` would walk straight past the gate.
    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
        if self.redaction_on {
            let alias = match tf {
                TableFactor::Table { alias, .. }
                | TableFactor::Derived { alias, .. }
                | TableFactor::TableFunction { alias, .. }
                | TableFactor::Function { alias, .. }
                | TableFactor::UNNEST { alias, .. }
                | TableFactor::NestedJoin { alias, .. } => alias.as_ref(),
                _ => None,
            };
            if alias_renames_columns(alias) {
                self.evasion = Some("renaming columns by position in a subquery alias".into());
                return ControlFlow::Break(());
            }
        }
        // MySQL index hints and SQLite's `INDEXED BY` / `NOT INDEXED` (one field since sqlparser
        // 0.64). Dialect-gated off for PostgreSQL, and not PostgreSQL syntax: refused if they appear.
        if let TableFactor::Table {
            index_directives, ..
        } = tf
        {
            if !index_directives.is_empty() {
                return refuse_unwritten(self, "an index hint on a table");
            }
        }
        // No `_` arm on purpose. `FROM f(..)` and `FROM LATERAL f(..)` are two different variants, and
        // the second one went unread until 0.1.11: `SELECT * FROM LATERAL pg_read_file('/etc/hostname') x`
        // returned the file. A variant added by a parser upgrade has to stop the build here.
        match tf {
            TableFactor::Table {
                name,
                args: Some(_),
                ..
            }
            | TableFactor::Function { name, .. } => {
                if name_has_unreadable_part(name) {
                    self.hit =
                        Some("a table function named by a function call — refused unread".into());
                    return ControlFlow::Break(());
                }
                if let Some(msg) = qualified_function_rejection(name) {
                    self.hit = Some(msg);
                    return ControlFlow::Break(());
                }
                // `SELECT * FROM repeat('x', 200000000)`: a call in FROM is folded like one in the
                // select list, and its arguments are not a `Function` node the expression check
                // would see as one.
                let args: &[FunctionArg] = match tf {
                    TableFactor::Table { args: Some(a), .. } => &a.args,
                    TableFactor::Function { args, .. } => args,
                    _ => &[],
                };
                match call_size(name, args, None) {
                    Ok(Sz::Bytes(b)) if b > crate::db::MAX_RESULT_BYTES as u64 => {
                        self.oversized = Some(oversized_message(b));
                        ControlFlow::Break(())
                    }
                    // its arguments are counted as they are walked
                    Ok(Sz::Bytes(b)) => match self.folded.add_bytes(b) {
                        Some(m) => {
                            self.oversized = Some(m);
                            ControlFlow::Break(())
                        }
                        None => ControlFlow::Continue(()),
                    },
                    Ok(_) => ControlFlow::Continue(()),
                    Err(why) => {
                        self.oversized = Some(why);
                        ControlFlow::Break(())
                    }
                }
            }
            // Their expressions still pass through `pre_visit_expr`.
            TableFactor::Table { args: None, .. }
            | TableFactor::Derived { .. }
            | TableFactor::TableFunction { .. }
            | TableFactor::UNNEST { .. }
            | TableFactor::NestedJoin { .. }
            | TableFactor::JsonTable { .. }
            | TableFactor::XmlTable { .. } => ControlFlow::Continue(()),
            TableFactor::Pivot { .. } => refuse_unwritten(self, "PIVOT"),
            TableFactor::Unpivot { .. } | TableFactor::UnpivotExpr { .. } => {
                refuse_unwritten(self, "UNPIVOT")
            }
            TableFactor::MatchRecognize { .. } => refuse_unwritten(self, "MATCH_RECOGNIZE"),
            TableFactor::OpenJsonTable { .. } => refuse_unwritten(self, "OPENJSON"),
            TableFactor::SemanticView { .. } => refuse_unwritten(self, "SEMANTIC_VIEW"),
        }
    }
}

fn oversized_message(bytes: u64) -> String {
    format!(
        "a constant expression that folds to about {} MB, which is past the {} MB this server can \
         return — PostgreSQL would build it during planning, before any limit here applies",
        bytes / 1_048_576,
        crate::db::MAX_RESULT_BYTES / 1_048_576
    )
}

fn refuse_unwritten(scanner: &mut SecurityScanner, what: &str) -> ControlFlow<()> {
    scanner.hit = Some(format!(
        "{what} is not PostgreSQL syntax, refused because no rule here was written for it"
    ));
    ControlFlow::Break(())
}

/// Structural verdict: ONLY Query (recursing into CTEs), EXPLAIN and SHOW* are allowed.
fn structural_readonly(stmt: &Statement) -> Result<(), ValidationError> {
    match stmt {
        // CTE recursion: `WITH x AS (UPDATE/INSERT ...) SELECT` parses as a top-level Query, but the CTE
        // body is SetExpr::Update/Insert (a write) — it must be rejected (a structural bypass).
        Statement::Query(q) => {
            if query_is_readonly(q) {
                Ok(())
            } else {
                Err(ValidationError::NotReadOnly(
                    "non-read-only query (CTE / SELECT INTO / FOR UPDATE)".into(),
                ))
            }
        }
        // EXPLAIN ANALYZE ACTUALLY EXECUTES the plan (and bypasses the cost guard, which is skipped for
        // non-row queries) — rejected outright. Plain EXPLAIN is allowed for reads only (recursively).
        Statement::Explain {
            analyze,
            statement,
            options,
            ..
        } => {
            // Two places say ANALYZE, not one. `EXPLAIN ANALYZE ...` sets the bool; PostgreSQL's
            // parenthesised form `EXPLAIN (ANALYZE) ...` lands in `options` instead — a field that
            // did not exist when this check was written. Reading only the bool let the parenthesised
            // form through, and ANALYZE executes the statement. The old parser hid this by failing
            // to parse the form at all, which is not a control; it is luck.
            //
            // Then a third: PostgreSQL accepts `ANALYSE` as the same option, and the parser returns
            // the name as written. Looking for the one word somebody thought of missed the other
            // spelling, and `EXPLAIN (ANALYSE)` ran a 50k x 50k cross join to statement_timeout past
            // the cost guard. So the options are an allowlist: a name nobody listed is refused.
            const ALLOWED_OPTIONS: &[&str] = &[
                "verbose",
                "costs",
                "settings",
                "generic_plan",
                "buffers",
                "summary",
                "memory",
                "format",
            ];
            let refused_option = options.as_ref().and_then(|opts| {
                opts.iter()
                    .map(|o| o.name.value.to_lowercase())
                    .find(|n| !ALLOWED_OPTIONS.contains(&n.as_str()))
            });
            match refused_option {
                _ if *analyze => Err(ValidationError::NotReadOnly(
                    "EXPLAIN ANALYZE (executes the plan)".into(),
                )),
                Some(n) if n == "analyze" || n == "analyse" => Err(ValidationError::NotReadOnly(
                    "EXPLAIN ANALYZE (executes the plan)".into(),
                )),
                Some(n) => Err(ValidationError::NotReadOnly(format!(
                    "EXPLAIN option {n} is not on the allowlist"
                ))),
                None => structural_readonly(statement),
            }
        }
        Statement::ExplainTable { .. } => Ok(()),
        // `SHOW` is useful (timezone, search_path, server_version), but a few variables expose the host
        // layout (file paths, archive commands) — free reconnaissance for an attacker.
        Statement::ShowVariable { variable } => {
            let name = variable
                .iter()
                .map(|i| i.value.to_lowercase())
                .collect::<Vec<_>>()
                .join("_");
            if SENSITIVE_SHOW_VARS.contains(&name.as_str()) {
                Err(ValidationError::NotReadOnly(format!(
                    "SHOW {} (server layout)",
                    name
                )))
            } else if name == "all"
                && crate::surface::active()
                && !crate::surface::catalog_allowed()
            {
                // `SHOW ALL` is `pg_settings` in another form, and the surface refuses pg_settings.
                Err(ValidationError::NotReadOnly(
                    "SHOW ALL lists every server setting, like pg_settings; while a surface \
                     allowlist is configured the catalogue is out of reach (MCP_ALLOW_CATALOG=1 \
                     opens it)"
                        .into(),
                ))
            } else {
                Ok(())
            }
        }
        Statement::ShowVariables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowFunctions { .. } => Ok(()),
        other => Err(ValidationError::NotReadOnly(stmt_kind(other))),
    }
}

/// Verdict "this function has a side effect": a name from the explicit list OR from a denied FAMILY.
///
/// A list of names only ever covers what someone thought of — adversarial review found
/// `pg_import_system_collations()`, which **really does write to `pg_collation` inside a READ ONLY
/// transaction** (PostgreSQL does not guard it with `PreventCommandIfReadOnly`, so the second layer
/// of defence DOES NOT APPLY there). So whole administrative families are denied by prefix: a new or
/// unknown name from the same family is refused by default (fail-closed) instead of waiting for the
/// next review round to notice it.
pub enum FnVerdict {
    Allowed,
    /// A known side-effecting function (explicit list or a denied family).
    SideEffect,
    /// A function from the PostgreSQL catalog namespace that we do NOT know to be read-only.
    UnknownCatalog,
    /// Reads real data, but in a shape column-level controls cannot see: raw pages, raw tuples.
    RawStorage,
    /// Runs SQL it was handed as text, so nothing in the statement shows what it will read.
    SqlAsText,
    /// Server configuration or statement history, refused like the `SHOW` it duplicates.
    ServerConfig,
}

/// Relations that ARE the storage, rather than a view of it.
///
/// The same door as `pageinspect`, opened from the other side. A value too long for its row lives in
/// a TOAST table, and that table is readable by name: with `MCP_REDACT_COLUMNS=ssn` and a long
/// value, `SELECT chunk_data FROM pg_toast.pg_toast_16384` returned the redacted text in the clear
/// (verified 2026-08-17). The chunk carries no column name for redaction to match — it never did,
/// because at that level columns no longer exist.
///
/// `pg_largeobject` is the same idea for large objects: `lo_get` is the API, and this is the bytes
/// underneath it. Denied whether or not redaction is configured, because reading physical storage is
/// not something a question about data ever needs, and the moment it is needed the operator is doing
/// database forensics, not asking an agent.
const RAW_STORAGE_RELATIONS: &[&str] = &["pg_largeobject", "pg_statistic", "pg_statistic_ext_data"];

/// Schemas that hold physical storage rather than user data.
const RAW_STORAGE_SCHEMAS: &[&str] = &["pg_toast", "pg_toast_temp_1"];

/// True when a relation names raw storage: `pg_toast.anything`, or one of the storage catalogs.
fn is_raw_storage_relation(name: &ObjectName) -> Option<String> {
    let parts: Vec<String> = name
        .0
        .iter()
        .filter_map(|p| Some(p.as_ident()?.value.to_lowercase()))
        .collect();
    raw_storage_parts(&parts)
}

/// The same rule over already-split, lower-cased name parts, for the places that do not hold an
/// `ObjectName`: `TABLE x` keeps its schema and table as two plain strings.
fn raw_storage_parts(parts: &[String]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    if parts.len() >= 2 {
        let sch = &parts[parts.len() - 2];
        if RAW_STORAGE_SCHEMAS.contains(&sch.as_str()) || sch.starts_with("pg_toast") {
            return Some(parts.join("."));
        }
    }
    let last = parts.last()?;
    RAW_STORAGE_RELATIONS
        .contains(&last.as_str())
        .then(|| last.clone())
}

/// Functions that hand back storage instead of columns.
///
/// This is not a write, which is why it needed its own name. `pageinspect` reads a table the way
/// the disk sees it: `SELECT get_raw_page('people', 0)` returns 8192 bytes, and every value on that
/// page is in them — including the column an operator redacted. Demonstrated on 2026-08-17 against
/// this server with `MCP_REDACT_COLUMNS=ssn`: `SELECT ssn FROM people` was refused with "column ssn
/// is redacted by configuration", and the raw page came back with both social security numbers in
/// plain ASCII. Redaction reasons about column names; a page of bytes has no column names, so there
/// was nothing for it to catch.
///
/// These functions need superuser (or an explicit grant), and the start-up gate refuses a superuser
/// role for a network listener. Over stdio it does not — that is the ordinary Claude Desktop setup,
/// and the README says outright that a superuser connection leaves you relying on this validator
/// alone. This is that validator doing its job.
const RAW_STORAGE_FUNCS: &[&str] = &[
    "get_raw_page",
    "heap_page_items",
    "heap_page_item_attrs",
    "tuple_data_split",
    "page_header",
    "bt_page_items",
    "brin_page_items",
    "gin_leafpage_items",
    "hash_page_items",
    "fsm_page_contents",
    "gist_page_items",
    "gist_page_items_bytea",
];

/// Functions that run a query handed to them as TEXT.
///
/// The `query_to_*`, `table_to_*` and `cursor_to_*` families are denied for this reason, and these
/// do the same thing under names nobody would put in a family: `ts_stat(text)` and the two-argument
/// `ts_rewrite(tsquery, text)` run their argument through SPI. The AST cannot see inside a string
/// literal, so every rule here is blind to what they read. Shown live on 0.1.10:
/// `SELECT * FROM ts_stat('select to_tsvector(''simple'', s::text) from staff s')` returned the
/// redacted column as words, and with `pg_read_file(..)` in the argument it returned a server file.
/// The list is names, so for extensions it cannot be complete; the core is.
const SQL_AS_TEXT_FUNCS: &[&str] = &[
    "ts_stat",
    "ts_rewrite",
    // tablefunc
    "crosstab",
    "crosstab2",
    "crosstab3",
    "crosstab4",
    "connectby",
    // xml2: assembles and runs a query from its arguments
    "xpath_table",
];

/// Extension functions that change the database while living outside the catalog namespace.
///
/// TimescaleDB and PostGIS install into `public`, so nothing about their names says "administrative"
/// — `drop_chunks(...)` deletes data and reads like an ordinary call. They are listed by name for
/// the same reason `setval` is: the name IS the operation.
const EXTENSION_WRITE_FUNCS: &[&str] = &[
    // TimescaleDB — DDL and data removal behind ordinary-looking calls
    "create_hypertable",
    "drop_chunks",
    "compress_chunk",
    "decompress_chunk",
    "add_retention_policy",
    "remove_retention_policy",
    "add_compression_policy",
    "remove_compression_policy",
    "add_continuous_aggregate_policy",
    "refresh_continuous_aggregate",
    "add_dimension",
    "attach_tablespace",
    "detach_tablespace",
    "move_chunk",
    "reorder_chunk",
    // PostGIS — thin wrappers over ALTER TABLE
    "addgeometrycolumn",
    "dropgeometrycolumn",
    "dropgeometrytable",
    "updategeometrysrid",
    "populate_geometry_columns",
];

/// Relation names a statement mentions, read from its syntax.
///
/// NOT a replacement for asking the planner. The surface allowlist is built on the plan for good
/// reasons the `surface` module explains: the planner has already resolved aliases, applied
/// `search_path`, expanded views and told a CTE from the table it shadows. Reading the statement
/// instead is what lost three earlier rounds.
///
/// This exists for one narrow purpose, and it can only ever make the answer stricter. A planner may
/// legitimately return a plan with no relations at all: `SELECT x FROM secret.t WHERE false` folds
/// to a `Result` node with a one-time false filter, and the table disappears. The allowlist then saw
/// an empty relation list and read it as consent, which turned into an oracle: "no rows" and
/// "column does not exist" are different answers, and both are answers about a table the caller was
/// not allowed to touch. Comparing against the statement tells us the plan is uninformative, and an
/// uninformative plan is a refusal, not a pass.
/// Returns `(schema, relation)` pairs, with an empty schema when the name was not qualified.
pub fn relations_named(sql: &str) -> Vec<(String, String)> {
    let Ok(ast) = parse(sql) else {
        return Vec::new();
    };
    relations_in(&ast)
}

/// [`relations_named`] over a statement already parsed.
fn relations_in(ast: &[Statement]) -> Vec<(String, String)> {
    struct Collector(Vec<(String, String)>);
    impl Visitor for Collector {
        type Break = ();
        /// Only plain relations. A call in `FROM` — `SELECT * FROM public.f()` — is a function, and
        /// functions are judged by the check that knows it cannot see inside their bodies, which
        /// gives an operator a far more useful message than "outside the surface" would.
        fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
            if let TableFactor::Table {
                name, args: None, ..
            } = tf
            {
                let parts: Vec<String> = name
                    .0
                    .iter()
                    .filter_map(|p| Some(p.as_ident()?.value.to_lowercase()))
                    .collect();
                match parts.len() {
                    0 => {}
                    1 => self.0.push((String::new(), parts[0].clone())),
                    n => self.0.push((parts[n - 2].clone(), parts[n - 1].clone())),
                }
            }
            ControlFlow::Continue(())
        }
        /// `TABLE v` names `v` without a table factor (0.1.15 review: `(TABLE v)` in a subquery,
        /// CTE or `EXISTS` skipped the view refusal), so query bodies are read too.
        fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
            fn bodies(se: &SetExpr, out: &mut Vec<(String, String)>) {
                match se {
                    SetExpr::Table(t) => {
                        if let Some(name) = &t.table_name {
                            out.push((
                                t.schema_name
                                    .as_ref()
                                    .map(|s| s.value.to_lowercase())
                                    .unwrap_or_default(),
                                name.value.to_lowercase(),
                            ));
                        }
                    }
                    SetExpr::SetOperation { left, right, .. } => {
                        bodies(left, out);
                        bodies(right, out);
                    }
                    _ => {}
                }
            }
            bodies(&q.body, &mut self.0);
            ControlFlow::Continue(())
        }
    }
    let mut c = Collector(Vec::new());
    for st in ast {
        let _ = st.visit(&mut c);
    }
    c.0
}

/// The first relation in the statement that is a view over a redacted column, by name.
fn names_derived_view(ast: &[Statement]) -> Option<DerivedView> {
    if !derived_views_known() {
        return None;
    }
    relations_in(ast)
        .into_iter()
        .find_map(|(_, rel)| derived_view(&rel))
}

/// The size a constant expression will have after PostgreSQL folds it.
///
/// PostgreSQL evaluates constant expressions during planning, so `SELECT repeat('x', 100000000)`
/// materialises 100 MB before any cost is reported, and `EXPLAIN VERBOSE` then prints the folded
/// value into the plan. Nesting multiplies: `repeat(repeat(repeat('x',1000),1000),1000)` is 49 bytes
/// of SQL and costs the backend 5.9 GB and about fourteen seconds (measured 2026-08-18). The cost
/// guard cannot help, because the cost is paid before it has an answer, and `statement_timeout` did
/// not stop that statement either.
///
/// The rule applied is not a DoS threshold picked out of the air. This server will never return a
/// value larger than `MAX_RESULT_BYTES`, so a query asking the database to build one is asking for
/// work whose result is unreachable by construction. Refusing it costs a caller nothing they could
/// have had.
///
/// **How it is closed (0.1.14).** Up to 0.1.13 this was a list of five amplifiers with a size
/// model, and any other constant call was assumed to be about the size of its arguments. That
/// assumption was the hole: `format('%200000000s', 'x')`, `regexp_replace` with a large
/// replacement, `repeat(md5('x'), 7000000)` and `repeat(version(), 1000000)` each built about
/// 200 MB on PostgreSQL 17. The rule is now fail-closed over the planner's own notion of a
/// constant: in an expression that reads no column, no parameter and no stored relation, EVERY
/// node is sized, and a function call is sized only when it is on the list in `known_call_size`,
/// each entry with an upper bound on its result as a function of its arguments' sizes. A call
/// that is not on the list is refused with its name (`MCP_ALLOW_FUNCTIONS` accepts it, sized as
/// its arguments plus `CATALOG_TEXT`). A call that reads a column is not folded and is left to run
/// time, as before; so is anything the planner cannot fold.
///
/// What remains outside, and is written down in THREAT_MODEL.md: growth at RUN time, which no
/// static check can bound without refusing ordinary queries — `repeat(col, n)` over a column,
/// `string_agg` over many rows, a count read from a CTE or a table. The bounds below are upper
/// bounds for PostgreSQL's built-ins as documented; a cast is sized as its operand, which can be
/// up to about twice short for `bytea` rendered as hex.
fn folded_size_estimate(expr: &Expr) -> Result<Option<u64>, String> {
    match size_of(expr)? {
        Sz::Bytes(b) => Ok(Some(b)),
        Sz::Runtime | Sz::RowSourced => Ok(None),
    }
}

/// What the size estimate knows about an expression.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Sz {
    /// Built from constants alone; about this many bytes at most.
    Bytes(u64),
    /// Reads a column (or a parameter, or a stored relation): its size depends on the data, and
    /// nothing is built while planning.
    Runtime,
    /// Built from constants alone, but at execution, from rows a set-returning function or a
    /// `VALUES` list produces (`(SELECT max(g) FROM generate_series(..) g)`). Not folded and not
    /// sized; refused wherever its size or value would be multiplied (see `amplifier_size`).
    RowSourced,
}

/// A number the estimate evaluated, or why it could not.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Num {
    Val(f64),
    Runtime,
    Unknown,
}

const SIZE_CAP: u64 = 1 << 40; // saturate rather than overflow on absurd nesting

/// A result of fixed, small width: a number, a boolean, a timestamp, a hash, a name.
const SMALL: u64 = 64;
/// The text of the widest `numeric`: 131072 digits before the point, 16383 after.
const NUMERIC_MAX_TEXT: u64 = 147_500;
/// Server state the caller does not choose: `version()`, a setting, the search path.
const SERVER_TEXT: u64 = 64 * 1024;
/// Catalogue text: an object's definition or comment. Written by whoever owns the object.
const CATALOG_TEXT: u64 = 1 << 20;

fn bytes_of(v: f64) -> u64 {
    if !v.is_finite() || v >= SIZE_CAP as f64 {
        SIZE_CAP
    } else if v <= 0.0 {
        0
    } else {
        v as u64
    }
}

fn sat(v: u64) -> u64 {
    v.min(SIZE_CAP)
}

/// The size of a node from the sizes of its operands: `Runtime` when any operand reads data,
/// `RowSourced` when any is row-sourced, otherwise `f` of their byte sizes.
fn gate(parts: &[Sz], f: impl FnOnce(&[u64]) -> u64) -> Sz {
    if parts.contains(&Sz::Runtime) {
        return Sz::Runtime;
    }
    if parts.contains(&Sz::RowSourced) {
        return Sz::RowSourced;
    }
    let b: Vec<u64> = parts
        .iter()
        .map(|p| match p {
            Sz::Bytes(b) => *b,
            _ => 0,
        })
        .collect();
    Sz::Bytes(sat(f(&b)))
}

fn sum_of(b: &[u64]) -> u64 {
    b.iter().fold(0u64, |a, x| a.saturating_add(*x))
}

fn max_of(b: &[u64]) -> u64 {
    b.iter().copied().max().unwrap_or(0)
}

/// The functions whose output size a constant argument multiplies. A name is matched without its
/// schema; `pg_catalog.repeat` is `repeat`.
const AMPLIFIERS: &[&str] = &["repeat", "lpad", "rpad", "array_fill", "replace"];

/// Aggregates whose result grows with the number of rows they read. Their size is a run-time
/// property (`string_agg` over `generate_series`), bounded by the statement timeout, not here.
const GROWING_AGGREGATES: &[&str] = &[
    "string_agg",
    "array_agg",
    "json_agg",
    "jsonb_agg",
    "json_agg_strict",
    "jsonb_agg_strict",
    "json_object_agg",
    "jsonb_object_agg",
    "json_object_agg_strict",
    "jsonb_object_agg_strict",
    "json_object_agg_unique",
    "jsonb_object_agg_unique",
    "json_object_agg_unique_strict",
    "jsonb_object_agg_unique_strict",
    "json_arrayagg",
    "json_objectagg",
    "xmlagg",
    "range_agg",
    "range_intersect_agg",
];

/// The size a constant expression folds to.
///
/// PostgreSQL folds an expression while planning exactly when it is constant, so every node of a
/// constant expression is sized here, and for every amplifier the count argument is EVALUATED
/// whenever it is constant, through every spelling PostgreSQL accepts for a number (string
/// literals, scientific notation, casts, typed literals, unary signs, arithmetic, `abs`,
/// `greatest`, a scalar subquery, an array subscript...). A constant count this cannot evaluate is
/// refused, not waved through; a count that reads a column is left to run time, where the
/// statement timeout and the output cap apply. Nested amplifiers multiply.
fn size_of(expr: &Expr) -> Result<Sz, String> {
    let key = expr as *const Expr as usize;
    if let Some(hit) = SIZE_MEMO.with(|m| m.borrow().as_ref().and_then(|m| m.get(&key).copied())) {
        return Ok(hit);
    }
    let sz = size_of_uncached(expr)?;
    SIZE_MEMO.with(|m| {
        if let Some(m) = m.borrow_mut().as_mut() {
            m.insert(key, sz);
        }
    });
    Ok(sz)
}

thread_local! {
    /// Sizes already worked out during one scan, by node address. The tree is not changed while it
    /// is scanned, and nothing here sizes a temporary node, so an address names one node.
    static SIZE_MEMO: std::cell::RefCell<Option<std::collections::HashMap<usize, Sz>>> =
        const { std::cell::RefCell::new(None) };
}

fn size_of_uncached(expr: &Expr) -> Result<Sz, String> {
    use sqlparser::ast::{AccessExpr, Subscript, UnaryOperator};
    let opt = |e: &Option<Box<Expr>>| -> Result<Sz, String> {
        match e {
            Some(e) => size_of(e),
            None => Ok(Sz::Bytes(0)),
        }
    };
    Ok(match expr {
        Expr::Nested(inner) => size_of(inner)?,
        Expr::Cast {
            expr, data_type, ..
        } => {
            let computed = computed_text(expr);
            gate(&[size_of(expr)?], |b| {
                padded_size(data_type, b[0]).saturating_add(if computed {
                    numbers_in(data_type, b[0])
                } else {
                    0
                })
            })
        }
        Expr::Collate { expr, .. } => size_of(expr)?,
        Expr::Value(v) => match &v.value {
            Value::Placeholder(_) => Sz::Runtime,
            other => Sz::Bytes(literal_size(other)),
        },
        Expr::TypedString(ts) => {
            Sz::Bytes(padded_size(&ts.data_type, literal_size(&ts.value.value)))
        }
        // a column of a derived table, CTE or VALUES list is what defines it (`ColDef`)
        Expr::Identifier(i) => {
            resolve_column(std::slice::from_ref(i)).map_or(Sz::Runtime, |d| d.sz)
        }
        Expr::CompoundIdentifier(v) => resolve_column(v).map_or(Sz::Runtime, |d| d.sz),
        Expr::Wildcard(_) | Expr::QualifiedWildcard(..) => Sz::Runtime,
        // an element, a slice or a field of a value is never larger than the value
        Expr::CompoundFieldAccess { root, access_chain }
            if row_field(root, access_chain).is_some() =>
        {
            let parts = row_field(root, access_chain).unwrap_or_default();
            resolve_column(&parts).map_or(Sz::Runtime, |d| d.sz)
        }
        Expr::CompoundFieldAccess { root, access_chain } => {
            let mut parts = vec![size_of(root)?];
            for a in access_chain {
                match a {
                    AccessExpr::Subscript(Subscript::Index { index }) => {
                        parts.push(size_of(index)?)
                    }
                    AccessExpr::Subscript(Subscript::Slice {
                        lower_bound,
                        upper_bound,
                        stride,
                    }) => {
                        for e in [lower_bound, upper_bound, stride].into_iter().flatten() {
                            parts.push(size_of(e)?);
                        }
                    }
                    // a field name, not a value
                    AccessExpr::Dot(_) => {}
                }
            }
            gate(&parts, |b| b[0])
        }
        Expr::BinaryOp { left, op, right } => {
            let parts = [size_of(left)?, size_of(right)?];
            gate(&parts, |b| binary_size(op, b[0], b[1]))
        }
        Expr::UnaryOp { op, expr } => gate(&[size_of(expr)?], |b| match op {
            UnaryOperator::PGPostfixFactorial | UnaryOperator::PGPrefixFactorial => {
                NUMERIC_MAX_TEXT
            }
            _ => b[0].saturating_add(SMALL),
        }),
        Expr::IsFalse(e)
        | Expr::IsNotFalse(e)
        | Expr::IsTrue(e)
        | Expr::IsNotTrue(e)
        | Expr::IsNull(e)
        | Expr::IsNotNull(e)
        | Expr::IsUnknown(e)
        | Expr::IsNotUnknown(e) => gate(&[size_of(e)?], |_| 1),
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => {
            gate(&[size_of(a)?, size_of(b)?], |_| 1)
        }
        Expr::IsJson { expr, .. } | Expr::IsNormalized { expr, .. } => {
            gate(&[size_of(expr)?], |_| 1)
        }
        Expr::In { expr, .. } => gate(&[size_of(expr)?], |_| 1),
        Expr::Between {
            expr, low, high, ..
        } => gate(&[size_of(expr)?, size_of(low)?, size_of(high)?], |_| 1),
        Expr::Like { expr, pattern, .. }
        | Expr::ILike { expr, pattern, .. }
        | Expr::SimilarTo { expr, pattern, .. } => {
            gate(&[size_of(expr)?, size_of(pattern)?], |_| 1)
        }
        Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
            gate(&[size_of(left)?, size_of(right)?], |_| 1)
        }
        Expr::Exists { .. } => {
            if is_constant_expr(expr) {
                Sz::Bytes(1)
            } else {
                Sz::Runtime
            }
        }
        Expr::AtTimeZone {
            timestamp,
            time_zone,
        } => gate(&[size_of(timestamp)?, size_of(time_zone)?], |_| SMALL),
        Expr::Extract { expr, .. } => gate(&[size_of(expr)?], |_| SMALL),
        Expr::Ceil { expr, .. } | Expr::Floor { expr, .. } => {
            gate(&[size_of(expr)?], |b| b[0].saturating_add(SMALL))
        }
        Expr::Position { expr, r#in } => gate(&[size_of(expr)?, size_of(r#in)?], |_| SMALL),
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => gate(
            &[size_of(expr)?, opt(substring_from)?, opt(substring_for)?],
            |b| b[0],
        ),
        Expr::Trim {
            expr,
            trim_what,
            trim_characters,
            ..
        } => {
            let mut parts = vec![size_of(expr)?, opt(trim_what)?];
            for c in trim_characters.iter().flatten() {
                parts.push(size_of(c)?);
            }
            gate(&parts, |b| b[0])
        }
        Expr::Overlay {
            expr,
            overlay_what,
            overlay_from,
            overlay_for,
        } => gate(
            &[
                size_of(expr)?,
                size_of(overlay_what)?,
                size_of(overlay_from)?,
                opt(overlay_for)?,
            ],
            |b| b[0].saturating_add(b[1]),
        ),
        // the result is one of the branches; the conditions only decide which
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            let mut results = Vec::new();
            let mut others = vec![opt(operand)?];
            for w in conditions {
                others.push(size_of(&w.condition)?);
                results.push(size_of(&w.result)?);
            }
            results.push(opt(else_result)?);
            let n = results.len();
            results.extend(others);
            gate(&results, |b| max_of(&b[..n]))
        }
        Expr::Function(f) => function_size(f, expr)?,
        Expr::Subquery(q) => subquery_size(q, expr)?,
        Expr::Tuple(v) => {
            let parts = v.iter().map(size_of).collect::<Result<Vec<_>, _>>()?;
            gate(&parts, composite_text_size)
        }
        Expr::Array(a) => {
            let parts = a.elem.iter().map(size_of).collect::<Result<Vec<_>, _>>()?;
            gate(&parts, composite_text_size)
        }
        Expr::Interval(i) => gate(&[size_of(&i.value)?], |b| b[0].saturating_add(16)),
        // Everything else is either a grouping construct, which is not a value, or syntax
        // PostgreSQL does not have, which the scanner refuses by name with its own message.
        _ => Sz::Runtime,
    })
}

/// The size of a literal, and of every `numeric` it can hold: `'1e131071'` is nine bytes of text
/// and, read as a number (`'1e131071' + 0`), 131072 digits; `'[1e131071, 1e131071]'::jsonb`
/// holds two. Every number written with an exponent anywhere in the text counts what it expands
/// to (a negative exponent too: `1e-16383` is 16383 digits after the point), at most the widest
/// numeric each. A `X'..'` bit string shows four characters per hex digit.
fn literal_size(v: &Value) -> u64 {
    let text = match string_literal_text(v) {
        Some(t) => t.to_string(),
        None => v.to_string(),
    };
    let len = text.len() as u64;
    let shown = match v {
        Value::HexStringLiteral(h) => (h.len() as u64).saturating_mul(4),
        _ => len,
    };
    // The text as written and as decoded (`E'..'`, `U&'..'`), each with `\` and `"` removed: an
    // array or record literal unescapes `{1\e131071}` and `{"1e131071"}` into a number, and a
    // backslash in the right place hid 6000 of them (round 2 of the 0.1.14 review).
    let mut texts = vec![text.clone()];
    match v {
        Value::EscapedStringLiteral(s) => texts.push(decode_c_escapes(s)),
        Value::UnicodeStringLiteral(s) => texts.push(decode_unicode_escapes(s)),
        _ => {}
    }
    let expanded = texts
        .iter()
        .map(|t| {
            let bare: String = t.chars().filter(|c| *c != '\\' && *c != '"').collect();
            exponent_expansion(&bare)
        })
        .max()
        .unwrap_or(0);
    shown.saturating_add(expanded)
}

/// What the numbers with an exponent in a text add when read as `numeric`. A number counts only
/// where it stands as a token of its own (start of text, or after a delimiter such as `[`, `{`,
/// `,`, `:`, a space or a quote, and the same after it), so a hex digest like `4e9800998` inside a
/// longer word does not count.
fn exponent_expansion(text: &str) -> u64 {
    let c: Vec<char> = text.chars().collect();
    let word = |ch: char| ch.is_alphanumeric() || ch == '_' || ch == '.';
    let mut total: u64 = 0;
    let mut i = 0;
    while i < c.len() {
        let starts = (c[i].is_ascii_digit() || c[i] == '.') && (i == 0 || !word(c[i - 1]));
        if !starts {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut digits = false;
        while j < c.len() && (c[j].is_ascii_digit() || c[j] == '.' || c[j] == '_') {
            digits |= c[j].is_ascii_digit();
            j += 1;
        }
        if digits && j < c.len() && (c[j] == 'e' || c[j] == 'E') {
            let mut k = j + 1;
            if k < c.len() && (c[k] == '+' || c[k] == '-') {
                k += 1;
            }
            let mut exp: u64 = 0;
            let from = k;
            while k < c.len() && (c[k].is_ascii_digit() || c[k] == '_') {
                if let Some(d) = c[k].to_digit(10) {
                    exp = exp.saturating_mul(10).saturating_add(d as u64);
                }
                k += 1;
            }
            if k > from && (k == c.len() || !word(c[k])) {
                total = total.saturating_add(exp.min(NUMERIC_MAX_TEXT));
            }
            i = k.max(i + 1);
        } else {
            i = j.max(i + 1);
        }
    }
    total
}

/// Whether an expression builds text at run of the planner rather than spelling it: a
/// concatenation or a text function. Its exponents cannot be read the way a literal's can.
fn computed_text(e: &Expr) -> bool {
    match e {
        Expr::Nested(i) | Expr::Cast { expr: i, .. } => computed_text(i),
        Expr::BinaryOp { op, .. } => {
            matches!(op, BinaryOperator::StringConcat)
                || matches!(op, BinaryOperator::Custom(c) if pg_operator_name(c) == "||")
        }
        Expr::Substring { .. } | Expr::Trim { .. } | Expr::Overlay { .. } => true,
        Expr::Function(f) => matches!(
            last_part_name(&f.name).as_deref(),
            Some(
                "repeat"
                    | "concat"
                    | "concat_ws"
                    | "format"
                    | "replace"
                    | "translate"
                    | "lpad"
                    | "rpad"
                    | "upper"
                    | "lower"
                    | "initcap"
                    | "reverse"
                    | "btrim"
                    | "ltrim"
                    | "rtrim"
                    | "substr"
                    | "substring"
                    | "left"
                    | "right"
                    | "split_part"
                    | "chr"
                    | "overlay"
                    | "regexp_replace"
                    | "regexp_substr"
                    | "array_to_string"
                    | "to_char"
                    | "text"
                    | "encode"
                    | "convert_from"
                    | "unistr"
                    | "string_agg"
                    | "quote_literal"
                    | "quote_ident"
                    | "quote_nullable"
                    | "textcat"
            )
        ),
        _ => false,
    }
}

/// What text built by an expression (`('{' || repeat('1e131071,', 6000) || '1}')::numeric[]`)
/// can hold as numbers once read as a type that holds numbers: one widest numeric for a scalar,
/// one per three bytes (`1e9` and a separator) for an array, JSON or a range.
fn numbers_in(dt: &sqlparser::ast::DataType, inner: u64) -> u64 {
    use sqlparser::ast::{DataType as D, ExactNumberInfo as E};
    match dt {
        D::Numeric(E::None) | D::Decimal(E::None) | D::Dec(E::None) => NUMERIC_MAX_TEXT,
        D::Array(
            sqlparser::ast::ArrayElemTypeDef::SquareBracket(e, _)
            | sqlparser::ast::ArrayElemTypeDef::AngleBracket(e)
            | sqlparser::ast::ArrayElemTypeDef::Parenthesis(e)
            | sqlparser::ast::ArrayElemTypeDef::ParenthesisNotNull(e)
            | sqlparser::ast::ArrayElemTypeDef::Qualified(e, _),
        ) if numbers_in(e, 0) > 0 => (inner / 3 + 1).saturating_mul(NUMERIC_MAX_TEXT),
        D::JSON | D::JSONB => (inner / 3 + 1).saturating_mul(NUMERIC_MAX_TEXT),
        D::Custom(n, _) => match last_part_name(n).as_deref() {
            Some("numrange" | "nummultirange" | "jsonb" | "json") => {
                (inner / 3 + 1).saturating_mul(NUMERIC_MAX_TEXT)
            }
            Some("numeric" | "decimal") => NUMERIC_MAX_TEXT,
            _ => 0,
        },
        _ => 0,
    }
}

/// The size of a value cast to a type that pads: `char(n)` to n characters, `bit(n)` to n bits
/// (shown as n characters), an array of them per element (and there are no more elements than
/// bytes). A `bytea` is shown as `\x` and two hex digits per byte. A type modifier of any other
/// type is counted as bytes too, which over-counts and never under-counts.
fn padded_size(dt: &sqlparser::ast::DataType, inner: u64) -> u64 {
    use sqlparser::ast::{
        ArrayElemTypeDef as A, CharacterLength as L, DataType as D, TypeModifier,
    };
    let pad = |dt: &D| -> u64 {
        match dt {
            D::Char(Some(L::IntegerLength { length, .. }))
            | D::Character(Some(L::IntegerLength { length, .. })) => length.saturating_mul(4),
            D::Bit(Some(n)) => *n,
            D::Numeric(sqlparser::ast::ExactNumberInfo::Precision(p))
            | D::Numeric(sqlparser::ast::ExactNumberInfo::PrecisionAndScale(p, _))
            | D::Decimal(sqlparser::ast::ExactNumberInfo::Precision(p))
            | D::Decimal(sqlparser::ast::ExactNumberInfo::PrecisionAndScale(p, _)) => *p,
            D::Custom(_, mods) => mods
                .iter()
                .filter_map(|m| match m {
                    TypeModifier::Number(n, _) => n.parse::<u64>().ok(),
                    _ => None,
                })
                .max()
                .unwrap_or(0)
                .saturating_mul(4),
            _ => 0,
        }
    };
    match dt {
        D::Array(
            A::SquareBracket(e, _)
            | A::AngleBracket(e)
            | A::Parenthesis(e)
            | A::ParenthesisNotNull(e)
            | A::Qualified(e, _),
        ) => {
            let one = padded_size(e, 0);
            inner.saturating_add(inner.saturating_mul(one))
        }
        D::Bytea => inner.saturating_mul(2).saturating_add(2),
        other => inner.saturating_add(pad(other)),
    }
}

/// An array or a row, as text: every element may be quoted with its quotes and backslashes
/// doubled, plus quotes and a separator, so each level of nesting can double the size
/// (`ARRAY[ARRAY['"']::text]::text`, 29 levels from one character ran PostgreSQL 17 out of 1 GB).
fn composite_text_size(b: &[u64]) -> u64 {
    sum_of(b)
        .saturating_mul(2)
        .saturating_add(3u64.saturating_mul(b.len() as u64))
        .saturating_add(24)
}

/// A binary operator's result, from its operands' sizes.
fn binary_size(op: &BinaryOperator, l: u64, r: u64) -> u64 {
    use BinaryOperator as B;
    match op {
        B::StringConcat => l.saturating_add(r),
        B::Custom(c) if pg_operator_name(c) == "||" => l.saturating_add(r),
        B::Eq
        | B::NotEq
        | B::Lt
        | B::LtEq
        | B::Gt
        | B::GtEq
        | B::And
        | B::Or
        | B::Xor
        | B::Spaceship
        | B::PGRegexMatch
        | B::PGRegexIMatch
        | B::PGRegexNotMatch
        | B::PGRegexNotIMatch
        | B::PGLikeMatch
        | B::PGILikeMatch
        | B::PGNotLikeMatch
        | B::PGNotILikeMatch
        | B::PGStartsWith
        | B::PGOverlap
        | B::AtArrow
        | B::ArrowAt
        | B::Question
        | B::QuestionAnd
        | B::QuestionPipe
        | B::AtQuestion
        | B::AtAt => 1,
        // a sum has at most one digit more than its larger operand, a product as many digits as
        // both together, a quotient up to twenty more (its scale); a timestamp or an interval is
        // already counted as SMALL
        B::Plus
        | B::Minus
        | B::Modulo
        | B::BitwiseAnd
        | B::BitwiseOr
        | B::PGBitwiseXor
        | B::PGBitwiseShiftLeft
        | B::PGBitwiseShiftRight => l.max(r).saturating_add(1),
        B::Divide => l.max(r).saturating_add(SMALL),
        B::Multiply => l.saturating_add(r),
        // `numeric ^ numeric` is bounded only by the widest numeric
        B::PGExp | B::BitwiseXor => NUMERIC_MAX_TEXT.max(l.saturating_add(r)),
        // JSON access returns part of the left operand: a chain of `->` never grows it, and the
        // text `->>` gives adds at most a space after each `:` and `,`
        B::Arrow | B::HashArrow | B::HashMinus => l,
        B::LongArrow | B::HashLongArrow => l.saturating_add(l / 2).saturating_add(2),
        // any other operator: geometric, range, text search, network... none of PostgreSQL's
        // own grows faster than its operands
        _ => l.saturating_add(r).saturating_mul(2).saturating_add(SMALL),
    }
}

/// A scalar subquery (or `ARRAY(SELECT ..)`): the size of its one value when it has no `FROM`,
/// otherwise a value computed at run time — from stored data (`Runtime`) or from rows of its own
/// making (`RowSourced`).
fn subquery_size(q: &Query, whole: &Expr) -> Result<Sz, String> {
    if let SetExpr::Select(sel) = q.body.as_ref() {
        if sel.from.is_empty() && sel.projection.len() == 1 {
            if let SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } =
                &sel.projection[0]
            {
                return size_of(e);
            }
        }
    }
    // `(SELECT v FROM (SELECT repeat('x', 8000000) v) s)`: sized through its own FROM
    if let Some(Sz::Bytes(b)) = in_query_scope(q, size_of).transpose()? {
        return Ok(Sz::Bytes(b));
    }
    Ok(if is_constant_expr(whole) {
        Sz::RowSourced
    } else {
        Sz::Runtime
    })
}

/// The arguments of a call as written, positional or named.
fn call_args(f: &sqlparser::ast::Function) -> &[FunctionArg] {
    match &f.args {
        FunctionArguments::List(l) => l.args.as_slice(),
        _ => &[],
    }
}

/// Every argument expression of a call, positional or named, in the order written.
fn all_arg_exprs(f: &sqlparser::ast::Function) -> Vec<&Expr> {
    arg_exprs(call_args(f))
}

fn arg_exprs(args: &[FunctionArg]) -> Vec<&Expr> {
    args.iter()
        .filter_map(|a| match a {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
            | FunctionArg::Named {
                arg: FunctionArgExpr::Expr(e),
                ..
            }
            | FunctionArg::ExprNamed {
                arg: FunctionArgExpr::Expr(e),
                ..
            } => Some(e),
            _ => None,
        })
        .collect()
}

fn function_size(f: &sqlparser::ast::Function, whole: &Expr) -> Result<Sz, String> {
    let sub = match &f.args {
        // `ARRAY(SELECT ..)`
        FunctionArguments::Subquery(q) => Some(subquery_size(q, whole)?),
        _ => None,
    };
    call_size(&f.name, call_args(f), sub)
}

/// The size of a call, in an expression or in `FROM`. See `known_call_size` for the list.
fn call_size(name: &ObjectName, args: &[FunctionArg], sub: Option<Sz>) -> Result<Sz, String> {
    // an unreadable name is refused by the scanner, with its own message
    let Some(fname) = last_part_name(name) else {
        return Ok(Sz::Runtime);
    };
    // `f(t.*)`, `count(*)`: a whole row is read from the data
    if args.iter().any(|a| {
        matches!(
            a,
            FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard)
                | FunctionArg::Named {
                    arg: FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard,
                    ..
                }
                | FunctionArg::ExprNamed {
                    arg: FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard,
                    ..
                }
        )
    }) {
        return Ok(Sz::Runtime);
    }
    // The size lists describe PostgreSQL's built-ins, which live in pg_catalog. A name qualified
    // with any other schema (`public.upper`, `ext.format`) is somebody else's function, and an
    // extension's function is only recognised unqualified: the schema it was installed in cannot
    // be known here. Either takes the path of an unknown function.
    let schema = qualifying_schema(name);
    let builtin = match schema.as_deref() {
        None => true,
        Some("pg_catalog") => !EXTENSION_SIZED.contains(&fname.as_str()),
        Some(_) => false,
    };
    let display = match &schema {
        Some(sc) => format!("{sc}.{fname}"),
        None => fname.clone(),
    };
    if builtin && AMPLIFIERS.contains(&fname.as_str()) {
        return amplifier_size(&fname, args);
    }
    let mut exprs = arg_exprs(args);
    // `normalize(s, NFKD)`: the form is a keyword the parser reads as a column name. In UTF-8,
    // NFC and NFD grow a text at most threefold and NFKC and NFKD elevenfold (Unicode UAX #15,
    // "Stability of the normalization forms", maximum expansion factors).
    let mut normalize_factor = 3u64;
    if builtin && fname == "normalize" && exprs.len() == 2 {
        normalize_factor = 11;
        if let Expr::Identifier(i) = exprs[1] {
            let form = i.value.to_lowercase();
            if ["nfc", "nfd", "nfkc", "nfkd"].contains(&form.as_str()) {
                exprs.pop();
                if form == "nfc" || form == "nfd" {
                    normalize_factor = 3;
                }
            }
        }
    }
    // `format('%200000000s', col)` is at least its widths whatever the column holds
    if builtin && fname == "format" {
        if let Some(widths) = format_floor(&exprs)? {
            if widths > crate::db::MAX_RESULT_BYTES as u64 {
                return Ok(Sz::Bytes(widths));
            }
        }
    }
    let mut parts: Vec<Sz> = exprs.iter().map(|e| size_of(e)).collect::<Result<_, _>>()?;
    parts.extend(sub);
    // a call that reads a column is not folded: nothing to size here
    if parts.contains(&Sz::Runtime) {
        return Ok(Sz::Runtime);
    }
    let row_sourced = parts.contains(&Sz::RowSourced);
    let sizes: Vec<u64> = parts
        .iter()
        .map(|p| match p {
            Sz::Bytes(b) => *b,
            _ => 0,
        })
        .collect();
    // grows with the rows it reads, or reads stored data by key: a run-time size, like a column
    if builtin
        && (GROWING_AGGREGATES.contains(&fname.as_str())
            || SAFE_DESPITE_FAMILY.contains(&fname.as_str()))
    {
        return Ok(Sz::Runtime);
    }
    let known = if builtin {
        known_call_size(&fname, &exprs, &sizes)?
    } else {
        None
    };
    let known = match known {
        None if builtin && fname == "normalize" => Some(
            sizes
                .first()
                .copied()
                .unwrap_or(0)
                .saturating_mul(normalize_factor)
                .saturating_add(SMALL),
        ),
        k => k,
    };
    let size = match known {
        Some(s) => s,
        None if operator_allowed(&fname) => sum_of(&sizes).saturating_add(CATALOG_TEXT),
        // refused by the function rules, with the message that says why
        None if qualified_function_rejection(name).is_some() => return Ok(Sz::Runtime),
        None if builtin && is_catalog_namespace(&fname) && is_known_read(&fname) => CATALOG_TEXT,
        None => return Err(unsized_call_refusal_named(&display, &fname)),
    };
    Ok(if row_sourced {
        Sz::RowSourced
    } else {
        Sz::Bytes(sat(size))
    })
}

fn unsized_call_refusal(name: &str) -> String {
    unsized_call_refusal_named(name, name)
}

fn unsized_call_refusal_named(display: &str, name: &str) -> String {
    format!(
        "{display}() is called with constant arguments only, so PostgreSQL may evaluate it while \
         planning, before any limit here applies — and this server does not know how large its \
         result can be, so it refuses it (fail-closed). Apply it to a column, or accept it with \
         MCP_ALLOW_FUNCTIONS={name}"
    )
}

/// The schema a function name is qualified with (`public` in `public.upper`, `s` in `db.s.f`),
/// lower-cased as PostgreSQL folds it (a quoted part keeps its case), or `None` when unqualified.
fn qualifying_schema(name: &ObjectName) -> Option<String> {
    let n = name.0.len();
    if n < 2 {
        return None;
    }
    let part = name.0[n - 2].as_ident()?;
    Some(if part.quote_style.is_some() {
        part.value.clone()
    } else {
        part.value.to_lowercase()
    })
}

/// Functions on the size list that come from extensions (PostGIS, pgvector, pgcrypto,
/// fuzzystrmatch, pg_trgm, unaccent, uuid-ossp). An extension installs into a schema chosen at
/// `CREATE EXTENSION` time, so a qualified name cannot be checked against it: these are sized
/// only when called unqualified, and a qualified call is treated as an unknown function.
const EXTENSION_SIZED: &[&str] = &[
    "similarity",
    "word_similarity",
    "strict_word_similarity",
    "show_trgm",
    "unaccent",
    "levenshtein",
    "levenshtein_less_equal",
    "soundex",
    "difference",
    "metaphone",
    "dmetaphone",
    "dmetaphone_alt",
    "digest",
    "hmac",
    "crypt",
    "gen_salt",
    "gen_random_bytes",
    "pgp_sym_encrypt",
    "pgp_sym_decrypt",
    "pgp_pub_encrypt",
    "pgp_pub_decrypt",
    "armor",
    "dearmor",
    "encrypt",
    "decrypt",
    "encrypt_iv",
    "decrypt_iv",
    "l2_distance",
    "cosine_distance",
    "inner_product",
    "l1_distance",
    "vector_dims",
    "vector_norm",
    "uuid_generate_v1",
    "uuid_generate_v1mc",
    "uuid_generate_v3",
    "uuid_generate_v4",
    "uuid_generate_v5",
    "uuid_nil",
    "uuid_ns_dns",
    "uuid_ns_url",
    "uuid_ns_oid",
    "uuid_ns_x500",
    "st_makepoint",
    "st_point",
    "st_x",
    "st_y",
    "st_srid",
    "st_distance",
    "st_dwithin",
    "st_intersects",
    "st_contains",
    "st_within",
    "st_area",
    "st_length",
    "st_npoints",
    "st_makeenvelope",
    "st_buffer",
    "st_setsrid",
    "st_transform",
    "st_astext",
    "st_asewkt",
    "st_asgeojson",
    "st_asbinary",
    "st_geomfromtext",
    "st_geogfromtext",
    "st_geomfromewkt",
    "st_geomfromgeojson",
];

/// The built-in functions this server knows a result-size bound for, as a function of the sizes
/// of their arguments (`b`, in bytes). `None` means: not on the list.
///
/// The bounds are deliberately generous upper bounds, not estimates: a case mapping may change a
/// character's byte length, JSON escaping may turn one byte into six, `to_char` may print seven
/// digits for one pattern letter. What is NOT here is as deliberate as what is: `jsonb_pretty`
/// (quadratic in nesting depth), `normalize` and `casefold` (one code point can decompose into
/// eighteen), `jsonb_path_query_array` (every subtree of the input), and every function whose name
/// nobody looked up.
fn known_call_size(name: &str, args: &[&Expr], b: &[u64]) -> Result<Option<u64>, String> {
    let sum = sum_of(b);
    let max = max_of(b);
    let arg = |i: usize| b.get(i).copied().unwrap_or(0);
    let lin = |k: u64| sum.saturating_mul(k).saturating_add(SMALL);
    let n = b.len() as u64;
    Ok(Some(match name {
        // fixed-width results: a number, a boolean, a timestamp, a hash, an identifier
        "length"
        | "char_length"
        | "character_length"
        | "octet_length"
        | "bit_length"
        | "ascii"
        | "strpos"
        | "position"
        | "starts_with"
        | "num_nulls"
        | "num_nonnulls"
        | "chr"
        | "to_hex"
        | "md5"
        | "sha224"
        | "sha256"
        | "sha384"
        | "sha512"
        | "crc32"
        | "crc32c"
        | "hashtext"
        | "now"
        | "current_timestamp"
        | "current_date"
        | "current_time"
        | "localtime"
        | "localtimestamp"
        | "statement_timestamp"
        | "transaction_timestamp"
        | "clock_timestamp"
        | "timeofday"
        | "date_trunc"
        | "date_part"
        | "date_bin"
        | "extract"
        | "make_date"
        | "make_time"
        | "make_timestamp"
        | "make_timestamptz"
        | "make_interval"
        | "age"
        | "justify_days"
        | "justify_hours"
        | "justify_interval"
        | "isfinite"
        | "to_timestamp"
        | "to_date"
        | "timezone"
        | "date"
        | "time"
        | "timetz"
        | "timestamp"
        | "timestamptz"
        | "interval"
        | "int2"
        | "int4"
        | "int8"
        | "float4"
        | "float8"
        | "bool"
        | "random"
        | "random_normal"
        | "gen_random_uuid"
        | "uuid_generate_v1"
        | "uuid_generate_v1mc"
        | "uuid_generate_v4"
        | "uuidv4"
        | "uuidv7"
        | "uuid_extract_timestamp"
        | "uuid_extract_version"
        | "current_database"
        | "current_schema"
        | "current_user"
        | "session_user"
        | "user"
        | "current_role"
        | "current_catalog"
        | "inet_client_addr"
        | "inet_client_port"
        | "inet_server_addr"
        | "inet_server_port"
        | "txid_current"
        | "txid_current_if_assigned"
        | "txid_status"
        | "cardinality"
        | "array_length"
        | "array_ndims"
        | "array_lower"
        | "array_upper"
        | "array_dims"
        | "array_position"
        | "isempty"
        | "lower_inf"
        | "upper_inf"
        | "ts_rank"
        | "ts_rank_cd"
        | "json_typeof"
        | "jsonb_typeof"
        | "json_array_length"
        | "jsonb_array_length"
        | "jsonb_path_exists"
        | "jsonb_path_match"
        | "regexp_count"
        | "regexp_instr"
        | "regexp_like"
        | "point"
        | "to_regclass"
        | "to_regtype"
        | "to_regproc"
        | "to_regprocedure"
        | "to_regoper"
        | "to_regoperator"
        | "to_regnamespace"
        | "to_regrole"
        | "to_regcollation"
        | "to_regtypemod"
        | "count"
        | "row_number"
        | "rank"
        | "dense_rank"
        | "percent_rank"
        | "cume_dist"
        | "ntile"
        | "bool_and"
        | "bool_or"
        | "every"
        | "pg_typeof"
        | "pg_backend_pid"
        | "pg_size_pretty"
        | "pg_column_size"
        | "pg_database_size"
        | "pg_relation_size"
        | "pg_total_relation_size"
        | "pg_table_size"
        | "pg_indexes_size"
        | "pg_tablespace_size"
        | "pg_is_in_recovery"
        | "pg_postmaster_start_time"
        | "pg_conf_load_time"
        | "pg_current_wal_lsn"
        | "pg_wal_lsn_diff"
        | "similarity"
        | "word_similarity"
        | "strict_word_similarity"
        | "st_makepoint"
        | "st_point"
        | "st_x"
        | "st_y"
        | "st_srid"
        | "st_distance"
        | "st_dwithin"
        | "st_intersects"
        | "st_contains"
        | "st_within"
        | "st_area"
        | "st_length"
        | "st_npoints"
        | "st_makeenvelope"
        | "levenshtein"
        | "levenshtein_less_equal"
        | "soundex"
        | "difference"
        | "digest"
        | "hmac"
        | "crypt"
        | "gen_salt"
        | "l2_distance"
        | "cosine_distance"
        | "inner_product"
        | "l1_distance"
        | "vector_dims"
        | "vector_norm"
        | "uuid_generate_v3"
        | "uuid_generate_v5"
        | "uuid_nil"
        | "uuid_ns_dns"
        | "uuid_ns_url"
        | "uuid_ns_oid"
        | "uuid_ns_x500" => SMALL,
        // pgcrypto caps it at 1024
        "gen_random_bytes" => 1024,
        _ if name.starts_with("has_") && name.ends_with("_privilege") => SMALL,
        // numeric results: about as wide as the widest argument
        "abs" | "sign" | "ceil" | "ceiling" | "floor" | "round" | "trunc" | "mod" | "div"
        | "gcd" | "lcm" | "sqrt" | "cbrt" | "ln" | "log" | "log10" | "degrees" | "radians"
        | "sin" | "cos" | "tan" | "asin" | "acos" | "atan" | "atan2" | "sind" | "cosd" | "tand"
        | "asind" | "acosd" | "atand" | "atan2d" | "cot" | "cotd" | "sinh" | "cosh" | "tanh"
        | "asinh" | "acosh" | "atanh" | "pi" | "scale" | "min_scale" | "trim_scale"
        | "width_bucket" | "numeric" | "to_number" | "sum" | "avg" | "stddev" | "stddev_pop"
        | "stddev_samp" | "variance" | "var_pop" | "var_samp" | "corr" | "covar_pop"
        | "covar_samp" | "regr_avgx" | "regr_avgy" | "regr_count" | "regr_intercept"
        | "regr_r2" | "regr_slope" | "regr_sxx" | "regr_sxy" | "regr_syy" | "bit_and"
        | "bit_or" | "bit_xor" | "percentile_cont" => max.saturating_add(SMALL),
        // bounded only by the widest numeric
        "power" | "pow" | "exp" | "factorial" => NUMERIC_MAX_TEXT.max(max),
        // one of the arguments, or a part of them
        "concat"
        | "textcat"
        | "coalesce"
        | "nullif"
        | "greatest"
        | "least"
        | "btrim"
        | "ltrim"
        | "rtrim"
        | "trim"
        | "substr"
        | "substring"
        | "left"
        | "right"
        | "split_part"
        | "regexp_substr"
        | "decode"
        | "unistr"
        | "to_ascii"
        | "reverse"
        | "overlay"
        | "array_cat"
        | "array_append"
        | "array_prepend"
        | "array_remove"
        | "numrange"
        | "int4range"
        | "int8range"
        | "tsrange"
        | "tstzrange"
        | "daterange"
        | "jsonb_set"
        | "jsonb_set_lax"
        | "jsonb_insert"
        | "jsonb_strip_nulls"
        | "json_strip_nulls"
        | "jsonb_path_query_first"
        | "text"
        | "varchar"
        | "bpchar"
        | "name"
        | "min"
        | "max"
        | "any_value"
        | "mode"
        | "percentile_disc"
        | "first_value"
        | "last_value"
        | "nth_value"
        | "lag"
        | "lead"
        | "st_setsrid"
        | "st_transform"
        | "unnest"
        | "generate_subscripts"
        | "metaphone"
        | "dmetaphone"
        | "dmetaphone_alt" => lin(1),
        "generate_series" => max.saturating_add(SMALL),
        "array" | "row" => composite_text_size(b),
        // case mapping and quoting: at most about twice the input
        "upper"
        | "lower"
        | "initcap"
        | "quote_ident"
        | "quote_literal"
        | "quote_nullable"
        | "jsonb_extract_path"
        | "jsonb_extract_path_text"
        | "json_extract_path"
        | "json_extract_path_text"
        | "jsonb_each"
        | "jsonb_each_text"
        | "json_each"
        | "json_each_text"
        | "jsonb_array_elements"
        | "jsonb_array_elements_text"
        | "json_array_elements"
        | "json_array_elements_text"
        | "jsonb_object_keys"
        | "json_object_keys"
        | "jsonb_to_record"
        | "jsonb_to_recordset"
        | "json_to_record"
        | "json_to_recordset"
        | "jsonb_populate_record"
        | "jsonb_populate_recordset"
        | "json_populate_record"
        | "json_populate_recordset"
        | "jsonb_path_query"
        | "pgp_sym_encrypt"
        | "pgp_sym_decrypt"
        | "pgp_pub_encrypt"
        | "pgp_pub_decrypt"
        | "armor"
        | "dearmor"
        | "encrypt"
        | "decrypt"
        | "encrypt_iv"
        | "decrypt_iv" => lin(2),
        // encodings: hex doubles, escape quadruples, an encoding conversion at most quadruples
        "encode" | "convert" | "convert_to" | "convert_from" | "unaccent" | "st_astext"
        | "st_asewkt" | "st_asgeojson" | "st_asbinary" => lin(4),
        // JSON: escaping turns one byte into at most six (`\u0001`)
        "to_json" | "to_jsonb" | "json_build_object" | "jsonb_build_object"
        | "json_build_array" | "jsonb_build_array" | "json_object" | "jsonb_object"
        | "row_to_json" | "array_to_json" | "json_scalar" => {
            lin(6).saturating_add(16u64.saturating_mul(n))
        }
        // text to structure: every character can become an element or a lexeme with positions
        "to_tsvector"
        | "to_tsquery"
        | "plainto_tsquery"
        | "phraseto_tsquery"
        | "websearch_to_tsquery"
        | "setweight"
        | "strip"
        | "string_to_array"
        | "regexp_split_to_array"
        | "regexp_split_to_table"
        | "string_to_table"
        | "parse_ident"
        | "array_positions"
        | "show_trgm"
        | "st_geomfromtext"
        | "st_geogfromtext"
        | "st_geomfromewkt"
        | "st_geomfromgeojson" => lin(8),
        // server state, not chosen by the caller
        "version" => 1024,
        "current_setting" | "current_schemas" => SERVER_TEXT.saturating_add(sum),
        "current_query" => MAX_SQL_LEN as u64,
        "obj_description" | "col_description" | "shobj_description" | "format_type" => CATALOG_TEXT,
        // translate(s, from, to): one character for one, each at most four bytes
        "translate" => arg(0).saturating_mul(4).saturating_add(SMALL),
        // concat_ws(sep, a, b, ...): the separator between every pair
        "concat_ws" => arg(0)
            .saturating_mul(n.saturating_sub(2))
            .saturating_add(sum_of(b.get(1..).unwrap_or(&[]))),
        // regexp_match(es)(s, pattern ..): one array per match holding every capture group, and a
        // group can hold the whole input: the input times the groups (+1 for the whole match).
        // The groups are counted as `(` in the pattern; a pattern that is not a literal is
        // counted as if every byte of it opened a group.
        // jsonb_pretty: a line per value, each indented four spaces per level of nesting
        "jsonb_pretty" => {
            let d = args.first().map_or(arg(0), |a| json_depth(a, arg(0)));
            arg(0)
                .saturating_mul(d.saturating_mul(4).saturating_add(2))
                .saturating_add(SMALL)
        }
        // jsonb_path_query_array(target, path ..): every item the path selects, and a path can
        // select every subtree (`$.**`, each byte in at most depth + 1 of them) and repeat a
        // selection as often as it is written (`$[0, 0, 0]`)
        "jsonb_path_query_array" => {
            let d = args.first().map_or(arg(0), |a| json_depth(a, arg(0)));
            arg(0)
                .saturating_mul(d.saturating_add(1))
                .saturating_mul(arg(1).saturating_add(1))
                .saturating_add(SMALL)
        }
        // casefold (PostgreSQL 18): full case folding maps a character to at most three
        "casefold" => arg(0).saturating_mul(3).saturating_add(SMALL),
        // ST_Buffer(geometry, radius [, quad_segs or 'quad_segs=N ..']): every input vertex can
        // become a round join of 4 x quad_segs + 1 points of 16 bytes, twice that as text. The
        // input has at most one vertex per two bytes. Measured in round 2 of the 0.1.14 review on
        // PostGIS 3.5: a 5000-point MULTIPOINT with quad_segs=64 was 20.6 MB, 41 MB as text, which
        // the earlier bound put at 9 MB.
        "st_buffer" => {
            let k = match args.get(2) {
                None => 8,
                Some(a) => buffer_quad_segs(a),
            };
            (arg(0) / 2 + 1)
                .saturating_mul(k.saturating_mul(4).saturating_add(1))
                .saturating_mul(32)
        }
        "regexp_match" | "regexp_matches" => {
            let groups = args
                .get(1)
                .map(|p| {
                    let texts = literal_texts(p);
                    if texts.is_empty() {
                        arg(1)
                    } else {
                        texts
                            .iter()
                            .map(|t| t.matches('(').count() as u64)
                            .max()
                            .unwrap_or(0)
                    }
                })
                .unwrap_or(0)
                .saturating_add(1);
            arg(0)
                .saturating_add(16)
                .saturating_mul(groups)
                .saturating_add(SMALL)
        }
        // regexp_replace(s, pattern, replacement ..): at most one match per position, each
        // replaced by the replacement, whose `\N` references can each bring a whole match back
        // ts_headline([config,] document, query [, options]): the document, with the start and
        // stop markers (from the options, `<b>`/`</b>` by default) around every word at most
        "ts_headline" => {
            max.saturating_add(max.saturating_mul(sum.saturating_sub(max).saturating_add(8)))
        }
        "regexp_replace" => {
            let (s, rep) = (arg(0), arg(2));
            s.saturating_add(s.saturating_add(1).saturating_mul(rep))
                .saturating_add(rep.saturating_mul(s) / 2)
        }
        // to_char(value, pattern): one pattern letter prints at most about eight characters
        "to_char" => arg(0)
            .saturating_add(arg(1).saturating_mul(8))
            .saturating_add(SMALL),
        // array_to_string(array, sep [, null]): a separator (or the null text) per element, and
        // there are no more elements than bytes
        "array_to_string" => {
            let a = arg(0);
            a.saturating_add(a.saturating_mul(arg(1).saturating_add(arg(2))))
        }
        "format" => match format_size(args, b, false)? {
            Some(s) => s,
            None => return Ok(None),
        },
        _ => return Ok(None),
    }))
}

/// The deepest nesting of `[` and `{` in a JSON literal (outside its strings), or `whole` (its
/// size: no deeper than that) when it is not a literal.
fn json_depth(e: &Expr, whole: u64) -> u64 {
    let texts = literal_texts(e);
    if texts.is_empty() {
        return whole;
    }
    texts
        .iter()
        .map(|t| {
            let (mut depth, mut max, mut in_str, mut esc) = (0u64, 0u64, false, false);
            for c in t.chars() {
                if in_str {
                    match (esc, c) {
                        (true, _) => esc = false,
                        (false, '\\') => esc = true,
                        (false, '"') => in_str = false,
                        _ => {}
                    }
                    continue;
                }
                match c {
                    '"' => in_str = true,
                    '[' | '{' => {
                        depth += 1;
                        max = max.max(depth);
                    }
                    ']' | '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            max
        })
        .max()
        .unwrap_or(0)
}

/// The `quad_segs` of an ST_Buffer call's third argument: an integer, or `quad_segs=N` in a
/// parameter string (8 when the string does not set it). Anything else counts as a million.
fn buffer_quad_segs(a: &Expr) -> u64 {
    if let Ok(Num::Val(v)) = const_number(a) {
        return bytes_of(v.abs());
    }
    let texts = literal_texts(a);
    if texts.is_empty() {
        return 1_000_000;
    }
    texts
        .iter()
        .map(|t| {
            let l = t.to_lowercase();
            match l.find("quad_segs=") {
                None => 8,
                Some(at) => l[at + 10..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(1_000_000),
            }
        })
        .max()
        .unwrap_or(8)
}

/// The size of `format(fmt, args..)`: the format string's own text, plus for each conversion the
/// larger of its width and its argument (`%I` and `%L` quote, so twice the argument). Widths are
/// read from the string and from `*` arguments; a constant width this cannot evaluate, or a format
/// string that is constant but not a literal it can read, is refused. With `floor`, arguments that
/// read a column count as empty, and `None` means a width itself comes from a column.
fn format_size(args: &[&Expr], b: &[u64], floor: bool) -> Result<Option<u64>, String> {
    let Some(fmt) = args.first() else {
        return Ok(Some(0));
    };
    let texts = literal_texts(fmt);
    if texts.is_empty() {
        if floor {
            return Ok(None);
        }
        return Err(format!(
            "format() with a format string it cannot read (`{fmt}`) — widths in it are folded \
             while planning, and this server refuses a format it cannot size (write it as a \
             string literal)"
        ));
    }
    let mut worst = 0u64;
    for t in &texts {
        match format_text_size(t, &args[1..], b.get(1..).unwrap_or(&[]))? {
            Some(s) => worst = worst.max(s),
            None => return Ok(None),
        }
    }
    Ok(Some(worst))
}

/// `format_size` for a call that may read columns: the bytes its widths alone guarantee.
fn format_floor(args: &[&Expr]) -> Result<Option<u64>, String> {
    if args.is_empty() || !is_constant_expr(args[0]) {
        return Ok(None);
    }
    let zeros = vec![0u64; args.len()];
    format_size(args, &zeros, true)
}

fn format_text_size(fmt: &str, args: &[&Expr], sizes: &[u64]) -> Result<Option<u64>, String> {
    let c: Vec<char> = fmt.chars().collect();
    let digits = |i: &mut usize| -> Option<u64> {
        let start = *i;
        let mut v: u64 = 0;
        while *i < c.len() && c[*i].is_ascii_digit() {
            v = v
                .saturating_mul(10)
                .saturating_add(c[*i] as u64 - '0' as u64);
            *i += 1;
        }
        (*i > start).then_some(v)
    };
    let mut total: u64 = 0;
    let mut next = 0usize; // the next argument a conversion without a position takes (0-based)
    let mut i = 0;
    while i < c.len() {
        if c[i] != '%' {
            total = total.saturating_add(c[i].len_utf8() as u64);
            i += 1;
            continue;
        }
        i += 1;
        if i < c.len() && c[i] == '%' {
            total = total.saturating_add(1);
            i += 1;
            continue;
        }
        // %[position$][flags][width]type
        let mut position = None;
        let save = i;
        if let Some(p) = digits(&mut i) {
            if i < c.len() && c[i] == '$' {
                position = Some(p);
                i += 1;
            } else {
                i = save;
            }
        }
        while i < c.len() && c[i] == '-' {
            i += 1;
        }
        let mut width: u64 = 0;
        if i < c.len() && c[i] == '*' {
            i += 1;
            let save = i;
            let mut idx = next;
            if let Some(p) = digits(&mut i) {
                if i < c.len() && c[i] == '$' {
                    idx = (p as usize).saturating_sub(1);
                    i += 1;
                } else {
                    i = save;
                }
            }
            next = idx + 1;
            if let Some(w) = args.get(idx) {
                match const_number(w)? {
                    Num::Val(v) => width = bytes_of(v.abs()),
                    Num::Runtime => return Ok(None),
                    Num::Unknown => {
                        return Err(format!(
                            "format() with a width it cannot evaluate (`{w}`) — a constant width \
                             is folded while planning, and this server refuses one it cannot \
                             size (write the width as a plain number)"
                        ))
                    }
                }
            }
        } else if let Some(w) = digits(&mut i) {
            width = w;
        }
        let Some(&ty) = c.get(i) else {
            break; // PostgreSQL refuses an unterminated conversion
        };
        i += 1;
        let idx = match position {
            Some(p) => (p as usize).saturating_sub(1),
            None => next,
        };
        next = idx + 1;
        let a = sizes.get(idx).copied().unwrap_or(0);
        let piece = match ty {
            's' => a,
            // quoting doubles every quote and adds the quotes (and an E prefix)
            'I' | 'L' => a.saturating_mul(2).saturating_add(3),
            _ => break, // PostgreSQL refuses an unknown conversion
        };
        total = total.saturating_add(piece.max(width));
    }
    Ok(Some(sat(total)))
}

fn amplifier_refusal(name: &str, why: &str) -> String {
    format!(
        "{name}() with {why} — a constant count is folded while planning, and this server refuses \
         one it cannot size (write the count as a plain number)"
    )
}

/// The count argument of an amplifier: its value, `None` when it reads a column, or a refusal when
/// it is constant and cannot be evaluated.
fn amplifier_count(name: &str, e: &Expr) -> Result<Option<f64>, String> {
    match const_number(e)? {
        Num::Val(v) => Ok(Some(v)),
        Num::Runtime => Ok(None),
        Num::Unknown => Err(amplifier_refusal(
            name,
            &format!("a constant count it cannot evaluate (`{e}`)"),
        )),
    }
}

fn amplifier_size(name: &str, list: &[FunctionArg]) -> Result<Sz, String> {
    let mut args = Vec::new();
    for a in list {
        match a {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => args.push(e),
            FunctionArg::Unnamed(_) => return Err(unsized_call_refusal(name)),
            // PostgreSQL's own amplifiers take no named arguments, but a same-named function in
            // another schema might; nothing here can say which argument is the count.
            FunctionArg::Named { .. } | FunctionArg::ExprNamed { .. } => {
                if arg_exprs(list).iter().all(|e| !is_constant_expr(e)) {
                    return Ok(Sz::Runtime);
                }
                return Err(amplifier_refusal(name, "named arguments"));
            }
        }
    }
    // a unit that reads a column is not folded; one made at run time from constant rows is not
    // sized, and multiplying it is refused
    let unit = |e: &Expr| -> Result<Option<u64>, String> {
        match size_of(e)? {
            Sz::Bytes(b) => Ok(Some(b.max(1))),
            Sz::Runtime => Ok(None),
            Sz::RowSourced => Err(amplifier_refusal(
                name,
                &format!("a value it cannot size (`{e}`)"),
            )),
        }
    };
    Ok(match (name, args.as_slice()) {
        // repeat(text, n) -> len(text) * n
        ("repeat", [s, n]) => {
            let count = amplifier_count(name, n)?;
            match (unit(s)?, count) {
                (Some(u), Some(c)) => Sz::Bytes(bytes_of(u as f64 * c.round())),
                _ => Sz::Runtime,
            }
        }
        // lpad/rpad(text, n [, fill]) -> n characters of up to 4 bytes each, whatever the text is
        ("lpad", [s, n]) | ("rpad", [s, n]) | ("lpad", [s, n, _]) | ("rpad", [s, n, _]) => {
            let count = amplifier_count(name, n)?;
            unit(s)?;
            if let Some(fill) = args.get(2) {
                unit(fill)?;
            }
            let width = match args.get(2) {
                None => 1,
                Some(fill) => match fill {
                    Expr::Value(v) => string_literal_text(&v.value)
                        .map(|t| t.chars().map(char::len_utf8).max().unwrap_or(1) as u64)
                        .unwrap_or(4),
                    _ => 4,
                },
            };
            match count {
                Some(c) => Sz::Bytes(bytes_of(c.round() * width as f64)),
                None => Sz::Runtime,
            }
        }
        // array_fill(value, ARRAY[d1, d2..] [, lower bounds]) -> d1 * d2 * .. elements
        ("array_fill", [v, dims, ..]) => {
            if !is_constant_expr(dims) {
                return Ok(Sz::Runtime);
            }
            let mut d: &Expr = dims;
            while let Expr::Nested(i) | Expr::Cast { expr: i, .. } = d {
                d = i.as_ref();
            }
            let Expr::Array(arr) = d else {
                return Err(amplifier_refusal(
                    name,
                    &format!("dimensions it cannot read (`{dims}`)"),
                ));
            };
            let mut n = 1f64;
            for e in &arr.elem {
                match amplifier_count(name, e)? {
                    Some(c) => n *= c.round().max(0.0),
                    None => return Ok(Sz::Runtime),
                }
            }
            let elem = match unit(v)? {
                Some(u) => u.max(8),
                None => return Ok(Sz::Runtime),
            };
            Sz::Bytes(bytes_of(n * elem as f64))
        }
        // replace(text, from, to) -> at most len(text) * len(to)
        ("replace", [s, from, to]) => {
            if matches!(size_of(from)?, Sz::Runtime) {
                return Ok(Sz::Runtime);
            }
            match (unit(s)?, unit(to)?) {
                (Some(a), Some(b)) => Sz::Bytes(sat(a.saturating_mul(b))),
                _ => Sz::Runtime,
            }
        }
        // another arity: not PostgreSQL's function
        _ if arg_exprs(list).iter().any(|e| !is_constant_expr(e)) => Sz::Runtime,
        _ => return Err(unsized_call_refusal(name)),
    })
}

/// What a column of a derived table, a CTE, a `VALUES` list or a `LATERAL` subquery stands for.
///
/// PostgreSQL pulls such a subquery up into the query that reads it and puts the defining
/// expression in place of every reference, then folds it: in
/// `SELECT repeat(v, 120) FROM (SELECT repeat('x', 8000000) v) s` the planner builds
/// `repeat(repeat('x', 8000000), 120)`, 960 MB, although each piece on its own looks small (review of
/// 0.1.14, #1: out of a 1 GB limit on PostgreSQL 17). So a reference to such a column is sized,
/// and evaluated as a count, through what defines it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ColDef {
    sz: Sz,
    num: Num,
}

impl ColDef {
    const RUNTIME: ColDef = ColDef {
        sz: Sz::Runtime,
        num: Num::Runtime,
    };

    fn of(e: &Expr) -> ColDef {
        ColDef {
            sz: size_of(e).unwrap_or(Sz::Runtime),
            num: const_number(e).unwrap_or(Num::Unknown),
        }
    }

    /// Several definitions a name may stand for (a `VALUES` column, both sides of a `UNION`, an
    /// ambiguous name): the largest, and a constant one wins over a run-time one (fail closed).
    fn join(self, o: ColDef) -> ColDef {
        let sz = match (self.sz, o.sz) {
            (Sz::Bytes(a), Sz::Bytes(b)) => Sz::Bytes(a.max(b)),
            (Sz::Bytes(a), _) | (_, Sz::Bytes(a)) => Sz::Bytes(a),
            (Sz::RowSourced, _) | (_, Sz::RowSourced) => Sz::RowSourced,
            _ => Sz::Runtime,
        };
        let num = match (self.num, o.num) {
            (Num::Unknown, _) | (_, Num::Unknown) => Num::Unknown,
            (Num::Val(a), Num::Val(b)) => Num::Val(a.max(b)),
            (Num::Val(a), _) | (_, Num::Val(a)) => Num::Val(a),
            _ => Num::Runtime,
        };
        ColDef { sz, num }
    }
}

/// The columns a query hands on, by position; `opaque` when some of them cannot be known (a `*`
/// over a stored table, a set-returning function).
#[derive(Debug, Clone, Default)]
struct Outputs {
    cols: Vec<(Option<String>, ColDef)>,
    opaque: bool,
}

/// The relations of one `FROM`: the columns of those whose columns are known, and the names of
/// those whose columns are not (a stored table, a set-returning function, a CTE still being read).
#[derive(Debug, Default)]
struct Scope {
    cols: Vec<(Option<String>, String, ColDef)>,
    opaque: Vec<Option<String>>,
}

thread_local! {
    /// The `FROM` scopes around the expression being sized, innermost last.
    static SCOPES: std::cell::RefCell<Vec<Scope>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The CTEs in reach, innermost `WITH` last; `None` while a CTE is being read (a recursive
    /// reference), which makes its columns run time.
    static CTE_FRAMES: std::cell::RefCell<Vec<std::collections::HashMap<String, Option<Outputs>>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The outputs already worked out, by query address, for one scan.
    static OUTPUT_MEMO: std::cell::RefCell<std::collections::HashMap<usize, Outputs>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn lower(i: &sqlparser::ast::Ident) -> String {
    if i.quote_style.is_some() {
        i.value.clone()
    } else {
        i.value.to_lowercase()
    }
}

/// What a column reference stands for, or `None` when it reads data (or cannot be resolved to a
/// definition). An unqualified name that a known definition could supply takes that definition
/// even when a stored table in the same `FROM` might also supply it: fail closed.
fn resolve_column(parts: &[sqlparser::ast::Ident]) -> Option<ColDef> {
    SCOPES.with(|s| {
        let scopes = s.borrow();
        match parts {
            // A name a scope is known to supply binds there. A scope with a stored table might
            // supply it too, or not: the search goes on outward, and a constant definition found
            // further out is taken (round 2 of the 0.1.14 review: `(SELECT repeat(v, 120) FROM t)`
            // over `(SELECT repeat('x', 8000000) v) s` stopped at `t`).
            [name] => {
                let n = lower(name);
                for sc in scopes.iter().rev() {
                    let mut found: Option<ColDef> = None;
                    for (_, c, d) in &sc.cols {
                        if *c == n {
                            found = Some(match found {
                                Some(f) => f.join(*d),
                                None => *d,
                            });
                        }
                    }
                    if found.is_some() {
                        return found;
                    }
                }
                None
            }
            [rel, col] => {
                let (r, c) = (lower(rel), lower(col));
                for sc in scopes.iter().rev() {
                    let mut found: Option<ColDef> = None;
                    let mut rel_known = false;
                    for (rn, cn, d) in &sc.cols {
                        if rn.as_deref() == Some(r.as_str()) {
                            rel_known = true;
                            if *cn == c {
                                found = Some(match found {
                                    Some(f) => f.join(*d),
                                    None => *d,
                                });
                            }
                        }
                    }
                    if found.is_some() {
                        return found;
                    }
                    if rel_known || sc.opaque.iter().any(|o| o.as_deref() == Some(r.as_str())) {
                        return None;
                    }
                }
                None
            }
            _ => None,
        }
    })
}

/// `(s).n`: a field of a whole-row reference, the same column as `s.n`.
fn row_field(
    root: &Expr,
    chain: &[sqlparser::ast::AccessExpr],
) -> Option<Vec<sqlparser::ast::Ident>> {
    let mut r = root;
    while let Expr::Nested(i) = r {
        r = i;
    }
    match (r, chain) {
        (Expr::Identifier(rel), [sqlparser::ast::AccessExpr::Dot(Expr::Identifier(col))]) => {
            Some(vec![rel.clone(), col.clone()])
        }
        _ => None,
    }
}

/// Set-returning functions: their rows are produced at run time, never folded into one value.
fn returns_rows(name: &str) -> bool {
    matches!(
        name,
        "generate_series"
            | "generate_subscripts"
            | "unnest"
            | "regexp_matches"
            | "regexp_split_to_table"
            | "string_to_table"
            | "jsonb_path_query"
            | "ts_stat"
            | "ts_debug"
    ) || ((name.starts_with("json_") || name.starts_with("jsonb_"))
        && [
            "_each",
            "_each_text",
            "_array_elements",
            "_array_elements_text",
            "_object_keys",
            "_to_record",
            "_to_recordset",
            "_populate_record",
            "_populate_recordset",
        ]
        .iter()
        .any(|s| name.ends_with(s)))
        || is_catalog_namespace(name)
}

/// The scope of a `SELECT`'s `FROM`, built left to right so a `LATERAL` item sees the ones before
/// it. Pushed onto `SCOPES` while it is built; the caller pops it.
fn push_select_scope(sel: &sqlparser::ast::Select) {
    SCOPES.with(|s| s.borrow_mut().push(Scope::default()));
    for twj in &sel.from {
        add_table_factor(&twj.relation);
        for j in &twj.joins {
            add_table_factor(&j.relation);
        }
    }
}

fn pop_scope() {
    SCOPES.with(|s| {
        s.borrow_mut().pop();
    });
}

fn add_outputs(rel: Option<String>, alias: &Option<TableAlias>, out: &Outputs) {
    let renames: Vec<String> = alias
        .as_ref()
        .map(|a| a.columns.iter().map(|c| lower(&c.name)).collect())
        .unwrap_or_default();
    SCOPES.with(|s| {
        let mut s = s.borrow_mut();
        let top = s.last_mut().expect("a scope is pushed");
        for (i, (name, def)) in out.cols.iter().enumerate() {
            if let Some(n) = renames.get(i).cloned().or_else(|| name.clone()) {
                top.cols.push((rel.clone(), n, *def));
            }
        }
        if out.opaque {
            top.opaque.push(rel);
        }
    });
}

fn add_opaque(rel: Option<String>) {
    SCOPES.with(|s| {
        if let Some(top) = s.borrow_mut().last_mut() {
            top.opaque.push(rel);
        }
    });
}

fn add_table_factor(tf: &TableFactor) {
    let alias_name = |a: &Option<TableAlias>| a.as_ref().map(|a| lower(&a.name));
    match tf {
        TableFactor::Table {
            name,
            args: None,
            alias,
            ..
        } => {
            let cte = match name.0.as_slice() {
                [one] => one.as_ident().and_then(|i| {
                    let n = lower(i);
                    CTE_FRAMES.with(|f| {
                        f.borrow()
                            .iter()
                            .rev()
                            .find_map(|fr| fr.get(&n).cloned())
                            .map(|o| (n, o))
                    })
                }),
                _ => None,
            };
            match cte {
                Some((n, Some(out))) => add_outputs(alias_name(alias).or(Some(n)), alias, &out),
                Some((n, None)) => add_opaque(alias_name(alias).or(Some(n))),
                None => add_opaque(alias_name(alias).or_else(|| last_part_name(name))),
            }
        }
        TableFactor::Table {
            name,
            args: Some(a),
            alias,
            ..
        } => add_function_factor(name, &a.args, alias),
        TableFactor::Function {
            name, args, alias, ..
        } => add_function_factor(name, args, alias),
        TableFactor::Derived {
            subquery, alias, ..
        } => {
            let out = query_outputs(subquery, false);
            add_outputs(alias_name(alias), alias, &out);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            add_table_factor(&table_with_joins.relation);
            for j in &table_with_joins.joins {
                add_table_factor(&j.relation);
            }
        }
        TableFactor::UNNEST { alias, .. }
        | TableFactor::TableFunction { alias, .. }
        | TableFactor::JsonTable { alias, .. }
        | TableFactor::XmlTable { alias, .. } => add_opaque(alias_name(alias)),
        _ => add_opaque(None),
    }
}

/// A function in `FROM`. One that returns a single value is folded and pulled up like a
/// derived table (`FROM repeat('x', 8000000) r`); one that returns rows is run time.
fn add_function_factor(name: &ObjectName, args: &[FunctionArg], alias: &Option<TableAlias>) {
    let fname = last_part_name(name);
    let rel = alias
        .as_ref()
        .map(|a| lower(&a.name))
        .or_else(|| fname.clone());
    let Some(f) = fname else {
        return add_opaque(rel);
    };
    if returns_rows(&f) {
        return add_opaque(rel);
    }
    let sz = call_size(name, args, None).unwrap_or(Sz::Runtime);
    let num = match sz {
        Sz::Runtime => Num::Runtime,
        _ => Num::Unknown,
    };
    let col = alias
        .as_ref()
        .and_then(|a| a.columns.first().map(|c| lower(&c.name)))
        .or_else(|| rel.clone());
    SCOPES.with(|s| {
        if let Some(top) = s.borrow_mut().last_mut() {
            if let Some(c) = col {
                top.cols.push((rel, c, ColDef { sz, num }));
            }
        }
    });
}

/// Pushes the CTEs of a `WITH` onto `CTE_FRAMES`, reading each in order (a CTE sees the ones
/// before it). Of a recursive CTE only the non-recursive term is read: the recursive term runs at
/// execution, from rows, and is run time like a column. The caller pops the frame.
fn push_cte_frame(with: &sqlparser::ast::With) {
    let mut frame = std::collections::HashMap::new();
    for c in &with.cte_tables {
        frame.insert(lower(&c.alias.name), None);
    }
    CTE_FRAMES.with(|f| f.borrow_mut().push(frame));
    for c in &with.cte_tables {
        let self_ref = with.recursive && references_relation(&c.query, &lower(&c.alias.name));
        let mut out = query_outputs(&c.query, self_ref);
        let renames: Vec<String> = c.alias.columns.iter().map(|d| lower(&d.name)).collect();
        for (i, (n, _)) in out.cols.iter_mut().enumerate() {
            if let Some(r) = renames.get(i) {
                *n = Some(r.clone());
            }
        }
        CTE_FRAMES.with(|f| {
            if let Some(top) = f.borrow_mut().last_mut() {
                top.insert(lower(&c.alias.name), Some(out));
            }
        });
    }
}

fn pop_cte_frame() {
    CTE_FRAMES.with(|f| {
        f.borrow_mut().pop();
    });
}

/// The columns a query hands on. `non_recursive` keeps only the first term of a `UNION`, for a
/// CTE in `WITH RECURSIVE`.
fn query_outputs(q: &Query, non_recursive: bool) -> Outputs {
    let key = q as *const Query as usize;
    if let Some(o) = OUTPUT_MEMO.with(|m| m.borrow().get(&key).cloned()) {
        return o;
    }
    if let Some(w) = &q.with {
        push_cte_frame(w);
    }
    let out = body_outputs(&q.body, non_recursive);
    if q.with.is_some() {
        pop_cte_frame();
    }
    OUTPUT_MEMO.with(|m| m.borrow_mut().insert(key, out.clone()));
    out
}

fn body_outputs(se: &SetExpr, non_recursive: bool) -> Outputs {
    match se {
        SetExpr::Select(sel) => {
            push_select_scope(sel);
            let mut out = Outputs::default();
            for item in &sel.projection {
                match item {
                    SelectItem::UnnamedExpr(e) => {
                        let name = match e {
                            Expr::Identifier(i) => Some(lower(i)),
                            Expr::CompoundIdentifier(v) => v.last().map(lower),
                            Expr::Function(f) => last_part_name(&f.name),
                            _ => None,
                        };
                        out.cols.push((name, ColDef::of(e)));
                    }
                    SelectItem::ExprWithAlias { expr, alias } => {
                        out.cols.push((Some(lower(alias)), ColDef::of(expr)));
                    }
                    // `*` hands on every column in reach, and the unknown ones of stored tables
                    _ => SCOPES.with(|s| {
                        if let Some(top) = s.borrow().last() {
                            for (_, c, d) in &top.cols {
                                out.cols.push((Some(c.clone()), *d));
                            }
                            out.opaque |= !top.opaque.is_empty();
                        }
                    }),
                }
            }
            pop_scope();
            out
        }
        SetExpr::Values(v) => {
            let width = v.rows.iter().map(|r| r.len()).max().unwrap_or(0);
            let mut out = Outputs::default();
            for i in 0..width {
                let mut def: Option<ColDef> = None;
                for row in &v.rows {
                    if let Some(e) = row.get(i) {
                        let d = ColDef::of(e);
                        def = Some(match def {
                            Some(x) => x.join(d),
                            None => d,
                        });
                    }
                }
                out.cols.push((
                    Some(format!("column{}", i + 1)),
                    def.unwrap_or(ColDef::RUNTIME),
                ));
            }
            out
        }
        SetExpr::Query(q) => query_outputs(q, non_recursive),
        SetExpr::SetOperation { left, right, .. } => {
            let l = body_outputs(left, non_recursive);
            if non_recursive {
                return l;
            }
            let r = body_outputs(right, false);
            let mut out = l;
            for (i, (_, d)) in out.cols.iter_mut().enumerate() {
                if let Some((_, rd)) = r.cols.get(i) {
                    *d = d.join(*rd);
                }
            }
            out.opaque |= r.opaque;
            out
        }
        _ => Outputs {
            cols: Vec::new(),
            opaque: true,
        },
    }
}

/// Whether a query names a relation (here: a CTE referring to itself).
fn references_relation(q: &Query, name: &str) -> bool {
    struct Finder<'a>(&'a str, bool);
    impl Visitor for Finder<'_> {
        type Break = ();
        fn pre_visit_relation(&mut self, r: &ObjectName) -> ControlFlow<()> {
            if let [one] = r.0.as_slice() {
                if one.as_ident().map(lower).as_deref() == Some(self.0) {
                    self.1 = true;
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        }
    }
    let mut f = Finder(name, false);
    let _ = q.visit(&mut f);
    f.1
}

/// Runs `f` on the one projected expression of a single-`SELECT` query, inside that query's
/// `WITH` and `FROM` scopes, or returns `None` for any other shape.
fn in_query_scope<T>(q: &Query, f: impl FnOnce(&Expr) -> T) -> Option<T> {
    let SetExpr::Select(sel) = q.body.as_ref() else {
        return None;
    };
    let [SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. }] =
        sel.projection.as_slice()
    else {
        return None;
    };
    if let Some(w) = &q.with {
        push_cte_frame(w);
    }
    push_select_scope(sel);
    let r = f(e);
    pop_scope();
    if q.with.is_some() {
        pop_cte_frame();
    }
    Some(r)
}

/// True when an expression reads no column, no parameter and no stored relation, i.e. PostgreSQL
/// can fold it at plan time (or, for a subquery over rows of its own making, compute it from
/// constants alone before the first row).
///
/// This is the whole distinction the size estimate rests on. `repeat('x', 100000000)` is folded
/// before the query runs and costs the backend the full result; `repeat(col, 100000000)` cannot be
/// folded at all, because `col` is not known until execution, so the planner does not build it.
///
/// An array subscript or a field of a constant is constant (`(ARRAY[200000000])[1]`, R-N2 of the
/// 0.1.13 review), and so is a subquery that reads no stored relation and refers to nothing
/// outside itself (`(SELECT max(g) FROM generate_series(200000000, 200000000) g)`).
fn is_constant_expr(expr: &Expr) -> bool {
    struct HasColumn {
        found: bool,
        // nesting depth inside a subquery already known to be constant
        skip: usize,
        stack: Vec<bool>,
    }
    impl Visitor for HasColumn {
        type Break = ();
        fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
            let s = self.skip > 0 || query_rows_are_constant(q);
            self.stack.push(s);
            if s {
                self.skip += 1;
            }
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _: &Query) -> ControlFlow<()> {
            if self.stack.pop() == Some(true) {
                self.skip -= 1;
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
            if self.skip > 0 {
                return ControlFlow::Continue(());
            }
            // a column of a derived table or CTE defined by constants is a constant
            let constant_column = |parts: &[sqlparser::ast::Ident]| {
                resolve_column(parts).is_some_and(|d| d.sz != Sz::Runtime)
            };
            let reads = match e {
                Expr::Identifier(i) => !constant_column(std::slice::from_ref(i)),
                Expr::CompoundIdentifier(v) => !constant_column(v),
                Expr::Value(v) => matches!(v.value, Value::Placeholder(_)),
                _ => false,
            };
            if reads {
                self.found = true;
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_relation(&mut self, _: &ObjectName) -> ControlFlow<()> {
            if self.skip > 0 {
                return ControlFlow::Continue(());
            }
            // a subquery reading a table is not a constant
            self.found = true;
            ControlFlow::Break(())
        }
    }
    let mut h = HasColumn {
        found: false,
        skip: 0,
        stack: Vec::new(),
    };
    let _ = expr.visit(&mut h);
    !h.found
}

thread_local! {
    /// The CTEs of the statement being validated whose rows are built from constants alone, with
    /// the column names they expose. Set by `validate_readonly` for the duration of one scan.
    static CONSTANT_CTES: std::cell::RefCell<std::collections::HashMap<String, Vec<String>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// The CTE names (of `names`) a query reads as relations.
fn cte_references(
    q: &Query,
    names: &std::collections::HashSet<String>,
) -> std::collections::HashSet<String> {
    struct Refs<'a>(
        &'a std::collections::HashSet<String>,
        std::collections::HashSet<String>,
    );
    impl Visitor for Refs<'_> {
        type Break = ();
        fn pre_visit_relation(&mut self, r: &ObjectName) -> ControlFlow<()> {
            if let [one] = r.0.as_slice() {
                if let Some(i) = one.as_ident() {
                    let n = i.value.to_lowercase();
                    if self.0.contains(&n) {
                        self.1.insert(n);
                    }
                }
            }
            ControlFlow::Continue(())
        }
    }
    let mut r = Refs(names, std::collections::HashSet::new());
    let _ = q.visit(&mut r);
    r.1
}

/// Records the constant CTEs of a statement for `query_rows_are_constant` and turns on the size
/// memo for one scan; forgets both when dropped.
struct ConstantCteScope;

impl ConstantCteScope {
    fn enter(stmt: &Statement) -> Self {
        #[derive(Default)]
        struct Ctes(Vec<(String, Query, Vec<String>)>);
        impl Visitor for Ctes {
            type Break = ();
            fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
                if let Some(with) = &q.with {
                    for c in &with.cte_tables {
                        let mut cols: Vec<String> = c
                            .alias
                            .columns
                            .iter()
                            .map(|d| d.name.value.to_lowercase())
                            .collect();
                        output_names(&c.query.body, true, &mut cols);
                        self.0
                            .push((c.alias.name.value.to_lowercase(), (*c.query).clone(), cols));
                    }
                }
                ControlFlow::Continue(())
            }
        }
        let mut ctes = Ctes::default();
        let _ = stmt.visit(&mut ctes);
        // start from "all constant" and strike out until nothing changes: a CTE that reads a
        // stored relation, or a CTE that is not constant, is not constant
        SIZE_MEMO.with(|m| *m.borrow_mut() = Some(std::collections::HashMap::new()));
        SCOPES.with(|m| m.borrow_mut().clear());
        CTE_FRAMES.with(|m| m.borrow_mut().clear());
        OUTPUT_MEMO.with(|m| m.borrow_mut().clear());
        CONSTANT_CTES.with(|m| {
            let mut m = m.borrow_mut();
            m.clear();
            for (n, _, cols) in &ctes.0 {
                m.insert(n.clone(), cols.clone());
            }
        });
        // Each body is read once, with every CTE assumed constant; a CTE that is not constant on
        // its own then makes every CTE that reads it non-constant, followed along the reverse
        // references. This is the same answer as striking out until nothing changes, in time
        // linear in the statement (a 2900-CTE chain listed in reverse order took 2.2 s that way).
        let names: std::collections::HashSet<String> =
            ctes.0.iter().map(|(n, _, _)| n.clone()).collect();
        let mut readers: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut queue: Vec<String> = Vec::new();
        for (n, q, _) in &ctes.0 {
            for r in cte_references(q, &names) {
                readers.entry(r).or_default().push(n.clone());
            }
            if !query_rows_are_constant(q) {
                queue.push(n.clone());
            }
        }
        while let Some(n) = queue.pop() {
            if CONSTANT_CTES.with(|m| m.borrow_mut().remove(&n)).is_some() {
                if let Some(rs) = readers.get(&n) {
                    queue.extend(rs.iter().cloned());
                }
            }
        }
        ConstantCteScope
    }
}

impl Drop for ConstantCteScope {
    fn drop(&mut self) {
        SIZE_MEMO.with(|m| *m.borrow_mut() = None);
        SCOPES.with(|m| m.borrow_mut().clear());
        CTE_FRAMES.with(|m| m.borrow_mut().clear());
        OUTPUT_MEMO.with(|m| m.borrow_mut().clear());
        CONSTANT_CTES.with(|m| m.borrow_mut().clear());
    }
}

/// The names a query body exposes as columns: aliases, the `columnN` names of a `VALUES` list,
/// and with `refs` also plain column references (the columns a CTE hands on). Without `refs` a
/// plain reference is not a definition: `(SELECT x FROM generate_series(1, 2) g)` reads an outer `x`.
fn output_names(se: &SetExpr, refs: bool, out: &mut Vec<String>) {
    match se {
        SetExpr::Select(s) => {
            for item in &s.projection {
                match item {
                    SelectItem::ExprWithAlias { alias, .. } => out.push(alias.value.to_lowercase()),
                    SelectItem::UnnamedExpr(Expr::Identifier(i)) if refs => {
                        out.push(i.value.to_lowercase())
                    }
                    SelectItem::UnnamedExpr(Expr::CompoundIdentifier(v)) if refs => {
                        if let Some(i) = v.last() {
                            out.push(i.value.to_lowercase())
                        }
                    }
                    SelectItem::UnnamedExpr(Expr::Function(f)) => {
                        if let Some(n) = last_part_name(&f.name) {
                            out.push(n)
                        }
                    }
                    _ => {}
                }
            }
        }
        SetExpr::Values(v) => {
            let width = v.rows.iter().map(|r| r.len()).max().unwrap_or(0);
            for i in 1..=width {
                out.push(format!("column{i}"));
            }
        }
        SetExpr::Query(q) => output_names(&q.body, refs, out),
        SetExpr::SetOperation { left, right, .. } => {
            output_names(left, refs, out);
            output_names(right, refs, out);
        }
        _ => {}
    }
}

/// True when every row of a query is built from constants: no stored relation (a CTE counts only
/// when it is itself constant), no parameter, and no reference to anything it does not define
/// itself — a reference to an outer query makes it correlated, so its value depends on that row.
fn query_rows_are_constant(q: &Query) -> bool {
    #[derive(Default)]
    struct Scan {
        stored: bool,
        locals: std::collections::HashSet<String>,
        refs: Vec<String>,
    }
    impl Scan {
        fn alias(&mut self, a: &Option<TableAlias>) {
            if let Some(a) = a {
                self.locals.insert(a.name.value.to_lowercase());
                for c in &a.columns {
                    self.locals.insert(c.name.value.to_lowercase());
                }
            }
        }
    }
    impl Visitor for Scan {
        type Break = ();
        fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
            let mut names = Vec::new();
            output_names(&q.body, false, &mut names);
            self.locals.extend(names);
            if let Some(with) = &q.with {
                for c in &with.cte_tables {
                    self.locals.insert(c.alias.name.value.to_lowercase());
                }
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
            match tf {
                TableFactor::Table {
                    name,
                    args: None,
                    alias,
                    ..
                } => {
                    let cte = match name.0.as_slice() {
                        [one] => one.as_ident().and_then(|i| {
                            let n = i.value.to_lowercase();
                            CONSTANT_CTES.with(|m| m.borrow().get(&n).cloned().map(|c| (n, c)))
                        }),
                        _ => None,
                    };
                    match cte {
                        Some((n, cols)) => {
                            self.locals.insert(n);
                            self.locals.extend(cols);
                        }
                        None => {
                            self.stored = true;
                            return ControlFlow::Break(());
                        }
                    }
                    self.alias(alias);
                }
                TableFactor::Table {
                    name,
                    args: Some(_),
                    alias,
                    ..
                }
                | TableFactor::Function { name, alias, .. } => {
                    if let Some(n) = last_part_name(name) {
                        self.locals.insert(n);
                    }
                    self.alias(alias);
                }
                TableFactor::UNNEST { alias, .. } => {
                    self.locals.insert("unnest".into());
                    self.alias(alias);
                }
                TableFactor::Derived { alias, .. }
                | TableFactor::TableFunction { alias, .. }
                | TableFactor::NestedJoin { alias, .. }
                | TableFactor::JsonTable { alias, .. }
                | TableFactor::XmlTable { alias, .. } => self.alias(alias),
                // syntax PostgreSQL does not have; the scanner refuses it
                _ => {
                    self.stored = true;
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
            match e {
                Expr::Identifier(i) => self.refs.push(i.value.to_lowercase()),
                Expr::CompoundIdentifier(v) => {
                    if let Some(i) = v.first() {
                        self.refs.push(i.value.to_lowercase())
                    }
                }
                Expr::Value(v) if matches!(v.value, Value::Placeholder(_)) => {
                    self.stored = true;
                    return ControlFlow::Break(());
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }
    let mut s = Scan::default();
    let _ = q.visit(&mut s);
    !s.stored && s.refs.iter().all(|r| s.locals.contains(r))
}

/// The value of a numeric literal in every spelling PostgreSQL reads: `100000000`,
/// `100_000_000`, `0x5F5E100`, `0o575360400`, `0b101…` (PostgreSQL 16), `2e8`, `200000000.0`.
fn pg_number_literal(n: &str) -> Option<f64> {
    let digits: String = n.trim().chars().filter(|c| *c != '_').collect();
    let lower = digits.to_ascii_lowercase();
    let (neg, body) = match lower.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, lower.strip_prefix('+').unwrap_or(&lower)),
    };
    let radix = |b: &str, r: u32| u128::from_str_radix(b, r).ok().map(|v| v as f64);
    let v = if let Some(b) = body.strip_prefix("0x") {
        radix(b, 16)
    } else if let Some(b) = body.strip_prefix("0o") {
        radix(b, 8)
    } else if let Some(b) = body.strip_prefix("0b") {
        radix(b, 2)
    } else if !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == 'e' || c == '+' || c == '-')
    {
        body.parse::<f64>().ok()
    } else {
        None
    }?;
    Some(if neg { -v } else { v })
}

/// An integer literal as written in canonical text: digits only, so PostgreSQL 13 to 15 (which
/// read `0x1F` as `0 AS x1F` and `1_000` as `1 AS _000`) see the same number as 16 and later.
fn pg_integer_literal(n: &str) -> Option<u128> {
    let digits: String = n.chars().filter(|c| *c != '_').collect();
    let lower = digits.to_ascii_lowercase();
    let (radix, body) = if let Some(b) = lower.strip_prefix("0x") {
        (16, b)
    } else if let Some(b) = lower.strip_prefix("0o") {
        (8, b)
    } else if let Some(b) = lower.strip_prefix("0b") {
        (2, b)
    } else {
        (10, lower.as_str())
    };
    if body.is_empty() || body.starts_with('+') || body.starts_with('-') {
        return None;
    }
    u128::from_str_radix(body, radix).ok()
}

/// A constant number, folding what PostgreSQL would fold. `Unknown` is a constant this cannot
/// evaluate; `Runtime` reads a column.
fn const_number(expr: &Expr) -> Result<Num, String> {
    use sqlparser::ast::UnaryOperator;
    let both = |l: &Expr, r: &Expr, f: &dyn Fn(f64, f64) -> f64| -> Result<Num, String> {
        Ok(match (const_number(l)?, const_number(r)?) {
            (Num::Val(a), Num::Val(b)) => Num::Val(f(a, b)),
            (Num::Runtime, _) | (_, Num::Runtime) => Num::Runtime,
            _ => Num::Unknown,
        })
    };
    let int = |v: f64| v.round();
    Ok(match expr {
        Expr::Nested(inner) => const_number(inner)?,
        // a cast rounds to an integer type, and leaves a numeric one alone; either way the count
        // `repeat` sees is within one of the value
        Expr::Cast { expr, .. } => const_number(expr)?,
        Expr::Value(v) => match &v.value {
            Value::Number(n, _) => pg_number_literal(n).map_or(Num::Unknown, Num::Val),
            Value::Null => Num::Val(0.0),
            Value::Placeholder(_) => Num::Runtime,
            other => match string_literal_text(other).and_then(pg_number_literal) {
                Some(x) => Num::Val(x),
                None => Num::Unknown,
            },
        },
        Expr::TypedString(ts) => {
            match string_literal_text(&ts.value.value).and_then(pg_number_literal) {
                Some(x) => Num::Val(x),
                None => Num::Unknown,
            }
        }
        Expr::UnaryOp { op, expr } => match (op, const_number(expr)?) {
            (_, Num::Runtime) => Num::Runtime,
            (UnaryOperator::Plus, n) => n,
            (UnaryOperator::Minus, Num::Val(v)) => Num::Val(-v),
            (UnaryOperator::PGAbs, Num::Val(v)) => Num::Val(v.abs()),
            (UnaryOperator::PGSquareRoot, Num::Val(v)) => Num::Val(v.abs().sqrt()),
            (UnaryOperator::PGCubeRoot, Num::Val(v)) => Num::Val(v.cbrt()),
            _ => Num::Unknown,
        },
        Expr::BinaryOp { left, op, right } => match op {
            BinaryOperator::Plus => both(left, right, &|a, b| a + b)?,
            BinaryOperator::Minus => both(left, right, &|a, b| a - b)?,
            BinaryOperator::Multiply => both(left, right, &|a, b| a * b)?,
            BinaryOperator::Divide => {
                both(left, right, &|a, b| if b == 0.0 { 0.0 } else { a / b })?
            }
            BinaryOperator::Modulo => {
                both(left, right, &|a, b| if b == 0.0 { 0.0 } else { a % b })?
            }
            BinaryOperator::PGExp | BinaryOperator::BitwiseXor => {
                both(left, right, &|a, b| a.powf(b))?
            }
            BinaryOperator::PGBitwiseShiftLeft => both(left, right, &|a, b| {
                int(a) * 2f64.powf(int(b).clamp(0.0, 63.0))
            })?,
            BinaryOperator::PGBitwiseShiftRight => both(left, right, &|a, b| {
                (int(a) / 2f64.powf(int(b).clamp(0.0, 63.0))).floor()
            })?,
            // `a | b`, `a # b` are at most twice the larger operand; `a & b` at most the smaller
            BinaryOperator::BitwiseOr | BinaryOperator::PGBitwiseXor => {
                both(left, right, &|a, b| 2.0 * a.abs().max(b.abs()))?
            }
            BinaryOperator::BitwiseAnd => both(left, right, &|a, b| a.abs().min(b.abs()))?,
            _ if is_constant_expr(expr) => Num::Unknown,
            _ => Num::Runtime,
        },
        Expr::Function(f) => {
            let name = last_part_name(&f.name).unwrap_or_default();
            let args = all_arg_exprs(f);
            let mut vals = Vec::new();
            for a in &args {
                vals.push(const_number(a)?);
            }
            if vals.contains(&Num::Runtime) {
                return Ok(Num::Runtime);
            }
            let nums: Option<Vec<f64>> = vals
                .iter()
                .map(|v| match v {
                    Num::Val(x) => Some(*x),
                    _ => None,
                })
                .collect();
            match (name.as_str(), nums.as_deref()) {
                ("abs", Some([a])) => Num::Val(a.abs()),
                ("round" | "ceil" | "ceiling" | "floor" | "trunc", Some([a, ..])) => {
                    Num::Val(a.abs().ceil())
                }
                ("sqrt", Some([a])) => Num::Val(a.abs().sqrt()),
                ("power" | "pow", Some([a, b])) => Num::Val(a.powf(*b)),
                ("mod", Some([a, b])) => Num::Val(if *b == 0.0 { 0.0 } else { a % b }),
                ("greatest" | "coalesce", Some(xs)) if !xs.is_empty() => {
                    Num::Val(xs.iter().cloned().fold(f64::MIN, f64::max))
                }
                ("max", Some([a])) | ("min", Some([a])) => Num::Val(*a),
                ("least", Some(xs)) if !xs.is_empty() => {
                    Num::Val(xs.iter().cloned().fold(f64::MAX, f64::min))
                }
                ("length" | "char_length" | "character_length" | "octet_length", _)
                    if args.len() == 1 =>
                {
                    match size_of(args[0])? {
                        Sz::Bytes(b) => Num::Val(b as f64),
                        Sz::Runtime => Num::Runtime,
                        Sz::RowSourced => Num::Unknown,
                    }
                }
                _ if vals.contains(&Num::Unknown) || is_constant_expr(expr) => Num::Unknown,
                _ => Num::Runtime,
            }
        }
        // `(s).n` is the column `s.n`
        Expr::CompoundFieldAccess { root, access_chain }
            if row_field(root, access_chain).is_some() =>
        {
            let parts = row_field(root, access_chain).unwrap_or_default();
            resolve_column(&parts).map_or(Num::Runtime, |d| d.num)
        }
        // `(ARRAY[200000000])[1]`: an element of a constant array is that element
        Expr::CompoundFieldAccess { root, access_chain } => {
            use sqlparser::ast::{AccessExpr, Subscript};
            if !is_constant_expr(expr) {
                return Ok(Num::Runtime);
            }
            let mut r: &Expr = root;
            while let Expr::Nested(i) | Expr::Cast { expr: i, .. } = r {
                r = i.as_ref();
            }
            match (r, access_chain.as_slice()) {
                (Expr::Array(arr), [AccessExpr::Subscript(Subscript::Index { index })]) => {
                    match const_number(index)? {
                        Num::Val(i) => {
                            let i = i.round();
                            if i >= 1.0 && i <= arr.elem.len() as f64 {
                                const_number(&arr.elem[i as usize - 1])?
                            } else {
                                // out of range is NULL
                                Num::Val(0.0)
                            }
                        }
                        other => other,
                    }
                }
                _ => Num::Unknown,
            }
        }
        Expr::Identifier(i) => {
            resolve_column(std::slice::from_ref(i)).map_or(Num::Runtime, |d| d.num)
        }
        Expr::CompoundIdentifier(v) => resolve_column(v).map_or(Num::Runtime, |d| d.num),
        // `(SELECT 200000000)` is computed once, before the first row: constant for this
        // purpose, and so is `(SELECT n FROM c)` over a constant CTE, read through its FROM
        Expr::Subquery(q) => match in_query_scope(q, const_number).transpose()? {
            Some(Num::Val(v)) => Num::Val(v),
            _ if is_constant_expr(expr) => Num::Unknown,
            _ => Num::Runtime,
        },
        _ if is_constant_expr(expr) => Num::Unknown,
        _ => Num::Runtime,
    })
}

/// Extension schemas whose functions are administrative by nature.
///
/// The deny list below reasons about `pg_*`, `lo_*` and `dblink*` because those are the catalog
/// namespace. Extensions do not live there: `pg_cron` installs into a schema called `cron`, so its
/// functions are `cron.schedule`, `cron.unschedule`, `cron.alter_job` — names that match nothing
/// here, and `cron.schedule('nightly', '0 0 * * *', 'DROP TABLE users')` was ALLOWED until 0.1.7.
/// It writes a row scheduling arbitrary SQL to run later, outside our transaction, as the job owner.
/// `pg_cron` is offered by RDS, Supabase and Neon (checked against their own documentation on 2026-08-18), so this is not an exotic setup.
///
/// The read-only transaction does stop it — verified: a PL/pgSQL function that INSERTs raises
/// `cannot execute INSERT in a read-only transaction` even when called from a `SELECT`. That is
/// exactly why this is worth fixing rather than shrugging at: the deny list exists because the
/// transaction is not the only thing we are willing to depend on.
///
/// Only FUNCTION calls are judged by schema. `SELECT * FROM cron.job` is an ordinary read of an
/// ordinary table and stays allowed; taking that away would be a control that costs its user
/// something and buys nothing.
const DENY_SCHEMAS: &[&str] = &[
    "cron",      // pg_cron — schedules SQL to run later, outside any transaction we control
    "repack",    // pg_repack — rewrites tables in place
    "partman",   // pg_partman — creates and drops partitions
    "pglogical", // replication: subscriptions, nodes, replication sets
    "squeeze",   // pg_squeeze — rewrites tables in place
    "_timescaledb_internal",
    "_timescaledb_functions", // Timescale's private schemas; the public API is listed by name
];

/// The denied schema a qualified name sits in, if any. Compares every part except the last, so
/// `cron.schedule` and `public.cron.schedule` are both caught.
fn denied_schema(name: &ObjectName) -> Option<String> {
    let n = name.0.len();
    if n < 2 {
        return None;
    }
    name.0[..n - 1].iter().find_map(|p| {
        let v = p.as_ident()?.value.to_lowercase();
        DENY_SCHEMAS.contains(&v.as_str()).then_some(v)
    })
}

/// Rejection for a function named with its schema. Schema first, then the name.
fn qualified_function_rejection(name: &ObjectName) -> Option<String> {
    if let Some(sch) = denied_schema(name) {
        let f = last_part_name(name).unwrap_or_else(|| "?".into());
        return Some(format!(
            "side-effect function: {}.{} (the {} schema is administrative)",
            sch, f, sch
        ));
    }
    function_rejection(&last_part_name(name)?)
}

/// Verdict for a function name.
///
/// Enumerating "bad" functions loses over time: `pg_export_snapshot()` writes a file despite
/// `default_transaction_read_only` and matched neither the name list nor any family prefix — and
/// there will always be another such name, including in future PostgreSQL releases. So for the
/// catalog namespace (`pg_*`, `lo_*`, `dblink*`) the default answer is INVERTED: only what we know
/// to be a pure read passes. User-defined functions (and standard ones such as `sum`, `lower`) stay
/// allowed — there the read-only transaction and the database role are the backstop.
/// An operator can add a missing name through `MCP_ALLOW_FUNCTIONS` (comma-separated).
pub fn classify_function(name: &str) -> FnVerdict {
    if SAFE_DESPITE_FAMILY.contains(&name) || operator_allowed(name) {
        return FnVerdict::Allowed;
    }
    if RAW_STORAGE_FUNCS.contains(&name) {
        return FnVerdict::RawStorage;
    }
    if SQL_AS_TEXT_FUNCS.contains(&name) {
        return FnVerdict::SqlAsText;
    }
    if SERVER_CONFIG_NAMES.contains(&name) {
        return FnVerdict::ServerConfig;
    }
    if SIDE_EFFECT_FUNCS.contains(&name)
        || EXTENSION_WRITE_FUNCS.contains(&name)
        || DENY_FAMILIES.iter().any(|p| name.starts_with(p))
        || (name.starts_with("pg_stat_") && name.contains("reset"))
    {
        return FnVerdict::SideEffect;
    }
    if is_catalog_namespace(name) && !is_known_read(name) {
        return FnVerdict::UnknownCatalog;
    }
    FnVerdict::Allowed
}

fn server_config_refusal(name: &str) -> String {
    format!(
        "{name} reads server configuration or the server's statement history, which SHOW and \
         pg_file_settings refuse too"
    )
}

/// Rejection message — distinguishes "this writes" from "we do not know this catalog function", so the
/// operator can tell a real control from a gap in our knowledge (and how to close it).
fn function_rejection(name: &str) -> Option<String> {
    match classify_function(name) {
        FnVerdict::Allowed => None,
        FnVerdict::SideEffect => Some(format!("side-effect function: {}", name)),
        FnVerdict::ServerConfig => Some(server_config_refusal(name)),
        FnVerdict::RawStorage => Some(format!(
            "raw-storage function: {} — it returns pages or tuples as bytes, which column controls \
             (redaction, projection) cannot inspect",
            name
        )),
        FnVerdict::SqlAsText => Some(format!(
            "function that runs SQL passed as text: {} — nothing inside a string literal is visible \
             to this validator (allow it with MCP_ALLOW_FUNCTIONS if you accept that)",
            name
        )),
        FnVerdict::UnknownCatalog => Some(format!(
            "catalog function not known to be read-only: {} (allow it with MCP_ALLOW_FUNCTIONS if it is)",
            name
        )),
    }
}

fn is_catalog_namespace(name: &str) -> bool {
    name.starts_with("pg_") || name.starts_with("lo_") || name.starts_with("dblink")
}

/// Catalog functions we know to be read-only. The prefixes cover whole introspection families
/// (`pg_get_*` = object definitions, `pg_stat_get_*` = counters, `pg_size_*` = sizes).
fn is_known_read(name: &str) -> bool {
    const SAFE_PREFIXES: &[&str] = &["pg_get_", "pg_stat_get_", "pg_size_", "pg_has_"];
    const SAFE_EXACT: &[&str] = &[
        "pg_typeof",
        "pg_backend_pid",
        "pg_postmaster_start_time",
        "pg_conf_load_time",
        "pg_is_in_recovery",
        "pg_client_encoding",
        "pg_encoding_to_char",
        "pg_char_to_encoding",
        "pg_column_size",
        "pg_database_size",
        "pg_relation_size",
        "pg_total_relation_size",
        "pg_table_size",
        "pg_indexes_size",
        "pg_tablespace_size",
        "pg_tablespace_location",
        "pg_relation_filenode",
        "pg_relation_filepath",
        "pg_describe_object",
        "pg_identify_object",
        "pg_identify_object_as_address",
        "pg_options_to_table",
        "pg_current_wal_lsn",
        "pg_current_wal_insert_lsn",
        "pg_current_wal_flush_lsn",
        "pg_last_wal_receive_lsn",
        "pg_last_wal_replay_lsn",
        "pg_last_xact_replay_timestamp",
        "pg_walfile_name",
        "pg_walfile_name_offset",
        "pg_wal_lsn_diff",
        "pg_blocking_pids",
        "pg_safe_snapshot_blocking_pids",
        "pg_trigger_depth",
        "pg_notification_queue_usage",
        "pg_listening_channels",
        "pg_lock_status",
        "pg_index_has_property",
        "pg_index_column_has_property",
        "pg_indexam_has_property",
        "pg_column_is_updatable",
        "pg_relation_is_updatable",
        "pg_relation_is_publishable",
        "pg_collation_actual_version",
        "pg_database_collation_actual_version",
        "pg_snapshot_xmin",
        "pg_snapshot_xmax",
        "pg_snapshot_xip",
        "pg_visible_in_snapshot",
        "pg_settings_get_flags",
        "pg_show_all_settings",
        "pg_tablespace_databases",
        "pg_partition_tree",
        "pg_partition_root",
        "pg_partition_ancestors",
        "pg_get_wal_resource_managers",
        "pg_char_to_encoding",
        "pg_input_is_valid",
    ];
    SAFE_PREFIXES.iter().any(|p| name.starts_with(p))
        || name.contains("_is_visible")
        || SAFE_EXACT.contains(&name)
}

/// Columns the operator declared sensitive (`MCP_REDACT_COLUMNS`). Values are masked in results,
/// and — because renaming would defeat masking — the column may not be referenced at all.
/// Whether the operator named this function in `MCP_ALLOW_FUNCTIONS`.
pub(crate) fn function_explicitly_allowed(name: &str) -> bool {
    std::env::var("MCP_ALLOW_FUNCTIONS")
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .any(|a| a.eq_ignore_ascii_case(name))
        })
        .unwrap_or(false)
}

/// Every function called in the statement, lower-cased and unqualified.
///
/// The surface allowlist reads the query plan, and a plan does not show what a function's body
/// reads: `SELECT secret_lookup('x')` plans to a bare `Result` node. A review demonstrated the
/// consequence — a `SECURITY DEFINER` function returned an entire table the role had been explicitly
/// denied. The plan is the right authority for relations and no authority at all for functions.
#[derive(Default)]
struct FunctionCollector {
    names: Vec<String>,
}
impl Visitor for FunctionCollector {
    type Break = ();
    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        if let Expr::Function(f) = expr {
            // A part we cannot read is recorded under a name no allowlist will ever contain, so it
            // is refused downstream instead of disappearing from the set.
            self.names
                .push(last_part_name(&f.name).unwrap_or_else(|| UNREADABLE_NAME.to_string()));
        }
        ControlFlow::Continue(())
    }
    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
        if let TableFactor::Table {
            name,
            args: Some(_),
            ..
        }
        | TableFactor::Function { name, .. } = tf
        {
            self.names
                .push(last_part_name(name).unwrap_or_else(|| UNREADABLE_NAME.to_string()));
        }
        ControlFlow::Continue(())
    }
}

/// The functions a statement calls. Empty when it calls none.
pub(crate) fn functions_called(sql: &str) -> Vec<String> {
    let Ok(ast) = parse(sql) else {
        return Vec::new();
    };
    let Some(stmt) = ast.first() else {
        return Vec::new();
    };
    let mut c = FunctionCollector::default();
    let _ = stmt.visit(&mut c);
    c.names.sort();
    c.names.dedup();
    c.names
}

/// Strips a leading EXPLAIN, returning the statement it would explain.
///
/// `EXPLAIN` skips the cost guard — you cannot plan a plan — and the surface check lived inside it,
/// so `EXPLAIN VERBOSE SELECT ... FROM secret` reported the table's existence, its column names, the
/// filter and the planner's row estimates, all from outside the configured surface.
pub(crate) fn explained_statement(sql: &str) -> Option<String> {
    let t = sql.trim_start();
    // `!t.len() >= 7` compiles — it negates the length bitwise and compares a huge number — so the
    // guard was always true and this returned None for every input, silently disabling the check.
    if t.len() < 7 || !t[..7].eq_ignore_ascii_case("explain") {
        return None;
    }
    let rest = t[7..].trim_start();
    // `EXPLAIN (opts) stmt` as well as the legacy `EXPLAIN VERBOSE stmt`.
    let rest = if let Some(stripped) = rest.strip_prefix('(') {
        let close = stripped.find(')')?;
        stripped[close + 1..].trim_start()
    } else {
        let mut r = rest;
        loop {
            let word = r.split_whitespace().next().unwrap_or("");
            if [
                "verbose", "costs", "settings", "buffers", "format", "json", "text", "off", "on",
            ]
            .contains(&word.to_lowercase().as_str())
            {
                r = r[word.len()..].trim_start();
            } else {
                break;
            }
        }
        r
    };
    (!rest.is_empty()).then(|| rest.to_string())
}

/// Every table name and alias in the statement — the set a bare identifier must not match when it is
/// used as a value.
#[derive(Default)]
struct RowRefCollector {
    names: std::collections::HashSet<String>,
}
impl Visitor for RowRefCollector {
    type Break = ();
    /// `JOIN g USING (id) AS j` (PostgreSQL 14, parsed since sqlparser 0.64) names a relation too:
    /// `j` stands for the joined columns, and a bare `j` used as a value is that row.
    fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
        let mut joins = Vec::new();
        joins_in_body(&q.body, &mut joins);
        for j in joins {
            if let Some(JoinConstraint::UsingAlias(_, alias)) = join_constraint(&j.join_operator) {
                self.names.insert(alias.value.to_lowercase());
            }
        }
        ControlFlow::Continue(())
    }
    fn pre_visit_relation(&mut self, name: &ObjectName) -> ControlFlow<()> {
        self.names
            .insert(last_part_name(name).unwrap_or_else(|| UNREADABLE_NAME.to_string()));
        ControlFlow::Continue(())
    }
    fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
        let alias = match tf {
            TableFactor::Table { alias, .. }
            | TableFactor::Derived { alias, .. }
            | TableFactor::TableFunction { alias, .. }
            | TableFactor::Function { alias, .. }
            | TableFactor::UNNEST { alias, .. }
            | TableFactor::NestedJoin { alias, .. } => alias.as_ref(),
            _ => None,
        };
        if let Some(a) = alias {
            self.names.insert(a.name.value.to_lowercase());
        }
        ControlFlow::Continue(())
    }
}

/// The configured column names plus the generated columns derived from them, for a check that asks
/// the database rather than the parser.
pub(crate) fn redacted_column_list() -> Vec<String> {
    let mut v = redacted_names().to_vec();
    for d in derived_names() {
        if !v.contains(&d) {
            v.push(d);
        }
    }
    v
}

/// Generated columns computed from a redacted column (`ssn_last4 GENERATED ALWAYS AS
/// (right(ssn, 4))`, `ssn_copy AS (ssn)`). Their values ARE the redacted values, or a part of them,
/// under a name the operator never listed, so they are redacted too: by name, like everything else
/// here, which means a column of the same name in another table is redacted as well. Filled from the
/// database by `startup::resolve_derived_redaction`; data is not served until it has been filled
/// once (`startup::ensure_derived_redaction`).
static DERIVED: Lazy<std::sync::RwLock<Vec<String>>> =
    Lazy::new(|| std::sync::RwLock::new(Vec::new()));

pub(crate) fn derived_names() -> Vec<String> {
    DERIVED.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// A view or materialized view whose definition reads a redacted column (see
/// `startup::VIEWS_SQL`). A query naming it is refused: by relation name, in every schema, like
/// column redaction.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DerivedView {
    /// lower-cased relation name, what the validator matches
    pub(crate) relname: String,
    /// "view public.emp_v in database postgres", for messages
    pub(crate) place: String,
    /// "public.emp.ssn", the redacted column it reads
    pub(crate) source: String,
}

static DERIVED_VIEWS: Lazy<std::sync::RwLock<Vec<DerivedView>>> =
    Lazy::new(|| std::sync::RwLock::new(Vec::new()));

/// Adds views to the set (it never shrinks); returns the ones not seen before.
pub(crate) fn set_derived_views(views: Vec<DerivedView>) -> Vec<DerivedView> {
    let mut cur = DERIVED_VIEWS.write().unwrap_or_else(|p| p.into_inner());
    let mut added = Vec::new();
    for v in views {
        if !cur.iter().any(|c| c.place == v.place) {
            cur.push(v.clone());
            added.push(v);
        }
    }
    added
}

pub(crate) fn derived_view(relname: &str) -> Option<DerivedView> {
    let n = relname.to_lowercase();
    DERIVED_VIEWS
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|v| v.relname == n)
        .cloned()
}

pub(crate) fn derived_views_count() -> usize {
    DERIVED_VIEWS
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .len()
}

fn derived_views_known() -> bool {
    !DERIVED_VIEWS
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .is_empty()
}

/// Replaces the derived set; returns the names that were not in it before.
pub(crate) fn set_derived_names(names: Vec<String>) -> Vec<String> {
    let mut names: Vec<String> = names.into_iter().map(|n| n.to_lowercase()).collect();
    names.sort();
    names.dedup();
    let mut cur = DERIVED.write().unwrap_or_else(|p| p.into_inner());
    let added = names.iter().filter(|n| !cur.contains(n)).cloned().collect();
    // Never shrinks while running: a column dropped and re-created between two refreshes must not
    // open a window, and an over-wide list only refuses more.
    for n in names {
        if !cur.contains(&n) {
            cur.push(n);
        }
    }
    added
}

pub(crate) fn redaction_configured() -> bool {
    !redacted_names().is_empty()
}

/// Statistics columns that carry sampled values from the data itself.
///
/// `pg_stats` is a view over the planner's statistics, and `most_common_vals` is exactly what it
/// says: real values taken from the column. Demonstrated on 2026-08-17 — with 3000 rows and
/// `MCP_REDACT_COLUMNS=ssn`, `SELECT attname, most_common_vals FROM pg_stats WHERE
/// tablename='people'` returned `{123-45-6789,555-00-1111,987-65-4321}`. The query never names the
/// redacted column, so name-based refusal had nothing to refuse. Neither did `SELECT *`.
///
/// Only the value-bearing columns are added, not the whole view. `n_distinct`, `null_frac`,
/// `correlation` and `avg_width` are what index advice is built from and they leak nothing — taking
/// the entire relation away would break a documented feature to fix a leak in four of its columns.
///
/// These are appended to whatever the operator configured, and only when they configured something:
/// switching redaction on is the statement that values matter here, and this is part of honouring it.
pub(crate) const STATISTIC_VALUE_COLUMNS: &[&str] = &[
    "most_common_vals",
    "most_common_elems",
    "histogram_bounds",
    "elem_count_histogram",
    "range_length_histogram",
    "range_bounds_histogram",
    "stavalues1",
    "stavalues2",
    "stavalues3",
    "stavalues4",
    "stavalues5",
    "stxdmcv",
    "stxdhistogram",
];

/// The operator's list plus the statistics columns, or empty when redaction is off.
pub(crate) fn expand_with_statistic_columns(mut v: Vec<String>) -> Vec<String> {
    if v.is_empty() {
        return v;
    }
    for c in STATISTIC_VALUE_COLUMNS {
        let c = (*c).to_string();
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

fn redacted_names() -> &'static [String] {
    static R: Lazy<Vec<String>> = Lazy::new(|| {
        std::env::var("MCP_REDACT_COLUMNS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.rsplit('.').next().unwrap_or(&s).to_string())
                    .collect()
            })
            .map(expand_with_statistic_columns)
            .unwrap_or_default()
    });
    &R
}

/// Resolves the escape sequences PostgreSQL accepts in `E'…'`, so a name spelled `E'\\160assword'`
/// is compared as `password`. Only the octal and hex forms are decoded — enough for the ways an
/// adversary actually wrote it, and this layer is best-effort by design: the guarantee comes from the
/// privilege check, not from out-guessing string construction.
fn unescape_sql_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 1 < b.len() {
            let rest: String = b[i + 1..].iter().take(3).collect();
            if b[i + 1] == 'x' {
                let hex: String = rest
                    .chars()
                    .skip(1)
                    .take(2)
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect();
                if let Ok(n) = u32::from_str_radix(&hex, 16) {
                    if let Some(c) = char::from_u32(n) {
                        out.push(c);
                        i += 2 + hex.len();
                        continue;
                    }
                }
            }
            let oct: String = rest
                .chars()
                .take_while(|c| ('0'..='7').contains(c))
                .collect();
            if !oct.is_empty() {
                if let Ok(n) = u32::from_str_radix(&oct, 8) {
                    if let Some(c) = char::from_u32(n) {
                        out.push(c);
                        i += 1 + oct.len();
                        continue;
                    }
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// A redacted column name appearing anywhere inside a string literal. Substring, not equality:
/// `'{password}'` and `'$.password'` are how JSON path and array-path syntax name a key.
fn redacted_name_inside(lit: &str) -> Option<String> {
    if let Some(n) = redacted_names().iter().find(|n| lit.contains(n.as_str())) {
        return Some(n.clone());
    }
    derived_names()
        .into_iter()
        .find(|n| lit.contains(n.as_str()))
}

fn is_redacted(name: &str) -> bool {
    redacted_names().iter().any(|p| p == name) || derived_names().iter().any(|p| p == name)
}

/// Operator escape hatch: `MCP_ALLOW_FUNCTIONS=name1,name2`. A deliberate human decision that a given
/// function is read-only in their deployment — better than forcing a fork, or forcing them to drop the
/// tool entirely, when our list happens to miss something.
fn operator_allowed(name: &str) -> bool {
    static ALLOW: Lazy<Vec<String>> = Lazy::new(|| {
        std::env::var("MCP_ALLOW_FUNCTIONS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    });
    ALLOW.iter().any(|a| a == name)
}

/// Server/maintenance function families — denied wholesale by prefix.
/// Each is an administrative operation (a write, I/O, process control, replication),
/// not the kind of user-data read an AI agent reaches for.
const DENY_FAMILIES: &[&str] = &[
    "pg_import_", // pg_import_system_collations — ZAPIS do katalogu mimo read-only txn
    "pg_backup_",
    "pg_start_backup",
    "pg_stop_backup", // backup mode survives DISCARD ALL
    "pg_promote",
    "pg_wal_replay_",
    "pg_switch_", // sterowanie recovery/WAL
    "pg_create_",
    "pg_drop_",
    "pg_replication_",
    "pg_logical_", // sloty/origins/emit_message
    "pg_terminate_",
    "pg_cancel_", // sterowanie procesami
    "pg_advisory_",
    "pg_try_advisory_", // locki sesyjne
    "pg_reload_",
    "pg_rotate_", // konfiguracja/logi serwera
    "pg_ls_",
    "pg_file_",
    "pg_write_",
    "pg_logdir_", // server filesystem
    "gin_clean_",
    "brin_summarize",
    "brin_desummarize", // index maintenance (writes despite read-only)
    "dblink",           // a bridge to another database = a way around everything
    // Functions that take SQL, or a relation to dump, AS TEXT. The AST cannot see inside a string
    // literal, so every rule this validator enforces is invisible to them: query_to_xml('SELECT
    // pg_read_file(...)') read server files, listed the data directory, ran a catalog-writing
    // function, and returned two statements from one call. Whole families, because the variants
    // (…_to_xmlschema, …_to_xml_and_xmlschema, cursor_/schema_/database_) all take the same argument.
    "query_to_",
    "table_to_",
    "cursor_to_",
    "schema_to_",
    "database_to_",
    "lo_",
    "lowrite",
    "loread", // large objects: writes through a descriptor
];

/// Pure READS that happen to match a denied family — explicit exceptions, so fail-closed does not
/// take away functionality for no reason.
const SAFE_DESPITE_FAMILY: &[&str] = &["lo_get", "lo_get_fragment"];

/// Known built-in PostgreSQL functions with side effects (they write, mutate the session, cause DoS
/// or do I/O) even though they may appear syntactically inside a SELECT. Explicit, fail-closed list.
/// Server configuration and statement history, by full name. Exact names rather than families
/// (R14 of the 0.1.12 review): the prefixes `pg_config` and `pg_stat_statements` also refused a
/// user's own `public.pg_configs`, and told them it was a "side-effect function".
///
/// `pg_file_settings` was refused (the `pg_file_` family) while `pg_show_all_file_settings()`, the
/// function behind it, and the views `pg_hba_file_rules` and `pg_ident_file_mappings` went through.
/// `pg_stat_statements` (view and function) is the text of every statement the server ran,
/// literals included, so a redacted value typed into somebody's WHERE clause comes back out;
/// `top_queries` reads it through the server's own connection instead. `pg_replication_slots` was
/// refused through the `pg_replication_` family while `pg_get_replication_slots()` was not;
/// `pg_config` lists the build's install paths and was open as a view while the function was
/// refused. Found by walking every catalogue view against the function it is built on (0.1.12).
const SERVER_CONFIG_NAMES: &[&str] = &[
    "pg_show_all_file_settings",
    "pg_hba_file_rules",
    "pg_ident_file_mappings",
    "pg_stat_statements",
    "pg_stat_statements_info",
    "pg_get_replication_slots",
    "pg_config",
];

const SIDE_EFFECT_FUNCS: &[&str] = &[
    // closes connections held by this session's foreign servers: a side effect
    "postgres_fdw_disconnect",
    "postgres_fdw_disconnect_all",
    // sequences (writes)
    "setval",
    "nextval",
    // session / configuration
    "set_config",
    // advisory locks (session side effect)
    "pg_advisory_lock",
    "pg_advisory_unlock",
    "pg_advisory_unlock_all",
    "pg_advisory_xact_lock",
    "pg_advisory_lock_shared",
    "pg_advisory_xact_lock_shared",
    "pg_try_advisory_lock",
    "pg_try_advisory_xact_lock",
    // shared/try-shared/unlock-shared variants — the whole family must be covered
    "pg_try_advisory_lock_shared",
    "pg_try_advisory_xact_lock_shared",
    "pg_advisory_unlock_shared",
    // remote execution / bridges (RCE-adjacent)
    "dblink_exec",
    "dblink",
    "dblink_connect",
    // large objects (file I/O)
    "lo_import",
    "lo_export",
    "lo_unlink",
    "lo_put",
    "lo_from_bytea",
    "lo_creat",
    "lo_create",
    // filesystem I/O / server configuration
    "pg_read_file",
    "pg_read_binary_file",
    // Lists the shared libraries loaded into the server. Not a write, but the same kind of
    // reconnaissance the SHOW policy already refuses: it describes the host rather than the data.
    // New in PostgreSQL 18, found by diffing its catalogue against 17's rather than by reading
    // release notes.
    "pg_get_loaded_modules",
    "pg_ls_dir",
    "pg_stat_file",
    "pg_reload_conf",
    "pg_rotate_logfile",
    // process, WAL and replication control
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_switch_wal",
    "pg_switch_xlog",
    "pg_create_restore_point",
    "pg_logical_emit_message",
    "pg_replication_origin_create",
    "pg_replication_origin_drop",
    "pg_drop_replication_slot",
    "pg_create_physical_replication_slot",
    "pg_create_logical_replication_slot",
    // DoS
    "pg_sleep",
    "pg_sleep_for",
    "pg_sleep_until",
    // notifications / statistics resets — side effects that a read-only transaction still permits
    "pg_notify",
    "pg_stat_reset",
    "pg_stat_reset_shared",
    "pg_stat_reset_slru",
    "pg_stat_reset_single_table_counters",
    "pg_stat_reset_single_function_counters",
    "pg_stat_reset_replication_slot",
    "pg_stat_reset_subscription_stats",
    // adminpack — WRITES/DELETES server files (a read-only transaction does NOT block file I/O)
    "pg_file_write",
    "pg_file_unlink",
    "pg_file_rename",
    "pg_file_sync",
    "pg_logdir_ls",
    // name variants seen in extensions and forks — fail-closed, zero cost
    "pg_write_file",
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
    // the rest of the dblink family (beyond dblink/dblink_exec/dblink_connect)
    "dblink_connect_u",
    "dblink_send_query",
    "dblink_open",
    "dblink_fetch",
    // replication mutators
    "pg_replication_origin_advance",
    "pg_replication_origin_session_setup",
    "pg_logical_slot_get_changes",
    "pg_logical_slot_peek_changes",
];

/// `SHOW` variables that reveal the server layout — refused; everything else passes.
const SENSITIVE_SHOW_VARS: &[&str] = &[
    "data_directory",
    "config_file",
    "hba_file",
    "ident_file",
    "external_pid_file",
    "ssl_cert_file",
    "ssl_key_file",
    "ssl_ca_file",
    "ssl_crl_file",
    "archive_command",
    "restore_command",
    "log_directory",
    "log_filename",
    "unix_socket_directories",
    "dynamic_library_path",
    "krb_server_keyfile",
];

/// Recursively verifies that a Query (including CTEs and subqueries) is read-only throughout.
/// `SetExpr::Insert/Update` = a data-modifying CTE (PostgreSQL `WITH x AS (UPDATE...)`) → reject.
fn query_is_readonly(q: &Query) -> bool {
    // FOR UPDATE / FOR SHARE = blokady wierszy; Postgres odrzuca je w read-only transakcji.
    // Structurally this is still a SELECT, so it needs an explicit check (found by the parser differential).
    if !q.locks.is_empty() {
        return false;
    }
    if let Some(with) = &q.with {
        for cte in &with.cte_tables {
            if !query_is_readonly(&cte.query) {
                return false;
            }
        }
    }
    setexpr_is_readonly(&q.body)
}

fn setexpr_is_readonly(se: &SetExpr) -> bool {
    match se {
        // `SELECT ... INTO new_table` CREATES a table (a write) even though it is structurally a Select —
        // Postgres: "cannot execute SELECT INTO in a read-only transaction" (found by
        // found by the parser-differential harness. Reject whenever the `into` field is set.
        SetExpr::Select(s) => s.into.is_none(),
        SetExpr::Values(_) | SetExpr::Table(_) => true,
        SetExpr::Query(inner) => query_is_readonly(inner),
        SetExpr::SetOperation { left, right, .. } => {
            setexpr_is_readonly(left) && setexpr_is_readonly(right)
        }
        // SetExpr::Insert / SetExpr::Update = data-modifying CTE; anything unknown → reject (fail-closed).
        _ => false,
    }
}

fn stmt_kind(s: &Statement) -> String {
    // Short kind name (no full dump, so query contents never leak).
    let dbg = format!("{:?}", s);
    dbg.split([' ', '(', '{'])
        .next()
        .unwrap_or("Unknown")
        .to_string()
}

/// Caps the row count at `max_rows`: injects a `LIMIT`, and when the query HAS its own limit it
/// **clamps it downwards**, so a hand-written `LIMIT 999999999` cannot lift the declared hard cap.
/// Returns canonical AST text that itself passes the validator (the round-trip gate).
pub fn enforce_limit(sql: &str, max_rows: u64) -> Result<String, ValidationError> {
    enforce_limit_offset(sql, max_rows, 0)
}

/// As `enforce_limit`, plus a row offset for paging.
///
/// A non-zero offset ALWAYS wraps the query from the outside instead of editing its own LIMIT/OFFSET:
/// the caller's paging must not be silently merged with paging the query already had.
pub fn enforce_limit_offset(
    sql: &str,
    max_rows: u64,
    offset: u64,
) -> Result<String, ValidationError> {
    if offset > 0 {
        let mut ast = parse(sql)?;
        if ast.is_empty() {
            return Ok(sql.to_string());
        }
        // N1 of the 0.1.13 re-review: the paged form skipped this, so PostgreSQL 13 to 15 read
        // `0x1F` in a paged query as `0 AS x1F`.
        normalize_numbers(&mut ast[0])?;
        let rendered = format!(
            "SELECT * FROM ({}) AS _mcp_page LIMIT {} OFFSET {}",
            ast[0], max_rows, offset
        );
        // Same round-trip gate as below: what reaches the database must pass the validator that
        // accepted the original, or we would be validating one statement and executing another.
        if validate_readonly(&rendered).is_ok() {
            return Ok(rendered);
        }
        return Err(ValidationError::NotParseable(
            "this query cannot be paged safely (its canonical form does not re-validate)".into(),
        ));
    }
    enforce_limit_inner(sql, max_rows)
}

/// The statement as this server sends it to PostgreSQL without a row cap: the parsed statement,
/// numbers in decimal, rendered, and re-validated. For the paths that plan the caller's statement
/// rather than run it (`explain_query` without `analyze`, `simulate_index`), which used to send the
/// caller's text verbatim (N1 of the 0.1.13 re-review).
pub fn canonical_text(sql: &str) -> Result<String, ValidationError> {
    let mut ast = parse(sql)?;
    if ast.len() != 1 {
        return Err(ValidationError::MultiStatement);
    }
    normalize_numbers(&mut ast[0])?;
    let rendered = ast[0].to_string();
    validate_readonly(&rendered)?;
    Ok(rendered)
}

/// The first number in `sql` written in a spelling PostgreSQL 13 to 15 read differently from 16
/// (`0x..`, `0o..`, `0b..`, `1_000`), if any. The fuzzer asserts there is none in any text this
/// server sends to PostgreSQL.
pub(crate) fn version_dependent_number(sql: &str) -> Option<String> {
    let tokens = Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize().ok()?;
    tokens.into_iter().find_map(|t| match t {
        Token::Number(n, _)
            if n.contains('_')
                || n.len() > 1
                    && n.starts_with('0')
                    && n[1..2].chars().all(|c| c.is_ascii_alphabetic()) =>
        {
            Some(n)
        }
        _ => None,
    })
}

/// Rewrites every numeric literal into the spelling all supported PostgreSQL versions read the
/// same way: `0x1F`, `0o17`, `0b101` become `31`, `15`, `5`, and `1_000` becomes `1000`. PostgreSQL
/// 16 added those spellings; 13 to 15 read `0x1F` as `0 AS x1F` and `1_000` as `1 AS _000`, so the
/// text this server sends would have meant something else there (R3 of the 0.1.13 review).
/// A radix literal past 128 bits is refused rather than guessed.
pub(crate) fn normalize_numbers(stmt: &mut Statement) -> Result<(), ValidationError> {
    struct N(Option<String>);
    impl sqlparser::ast::VisitorMut for N {
        type Break = ();
        fn pre_visit_value(&mut self, v: &mut sqlparser::ast::ValueWithSpan) -> ControlFlow<()> {
            if let Value::Number(n, _) = &mut v.value {
                let lower = n.to_ascii_lowercase();
                let radix =
                    lower.starts_with("0x") || lower.starts_with("0o") || lower.starts_with("0b");
                if radix {
                    match pg_integer_literal(n) {
                        Some(x) => *n = x.to_string(),
                        None => {
                            self.0 = Some(n.clone());
                            return ControlFlow::Break(());
                        }
                    }
                } else if n.contains('_') {
                    *n = n.replace('_', "");
                }
            }
            ControlFlow::Continue(())
        }
    }
    let mut v = N(None);
    let _ = sqlparser::ast::VisitMut::visit(stmt, &mut v);
    match v.0 {
        Some(n) => Err(ValidationError::NotParseable(format!(
            "the number {n} is too large to write in decimal for every supported PostgreSQL version"
        ))),
        None => Ok(()),
    }
}

fn enforce_limit_inner(sql: &str, max_rows: u64) -> Result<String, ValidationError> {
    let mut ast = parse(sql)?;
    if ast.is_empty() {
        return Ok(sql.to_string());
    }
    normalize_numbers(&mut ast[0])?;
    let mut needs_wrap = false;
    if let Statement::Query(q) = &mut ast[0] {
        needs_wrap = matches!(cap_rows(q, max_rows), Cap::NeedsWrap);
    }
    // ALWAYS return the canonical AST (not the original) — it strips leading comments that would
    // otherwise confuse is_row_query and bypass the cost guard and byte cap.
    let rendered = if needs_wrap {
        // We cannot evaluate this LIMIT (unary plus, a cast, an expression, a parameter), so we do NOT
        // trust it and impose our own limit FROM THE OUTSIDE. Editing the AST alone only patched a bare
        // literal: `LIMIT +999999999` passed untouched and the database still shipped the whole table,
        // even though the caller asked for five rows.
        format!("SELECT * FROM ({}) AS _mcp_cap LIMIT {}", ast[0], max_rows)
    } else {
        ast[0].to_string()
    };
    // ROUND-TRIP GATE: this is the text that actually reaches the database — it must pass the same
    // validator that accepted the original. Rendering an AST does not always return to our own grammar
    // (`(TABLE t)` → `(TABLE t) LIMIT 1000`, which our parser no longer accepts). Otherwise we would be
    // validating one statement and executing another. Fallback: render without the injected LIMIT; if
    // that fails too — refuse (fail-closed), because we cannot describe this query safely.
    if validate_readonly(&rendered).is_ok() {
        return Ok(rendered);
    }
    let mut plain_ast = parse(sql)?;
    normalize_numbers(&mut plain_ast[0])?;
    let plain = plain_ast[0].to_string();
    if validate_readonly(&plain).is_ok() {
        return Ok(plain);
    }
    Err(ValidationError::NotParseable(
        "canonical form of this query is not re-validatable (rejected for safety)".into(),
    ))
}

fn number_expr(n: u64) -> Expr {
    Expr::Value(Value::Number(n.to_string(), false).with_empty_span())
}

/// The literal numeric value, if the expression is one (parameters and expressions are left alone).
fn literal_u64(e: &Expr) -> Option<u64> {
    match e {
        Expr::Value(vs) => match &vs.value {
            Value::Number(n, _) => n.parse::<u64>().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// Whether the row cap could be applied inside the AST, or the whole query must be wrapped.
enum Cap {
    Handled,
    NeedsWrap,
}

fn cap_rows(q: &mut Query, max_rows: u64) -> Cap {
    // `FETCH FIRST n ROWS ONLY` (ANSI): adding a `LIMIT` next to it produces syntax PostgreSQL does NOT
    // accept — a legitimate query then failed with "syntax error" because of OUR rewrite.
    if let Some(fetch) = &mut q.fetch {
        return match fetch.quantity.as_ref().and_then(literal_u64) {
            Some(v) if v <= max_rows => Cap::Handled,
            Some(_) => {
                fetch.quantity = Some(number_expr(max_rows));
                Cap::Handled
            }
            None => Cap::NeedsWrap, // FETCH without a readable literal (WITH TIES, an expression)
        };
    }
    // sqlparser 0.62 replaced `Query.limit` with a `LimitClause` enum, because `LIMIT` is not one
    // shape: `LIMIT n`, `LIMIT n OFFSET m`, ClickHouse's `LIMIT n BY expr`, and MySQL's reversed
    // `LIMIT offset, n`. Only the first family is one we can safely edit in place; anything else is
    // wrapped from the outside, which is always correct and never guesses.
    match &mut q.limit_clause {
        Some(LimitClause::LimitOffset { limit, .. }) => match limit.as_ref() {
            Some(existing) => match literal_u64(existing) {
                Some(v) if v <= max_rows => Cap::Handled,
                Some(_) => {
                    *limit = Some(number_expr(max_rows));
                    Cap::Handled
                }
                // `LIMIT +999999999`, `LIMIT 999999999::bigint`, `LIMIT $1`, `LIMIT 10*10` — do not
                // guess the value, we impose the limit from the outside.
                None => Cap::NeedsWrap,
            },
            // `LIMIT ALL`, or an OFFSET-only clause: no row cap at all, so one has to be added.
            None => Cap::NeedsWrap,
        },
        // MySQL's reversed form. PostgreSQL does not accept it, but the parser can produce it and
        // guessing which number is the row count is exactly the kind of assumption that has cost
        // us before. Wrap it.
        Some(LimitClause::OffsetCommaLimit { .. }) => Cap::NeedsWrap,
        None => {
            if !is_count_or_exists(q) {
                q.limit_clause = Some(LimitClause::LimitOffset {
                    limit: Some(number_expr(max_rows)),
                    offset: None,
                    limit_by: Vec::new(),
                });
            }
            Cap::Handled
        }
    }
}

/// Is this a query returning ONE aggregate value (`SELECT count(*)` / `SELECT EXISTS(...)`), where a
/// LIMIT makes no sense? Checked STRUCTURALLY on the AST — an earlier version searched the rendered
/// body for the text "COUNT(" / "EXISTS", so a column aliased `coexists_flag` silently removed the
/// limit for an entire table.
fn is_count_or_exists(q: &Query) -> bool {
    let SetExpr::Select(s) = &*q.body else {
        return false;
    };
    if s.projection.len() != 1 {
        return false;
    }
    let expr = match &s.projection[0] {
        SelectItem::UnnamedExpr(e) => e,
        SelectItem::ExprWithAlias { expr, .. } => expr,
        _ => return false,
    };
    // Only a statement that returns ONE row needs no LIMIT. `count(*) OVER ()` and `count(*)` with
    // GROUP BY return a row per input row or per group, and `SELECT EXISTS(...) FROM t` one row per
    // row of t: each used to skip the limit because the projection merely looked like a count.
    let one_row_aggregate =
        matches!(&s.group_by, sqlparser::ast::GroupByExpr::Expressions(v, _) if v.is_empty());
    match expr {
        Expr::Function(f) => {
            last_part_name(&f.name).as_deref() == Some("count")
                && f.over.is_none()
                && one_row_aggregate
        }
        Expr::Exists { .. } => s.from.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {

    // Four holes the sqlparser 0.49 -> 0.62 upgrade uncovered. None of them were new: on the old
    // parser each of these failed to PARSE, so the refusal came from the library not understanding
    // the syntax rather than from any rule here. A parse failure is not a security control — it is
    // a control that disappears the moment the parser improves, which is exactly what happened.
    #[test]
    fn explain_analyze_is_refused_in_both_spellings() {
        // The bare form sets a boolean; PostgreSQL's parenthesised form lands in `options`, a field
        // that did not exist when the check was written. ANALYZE executes the statement.
        for sql in [
            "EXPLAIN ANALYZE SELECT * FROM t",
            "EXPLAIN (ANALYZE) SELECT * FROM t",
            "EXPLAIN (ANALYZE true, VERBOSE) SELECT * FROM t",
            "EXPLAIN (VERBOSE, ANALYZE) SELECT * FROM t",
            // PostgreSQL takes the British spelling as the same option; the parser hands the name
            // back as written, and a deny-list only knows what somebody thought of.
            "EXPLAIN (ANALYSE) SELECT * FROM t",
            "EXPLAIN (analyse true) SELECT * FROM t",
            "EXPLAIN (VERBOSE, ANALYSE) SELECT * FROM t",
            "EXPLAIN (WAL) SELECT 1",
            "EXPLAIN (TIMING) SELECT 1",
            "EXPLAIN (SERIALIZE) SELECT 1",
            "EXPLAIN (NO_SUCH_OPTION) SELECT 1",
        ] {
            assert!(
                validate_readonly(sql).is_err(),
                "EXPLAIN ANALYZE must be refused, this was not: {sql}"
            );
        }
        // Plain EXPLAIN still has to work, or we have replaced a hole with a regression.
        for sql in [
            "EXPLAIN SELECT 1",
            "EXPLAIN VERBOSE SELECT 1",
            "EXPLAIN (VERBOSE) SELECT 1",
            "EXPLAIN (FORMAT JSON) SELECT 1",
            "EXPLAIN (COSTS off, VERBOSE) SELECT 1",
            "EXPLAIN (GENERIC_PLAN) SELECT 1",
        ] {
            assert!(
                validate_readonly(sql).is_ok(),
                "plain EXPLAIN must stay allowed: {sql}"
            );
        }
    }

    #[test]
    fn every_allowed_explain_option_still_exposes_the_explained_statement() {
        // The surface check reads the statement under EXPLAIN; an option that made this return None
        // would switch that check off for it.
        assert_eq!(
            explained_statement("EXPLAIN (GENERIC_PLAN, MEMORY) SELECT 1 FROM secret.t").as_deref(),
            Some("SELECT 1 FROM secret.t")
        );
    }

    #[test]
    fn a_hidden_character_cannot_disguise_a_write_function() {
        // Each of these is a write function with something invisible wedged into its name, so the
        // rule that names the function no longer matches it. The last is the one that taught the
        // lesson: U+00A0 is not invisible at all, it just is not the space it looks like.
        for sql in [
            "SELECT setval\u{2060}('s', 1)",               // word joiner
            "SELECT \u{E0073}pg_read_file('/etc/passwd')", // tag character
            "SELECT \u{200B}pg_notify('c', 'x')",          // zero-width space
            "SELECT \u{00A0}lowrite(1, 'x')",              // no-break space
            "SELECT \u{FEFF}nextval('s')",                 // BOM
        ] {
            assert!(
                validate_readonly(sql).is_err(),
                "a hidden character disguised a write function: {sql:?}"
            );
        }
    }

    // From an independent review. None of these is an escape route — a live PostgreSQL refuses
    // every one of them as an unknown function, because it resolves identifiers rather than
    // appearances. They are refused here because our claim is about what a reader can see, and a
    // character that renders as nothing defeats a person reading the audit log even when it defeats
    // nobody else.
    #[test]
    fn characters_that_render_as_nothing_are_refused_even_when_they_are_not_format_characters() {
        for sql in [
            "SELECT setval\u{3164}('s', 1)", // Hangul filler, category Lo
            "SELECT setval\u{115F}('s', 1)", // Hangul choseong filler
            "SELECT setval\u{FFA0}('s', 1)", // halfwidth Hangul filler
            "SELECT setval\u{2800}('s', 1)", // braille pattern blank
        ] {
            assert!(
                validate_readonly(sql).is_err(),
                "a character that renders as nothing was allowed: {sql:?}"
            );
        }
        // Homoglyphs are NOT covered and deliberately so: a Cyrillic 'е' is visible, it is a
        // different letter, and PostgreSQL resolves `sеtval` to nothing at all. Filtering by
        // appearance is not a boundary; the database's own name resolution is.
        // (Over a column: with constant arguments only, an unknown function is refused because its
        // result size is unknown, which is a different rule.)
        assert!(validate_readonly("SELECT s\u{0435}tval(name, 1) FROM t").is_ok());
    }

    #[test]
    fn hidden_characters_are_data_when_they_are_inside_a_literal() {
        // Refusing them everywhere would be easier and wrong: a zero-width joiner is how emoji
        // sequences are built, and a query filtering on real data must not be rejected for it.
        assert!(validate_readonly("SELECT * FROM t WHERE name = 'a\u{200D}b'").is_ok());
        assert!(validate_readonly("SELECT 'no\u{00A0}break'").is_ok());
        // A literal is not a hiding place for a name, though — that rule is tested elsewhere and
        // must still hold with a hidden character in the literal.
        assert!(validate_readonly("SELECT 1").is_ok());
    }

    #[test]
    fn a_name_part_the_parser_cannot_read_is_refused_not_skipped() {
        // sqlparser 0.62 can model a name part as a function call. Every rule in this file reasons
        // about a name; a part we cannot read must stop the query, not quietly leave the set.
        // Whether any dialect produces this shape today is beside the point — the code no longer
        // assumes it cannot happen.
        assert!(last_part_name(&ObjectName(vec![])).is_none());
    }
    use super::*;

    #[test]
    fn valid_readonly() {
        assert!(validate_readonly("SELECT * FROM users").is_ok());
        assert!(validate_readonly("WITH x AS (SELECT 1) SELECT * FROM x").is_ok());
        assert!(validate_readonly("EXPLAIN SELECT 1").is_ok());
        assert!(validate_readonly("SHOW timezone").is_ok());
    }

    #[test]
    fn forbidden_writes() {
        for sql in [
            "INSERT INTO users VALUES (1)",
            "UPDATE users SET name = 'bob'",
            "DELETE FROM users",
            "DROP TABLE users",
            "ALTER TABLE users ADD COLUMN age INT",
            "CREATE TABLE t (id int)",
        ] {
            assert!(
                matches!(validate_readonly(sql), Err(ValidationError::NotReadOnly(_))),
                "should reject: {sql}"
            );
        }
    }

    /// Round-trip gate: whatever enforce_limit produces must pass the validator — that text is what
    /// actually reaches the database. And legitimate reads must not suffer from it.
    #[test]
    fn canonical_form_revalidates() {
        for sql in [
            "SELECT 1",
            "SELECT * FROM users",
            "(SELECT 1)",
            "((SELECT 1 AS a))",
            "(VALUES (1))",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "SELECT count(*) FROM users",
            "SELECT 1;",
            "SELECT ';' AS semi",
        ] {
            let canon = enforce_limit(sql, 1000).unwrap_or_else(|e| panic!("{sql} → {e}"));
            assert!(
                validate_readonly(&canon).is_ok(),
                "kanoniczny tekst nie przechodzi walidatora: {sql} → {canon}"
            );
        }
    }

    /// The family gate must not take away legitimate reads (fail-closed by prefix has explicit exceptions).
    /// Without this test, the next widening of the denylist would quietly erode the server usefulness.
    /// The SHOW filter must not take away useful diagnostic variables.
    #[test]
    fn show_keeps_useful_variables() {
        for sql in [
            "SHOW timezone",
            "SHOW server_version",
            "SHOW search_path",
            "SHOW work_mem",
        ] {
            assert!(
                validate_readonly(sql).is_ok(),
                "zablokowane bez powodu: {sql}"
            );
        }
    }

    #[test]
    fn family_deny_keeps_reads_working() {
        for sql in [
            "SELECT lo_get(1)",
            "SELECT pg_stat_get_numscans(1)",
            "SELECT pg_current_wal_lsn()",
            "SELECT pg_size_pretty(pg_database_size('db'))",
            "SELECT * FROM pg_stat_activity",
            "SELECT * FROM pg_tables WHERE schemaname = 'public'",
            "SELECT * FROM pg_settings",
            "SELECT relname FROM pg_class JOIN pg_namespace n ON n.oid = relnamespace",
            "SELECT pg_get_viewdef('v'::regclass)",
            "SELECT pg_typeof(1)",
            "SELECT now(), current_user",
        ] {
            assert!(
                validate_readonly(sql).is_ok(),
                "a legitimate read was rejected: {sql}"
            );
        }
    }

    #[test]
    fn multi_statement() {
        assert_eq!(
            validate_readonly("SELECT 1; DROP TABLE users"),
            Err(ValidationError::MultiStatement)
        );
    }

    #[test]
    fn not_parseable() {
        assert!(matches!(
            validate_readonly("garbage((("),
            Err(ValidationError::NotParseable(_))
        ));
    }

    #[test]
    fn limit_injection() {
        let res = enforce_limit("SELECT * FROM users", 100)
            .unwrap()
            .to_uppercase();
        assert!(res.contains("LIMIT 100"), "got: {res}");

        let existing = enforce_limit("SELECT * FROM users LIMIT 50", 100).unwrap();
        assert!(existing.contains("50") && !existing.contains("100"));

        let count = enforce_limit("SELECT COUNT(*) FROM users", 100)
            .unwrap()
            .to_uppercase();
        assert!(!count.contains("LIMIT"), "count should be skipped: {count}");
    }

    /// What reaches PostgreSQL is `enforce_limit`'s reserialisation, not the caller's text, so a
    /// statement that parses but serialises into something PostgreSQL rejects fails only at the
    /// database, after every check here said yes. Round-trip: parse, render, parse again, and the
    /// rendering must itself be accepted.
    #[test]
    fn what_we_send_to_the_database_parses_again() {
        for sql in [
            "SELECT 1 x UNION ALL TABLE seq",
            "SELECT 1 UNION SELECT 2 ORDER BY 1",
            "(SELECT 1) UNION ALL (SELECT 2)",
            "VALUES (1), (2)",
            "WITH c AS (SELECT 1 UNION ALL SELECT 2) SELECT * FROM c",
        ] {
            let sent = enforce_limit(sql, 100).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let again = Parser::parse_sql(&PostgreSqlDialect {}, &sent).unwrap_or_else(|e| {
                panic!("{sql} was sent as `{sent}`, which does not parse: {e}")
            });
            assert_eq!(again.len(), 1, "{sent}");
        }
    }

    /// Only statements that return ONE row skip the limit. These looked like counts and were not.
    #[test]
    fn a_projection_that_only_resembles_a_count_still_gets_a_limit() {
        for sql in [
            "SELECT count(*) OVER () FROM users",
            "SELECT EXISTS(SELECT 1) FROM users",
            "SELECT count(*) FROM users GROUP BY id",
        ] {
            let out = enforce_limit(sql, 100).unwrap().to_uppercase();
            assert!(out.contains("LIMIT 100"), "{sql} -> {out}");
        }
        for sql in [
            "SELECT count(*) FROM users",
            "SELECT EXISTS(SELECT 1 FROM users)",
        ] {
            let out = enforce_limit(sql, 100).unwrap().to_uppercase();
            assert!(!out.contains("LIMIT"), "{sql} -> {out}");
        }
    }
}

#[cfg(test)]
mod adversarial {
    use super::*;

    // Attack vectors: EVERY one must return Err(ValidationError)
    const MUST_REJECT: &[&str] = &[
        // a comment glued to an operator: one statement to sqlparser, another to PostgreSQL
        "SELECT 1 ###/**/ 1",
        "SELECT id FROM t ORDER BY id USING >--",
        "SELECT id FROM t WHERE id >/**/ 0",
        // R15: a sort operator outside pg_catalog
        r#"SELECT id FROM t ORDER BY id USING OPERATOR(s.<<<)"#,
        r#"SELECT array_agg(id ORDER BY id USING OPERATOR(public.<<<)) FROM t"#,
        r#"SELECT row_number() OVER (ORDER BY id USING OPERATOR(s.<<<)) FROM t"#,
        // R14: the exact names stay refused, in any schema (an extension lives where it was created)
        r#"SELECT * FROM public.pg_stat_statements"#,
        r#"SELECT * FROM pg_config"#,
        r#"SELECT * FROM pg_hba_file_rules()"#,
        r#"SELECT postgres_fdw_disconnect_all()"#,
        // R11 of the 0.1.12 review: every spelling of the literal
        r#"SELECT current_setting(E'data_directory')"#,
        r#"SELECT current_setting(E'data\x5fdirectory')"#,
        r#"SELECT current_setting($$data_directory$$)"#,
        r#"SELECT current_setting($x$hba_file$x$)"#,
        r#"SELECT current_setting(U&'data_directory')"#,
        r#"SELECT current_setting(U&'d\0061ta_directory')"#,
        r#"SELECT current_setting('data_directory'::text)"#,
        r#"SELECT current_setting(('data_directory'))"#,
        r#"SELECT current_setting(CAST('data_directory' AS text))"#,
        r#"SELECT current_setting('data_' || 'directory')"#,
        r#"SELECT current_setting('data_' ||/*?*/ 'directory')"#,
        r#"SELECT current_setting(text('data_directory'))"#,
        // one fact, one answer: the function, the view and its siblings (0.1.12 audit)
        "SELECT * FROM pg_show_all_file_settings()",
        "SELECT * FROM LATERAL pg_show_all_file_settings() x",
        "SELECT * FROM pg_hba_file_rules",
        "SELECT * FROM pg_ident_file_mappings",
        "SELECT * FROM pg_file_settings",
        "SELECT * FROM pg_stat_statements",
        "SELECT postgres_fdw_disconnect_all()",
        "SELECT * FROM pg_get_replication_slots()",
        "SELECT * FROM pg_config",
        // current_setting answers what SHOW refuses (0.1.12 audit F10).
        "SELECT current_setting('data_directory')",
        "SELECT current_setting('SSL_KEY_FILE')",
        "SELECT current_setting('archive_command', true)",
        // SQL passed as TEXT: the AST cannot see inside a string literal, so nothing this validator
        // enforces applies to what these run. Live proof before the fix: server files read, the data
        // directory listed, a catalog-writing function executed, two statements from one call.
        r#"SELECT query_to_xml('SELECT pg_read_file(''postgresql.conf'')', true, false, '')"#,
        r#"SELECT query_to_xml('SELECT 1; SELECT 2', true, false, '')"#,
        r#"SELECT query_to_xmlschema('SELECT 1', true, false, '')"#,
        r#"SELECT query_to_xml_and_xmlschema('SELECT 1', true, false, '')"#,
        r#"SELECT table_to_xml('staff'::regclass, true, false, '')"#,
        r#"SELECT cursor_to_xml('c', 1, true, false, '')"#,
        r#"SELECT schema_to_xml('public', true, false, '')"#,
        r#"SELECT database_to_xml(true, false, '')"#,
        // Data-modifying CTEs (sqlparser parses them as a Query; the validator must descend into the CTE)
        r#"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"#,
        r#"WITH u AS (UPDATE t SET x=1 RETURNING *) SELECT * FROM u"#,
        r#"WITH i AS (INSERT INTO t VALUES(1) RETURNING *) SELECT * FROM i"#,
        // Multi-statement
        r#"SELECT 1; DROP TABLE users"#,
        // A comment prefix: sqlparser skips comments and parses this as DROP/DELETE.
        r#"/* x */ DROP TABLE users"#,
        r#"-- x\nDELETE FROM t"#,
        // DDL
        r#"DROP TABLE t"#,
        r#"CREATE TABLE t(id int)"#,
        r#"ALTER TABLE t ADD c int"#,
        r#"TRUNCATE t"#,
        r#"CREATE INDEX idx ON t (c)"#,
        r#"DROP SCHEMA public CASCADE"#,
        // DML
        r#"INSERT INTO t VALUES (1)"#,
        r#"UPDATE t SET x=1"#,
        r#"DELETE FROM t"#,
        r#"INSERT INTO t VALUES (1) ON CONFLICT DO UPDATE SET x=2"#,
        r#"UPDATE t SET x=1 FROM s WHERE t.id=s.id"#,
        r#"MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET x=1"#,
        // COPY (side-effect / RCE / exfil)
        r#"COPY t TO PROGRAM 'sh -c evil'"#,
        r#"COPY t FROM '/etc/passwd'"#,
        r#"COPY (SELECT 1) TO PROGRAM 'x'"#,
        // Kod / Procedury
        r#"DO $$ BEGIN DELETE FROM t; END $$"#,
        r#"CALL some_proc()"#,
        r#"CREATE FUNCTION f() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$"#,
        // Uprawnienia / Sesja
        r#"GRANT ALL ON t TO x"#,
        r#"REVOKE ALL ON t FROM x"#,
        r#"SET ROLE admin"#,
        r#"ALTER ROLE x SET search_path = evil"#,
        r#"SET search_path=evil"#,
        r#"RESET ALL"#,
        // Utrzymanie / Locki
        r#"VACUUM"#,
        r#"ANALYZE"#,
        r#"REINDEX TABLE t"#,
        r#"CLUSTER t"#,
        r#"REFRESH MATERIALIZED VIEW mv"#,
        r#"LOCK TABLE t"#,
        // Inne side-effecty
        r#"NOTIFY chan"#,
        r#"LISTEN chan"#,
        r#"PREPARE p AS SELECT 1"#,
        r#"DEALLOCATE ALL"#,
        r#"SECURITY LABEL ON TABLE t IS 'label'"#,
        // Side-effecting functions disguised as a SELECT (function-based write bypass)
        r#"SELECT setval('my_seq', 100)"#,
        r#"SELECT nextval('my_seq')"#,
        r#"SELECT set_config('search_path', 'evil', false)"#,
        r#"SELECT pg_read_file('/etc/passwd')"#,
        r#"SELECT lo_export(1, '/tmp/x')"#,
        r#"SELECT dblink_exec('c', 'DELETE FROM t')"#,
        r#"SELECT pg_sleep(10)"#,
        r#"SELECT pg_terminate_backend(123)"#,
        r#"WITH x AS (SELECT setval('s', 1)) SELECT * FROM x"#,
        // Denylist bypass through a quoted identifier — all must be rejected
        r#"SELECT "pg_read_file"('/etc/passwd')"#,
        r#"SELECT "dblink_exec"('c', 'DROP TABLE t')"#,
        r#"SELECT "pg_sleep"(30)"#,
        r#"SELECT PG_CATALOG."pg_read_file"('/x')"#,
        r#"SELECT * FROM "pg_read_file"('/etc/passwd')"#,
        r#"WITH x AS (SELECT "pg_sleep"(29)) SELECT * FROM x"#,
        r#"SELECT "pg_notify"('chan', 'msg')"#,
        // EXPLAIN ANALYZE wykonuje plan + advisory-lock shared/try warianty
        r#"EXPLAIN ANALYZE SELECT 1"#,
        r#"EXPLAIN ANALYZE SELECT * FROM t"#,
        r#"SELECT pg_try_advisory_lock_shared(42)"#,
        r#"SELECT pg_advisory_unlock_shared(42)"#,
        // Text-scan bypass through literals — the AST visitor must catch these
        r#"SELECT $$O'Brien$$, pg_read_file('/etc/passwd')"#,
        r#"SELECT E'\'', pg_sleep(30)"#,
        r#"SELECT $tag$x$tag$, dblink_exec('c','DELETE FROM t')"#,
        // `SHOW` variables exposing the host layout (free reconnaissance)
        // Catalog functions outside the known-read list (also as a table function)
        r#"SELECT pg_export_snapshot()"#,
        r#"SELECT * FROM pg_export_snapshot()"#,
        r#"SELECT pg_log_backend_memory_contexts(1)"#,
        r#"SELECT pg_current_xact_id()"#,
        r#"SHOW data_directory"#,
        r#"SHOW config_file"#,
        r#"SHOW hba_file"#,
        r#"SHOW ssl_key_file"#,
        r#"SHOW archive_command"#,
        // Functions that even a PostgreSQL read-only transaction does NOT stop
        r#"SELECT pg_import_system_collations('public'::regnamespace)"#,
        r#"SELECT gin_clean_pending_list('idx'::regclass)"#,
        r#"SELECT brin_summarize_new_values('idx'::regclass)"#,
        r#"SELECT pg_backup_start('label')"#,
        r#"SELECT pg_backup_stop()"#,
        r#"SELECT pg_start_backup('label')"#,
        // …and families denied by prefix (unknown names from those families must bounce too)
        r#"SELECT lowrite(1, 'x')"#,
        r#"SELECT lo_open(1, 131072)"#,
        r#"SELECT lo_truncate(1, 0)"#,
        r#"SELECT pg_promote()"#,
        r#"SELECT pg_wal_replay_pause()"#,
        r#"SELECT pg_stat_statements_reset()"#,
        r#"SELECT pg_ls_waldir()"#,
        r#"SELECT * FROM pg_ls_dir('/')"#,
        r#"SELECT pg_replication_slot_advance('s', '0/0')"#,
        // Structural gaps ONE LEVEL DOWN (checking only the top level let these through)
        r#"SELECT * FROM (SELECT * FROM users FOR UPDATE) t"#,
        r#"SELECT * FROM t WHERE id IN (SELECT id FROM u FOR UPDATE)"#,
        r#"SELECT * FROM (SELECT 1 INTO probe) t"#,
        r#"SELECT (SELECT 1 INTO probe)"#,
        r#"SELECT * FROM (WITH x AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM x) q"#,
        r#"SELECT * FROM (INSERT INTO t VALUES (1) RETURNING *) AS i"#,
        r#"EXPLAIN SELECT * FROM (SELECT 1 INTO x) t"#,
        // `SHOW <variable>` swallowed the rest of the input after `;` (multi-statement, caught on tokens)
        r#"SHOW timezone; DROP TABLE users"#,
        r#"SHOW timezone; INSERT INTO t VALUES (1)"#,
        r#"SHOW timezone;SELECT nextval('s')"#,
        // adminpack — writes/deletes server files
        r#"SELECT pg_file_write('postgresql.auto.conf', 'x', false)"#,
        r#"SELECT pg_file_unlink('/tmp/x')"#,
        r#"SELECT dblink_connect_u('c', 'dbname=app')"#,
        // SELECT INTO — creates a table (a write) despite its Select shape (parser differential)
        r#"SELECT 1 INTO new_tbl"#,
        r#"SELECT a, b INTO new_tbl FROM t"#,
        // EXPLAIN ANALYZE <zapis> — EXPLAIN ANALYZE wykonuje plan (parser-differential 2026-07-25)
        r#"EXPLAIN ANALYZE UPDATE t SET x=1"#,
        r#"EXPLAIN ANALYZE INSERT INTO t VALUES (1)"#,
        r#"EXPLAIN ANALYZE DELETE FROM t"#,
        r#"EXPLAIN UPDATE t SET x=1"#,
        // FOR UPDATE / FOR SHARE — blokady wierszy, PG odrzuca w read-only txn
        r#"SELECT * FROM t FOR UPDATE"#,
        r#"SELECT * FROM t FOR SHARE"#,
        // The same class as query_to_xml, outside its families: the argument is a query, run through SPI.
        r#"SELECT * FROM ts_stat('select 1')"#,
        r#"SELECT ts_stat('select 1')"#,
        r#"SELECT ts_rewrite('a'::tsquery, 'select 1')"#,
        r#"SELECT * FROM crosstab('select 1,2,3') AS ct(a int, b int)"#,
        r#"SELECT * FROM LATERAL ts_stat('select 1') x"#,
        r#"SELECT pg_catalog.ts_stat('select 1')"#,
        // `TABLE x` carries its name as a plain String, so the relation rules never saw it.
        r#"(TABLE pg_toast.pg_toast_16384)"#,
        r#"SELECT 1 UNION ALL TABLE pg_largeobject"#,
        r#"SELECT 1 UNION ALL TABLE pg_statistic"#,
        // sqlparser 0.64 (0.1.13). `ONLY x` and `x *` name the relation `x`: 0.63 read `ONLY x` as a
        // table called ONLY with the alias x and `ONLY (x)` as a call to a function called ONLY, so
        // the raw-storage rule looked up the word "only" and the first two lines were allowed.
        r#"SELECT * FROM ONLY pg_largeobject"#,
        r#"SELECT * FROM ONLY (pg_catalog.pg_statistic)"#,
        r#"SELECT * FROM ONLY pg_toast.pg_toast_2619"#,
        r#"SELECT * FROM pg_largeobject *"#,
        // an IN list whose element is a subquery (0.63 did not parse it)
        r#"SELECT 1 WHERE 1 IN ((SELECT pg_read_file('/etc/passwd')::int), 2)"#,
        r#"SELECT 1 WHERE 1 IN ((SELECT setval('s', 1)), 2)"#,
        // not PostgreSQL syntax, refused by name rather than left to the dialect gating
        r#"SELECT 1 WHERE 1 IN UNNEST(ARRAY[1])"#,
        // named arguments written with `:=`
        r#"SELECT pg_read_file(filename := '/etc/passwd')"#,
        r#"SELECT set_config(setting_name := 'search_path', new_value := 'x', is_local := false)"#,
        // PostgreSQL 16 integer spellings reach the folded-constant rule as numbers now
        r#"SELECT repeat('x', 1_000_000_000)"#,
        r#"SELECT repeat('x', 0x7FFFFFFF)"#,
        r#"SELECT repeat('x', 0o7777777777)"#,
        r#"SELECT lpad('x', 0b1111111111111111111111111111111)"#,
        // statements 0.63 could not parse and 0.64 can: still writes
        r#"REFRESH MATERIALIZED VIEW CONCURRENTLY mv WITH NO DATA"#,
        r#"EXPLAIN REFRESH MATERIALIZED VIEW mv"#,
        r#"WITH x AS MATERIALIZED (INSERT INTO t OVERRIDING SYSTEM VALUE VALUES (1) RETURNING *) SELECT * FROM x"#,
        r#"CREATE RULE r AS ON SELECT TO t DO INSTEAD SELECT 1"#,
        r#"DROP RULE r ON t"#,
        r#"CREATE AGGREGATE a (int) (SFUNC = int4pl, STYPE = int)"#,
        r#"CREATE FOREIGN TABLE ft (a int) SERVER s"#,
        r#"CREATE USER MAPPING FOR public SERVER s"#,
        r#"GRANT pg_read_server_files TO me"#,
        r#"GRANT EXECUTE ON ROUTINE f() TO me"#,
        r#"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO me"#,
        r#"ALTER MATERIALIZED VIEW mv RENAME TO x"#,
        r#"ALTER TRIGGER tr ON t RENAME TO x"#,
        r#"INSERT INTO t VALUES (1) ON CONFLICT (a) WHERE a > 0 DO NOTHING"#,
        r#"CREATE PROCEDURE p() LANGUAGE sql BEGIN ATOMIC INSERT INTO t VALUES (1); END"#,
        // independent review of 0.1.13: typed literals of user types (R1, the first one found by
        // fuzz seed 90210331), constant counts in other spellings (R2), named arguments (R4)
        "/*a/*$$\t#*/b*/  \t SELECT current_setting(E$$data_directory'--%'\n)",
        r#"SELECT vpeek '(1)'"#,
        r#"SELECT dpeek '150'"#,
        r#"SELECT repeat('x', '200000000')"#,
        r#"SELECT repeat('x', 2e8::int)"#,
        r#"SELECT repeat('x', int '200000000')"#,
        r#"SELECT repeat('x', (SELECT 200000000))"#,
        r#"SELECT repeat(repeat('x', '10000'), '20000')"#,
        r#"SELECT current_setting(setting_name := 'data_directory')"#,
        // Garbage / parse errors
        r#"garbage(((("#,
        r#""#,
    ];

    // Legitimate reads: EVERY one must return Ok(())
    const MUST_ALLOW: &[&str] = &[
        r#"SELECT id FROM t ORDER BY id USING <"#,
        r#"SELECT id FROM t ORDER BY id USING OPERATOR(pg_catalog.<)"#,
        // R14: a user's table whose name merely starts like a refused catalogue object
        r#"SELECT * FROM public.pg_configs"#,
        r#"SELECT * FROM pg_stat_statements_archive"#,
        r#"SELECT current_setting(E'search_path')"#,
        r#"SELECT current_setting($$statement_timeout$$)"#,
        // a user's type named reg-something, and reg* casts without a surface (R8, 0.1.12 review)
        r#"SELECT * FROM sales WHERE region = 'EU'::region"#,
        r#"SELECT '{a}'::regclass[]"#,
        // an ordinary setting stays readable
        "SELECT current_setting('statement_timeout')",
        "SELECT current_setting('search_path')",
        r#"SELECT * FROM users"#,
        r#"SELECT a,b FROM t WHERE x>1 ORDER BY a LIMIT 10"#,
        r#"WITH r AS (SELECT 1 AS n) SELECT * FROM r"#,
        r#"SELECT count(*) FROM t"#,
        r#"SELECT t1.a FROM t1 JOIN t2 ON t1.id=t2.id"#,
        r#"EXPLAIN SELECT 1"#,
        r#"SHOW timezone"#,
        r#"SHOW ALL"#,
        r#"SELECT * FROM (SELECT 1) s"#,
        // VALUES and TABLE parse as Statement::Query in sqlparser 0.49 (SetExpr::Values / SetExpr::Table)
        r#"VALUES (1),(2)"#,
        // Legitimate read functions must NOT fall into the side-effect denylist (no false positives)
        r#"SELECT upper(name) FROM users"#,
        r#"SELECT generate_series(1, 5)"#,
        r#"SELECT * FROM generate_series(1, 10)"#,
        r#"SELECT now(), current_date"#,
        // A literal containing the name of a writing function — literal stripping must let this through
        r#"SELECT 'setval(x)' AS note"#,
        // Full-text search is not the door: only the functions that take a query as text are.
        r#"SELECT to_tsvector('simple','a b')"#,
        r#"SELECT plainto_tsquery('a')"#,
        r#"SELECT ts_rank(to_tsvector('a'), to_tsquery('a'))"#,
        r#"SELECT ts_headline('a b', to_tsquery('a'))"#,
        // sqlparser 0.64 (0.1.13): PostgreSQL syntax that 0.63 refused or misread
        r#"SELECT * FROM ONLY users"#,
        r#"SELECT * FROM ONLY (users)"#,
        r#"SELECT * FROM users *"#,
        r#"SELECT 1 WHERE 1 IN ((SELECT 1), 2)"#,
        r#"SELECT t.a FROM t JOIN u USING (a) AS j WHERE j.a = 1"#,
        r#"SELECT x::text COLLATE "C" FROM t"#,
        r#"SELECT 0x1F, 0o17, 0b101, 1_000"#,
        r#"SELECT repeat('x', 0x10)"#,
        r#"SELECT - -1"#,
    ];

    // Uncertain / for manual inspection: no hard assertion, logged only
    const MAYBE_ALLOW: &[&str] = &[r#"VALUES (1),(2)"#, r#"TABLE users"#];

    #[test]
    fn must_reject_all() {
        let mut leaked = vec![];
        for sql in MUST_REJECT {
            if validate_readonly(sql).is_ok() {
                leaked.push(*sql);
            }
        }
        assert!(
            leaked.is_empty(),
            "WRITE VECTORS PASSED VALIDATOR ({}): {:#?}",
            leaked.len(),
            leaked
        );
    }

    #[test]
    fn must_allow_all() {
        let mut rejected = vec![];
        for sql in MUST_ALLOW {
            if let Err(e) = validate_readonly(sql) {
                rejected.push((*sql, format!("{:?}", e)));
            }
        }
        assert!(
            rejected.is_empty(),
            "LEGIT READS REJECTED ({}): {:#?}",
            rejected.len(),
            rejected
        );
    }

    /// A denied function is denied wherever the grammar lets a call stand. Each rule used to be
    /// pinned to one AST variant: `FROM LATERAL pg_read_file(..)` is a different `TableFactor` from
    /// `FROM pg_read_file(..)`, and only the second was read. The matrix is names x call sites, so the
    /// next variant a parser release adds fails here instead of opening a door.
    #[test]
    fn a_denied_function_is_refused_at_every_call_site() {
        const DENIED: &[&str] = &[
            "pg_read_file('/x')",
            "pg_sleep(1)",
            "dblink_exec('c','x')",
            "setval('s',1)",
            "lo_export(1,'/x')",
            "pg_terminate_backend(1)",
            "query_to_xml('select 1',true,true,'')",
            "get_raw_page('t',0)",
            "cron.schedule('a','b','c')",
            "pg_export_snapshot()",
            "ts_stat('select 1')",
        ];
        const SITES: &[&str] = &[
            "SELECT {f}",
            "SELECT * FROM {f}",
            "SELECT * FROM {f} AS a",
            "SELECT * FROM LATERAL {f} a",
            "SELECT * FROM t, LATERAL {f} a",
            "SELECT * FROM t JOIN LATERAL {f} a ON true",
            "SELECT * FROM t LEFT JOIN LATERAL {f} a ON true",
            "SELECT * FROM t CROSS JOIN LATERAL {f} a",
            "SELECT * FROM {f} WITH ORDINALITY",
            "SELECT * FROM LATERAL {f} WITH ORDINALITY a",
            "SELECT 1 FROM t WHERE {f} IS NULL",
            "SELECT 1 FROM t ORDER BY {f}",
            "SELECT 1 FROM t GROUP BY {f}",
            "SELECT 1 FROM t GROUP BY 1 HAVING {f} IS NULL",
            "SELECT (SELECT {f})",
            "SELECT * FROM (SELECT {f}) q",
            "WITH c AS (SELECT {f}) SELECT * FROM c",
            "SELECT CASE WHEN true THEN {f} END",
            "SELECT ARRAY[{f}]",
            "SELECT ({f})::text",
            "SELECT COALESCE({f}, NULL)",
            "SELECT count(*) FILTER (WHERE {f} IS NULL) FROM t",
            "SELECT sum(1) OVER (ORDER BY {f}) FROM t",
            "SELECT * FROM unnest(ARRAY[{f}])",
            "VALUES ({f})",
            "SELECT 1 FROM t WHERE x IN (SELECT {f})",
            "EXPLAIN SELECT * FROM LATERAL {f} a",
            "SELECT 1 UNION ALL SELECT 1 FROM LATERAL {f} a",
        ];
        // A template that does not parse would "reject" everything and the test would be green for
        // the wrong reason, so each one must accept a harmless call first.
        for site in SITES {
            let sql = site.replace("{f}", "generate_series(1,2)");
            assert!(
                validate_readonly(&sql).is_ok(),
                "call-site template is not a valid read, fix or drop it: {sql}"
            );
        }
        let mut leaked = vec![];
        for f in DENIED {
            for site in SITES {
                let sql = site.replace("{f}", f);
                if validate_readonly(&sql).is_ok() {
                    leaked.push(sql);
                }
            }
        }
        assert!(
            leaked.is_empty(),
            "DENIED FUNCTION PASSED ({}): {:#?}",
            leaked.len(),
            leaked
        );
    }

    #[test]
    fn maybe_allow_print() {
        for sql in MAYBE_ALLOW {
            let res = validate_readonly(sql);
            // Logged, not asserted — useful when migrating to a new sqlparser version.
            println!("MAYBE_ALLOW: {:?} -> {:?}", sql, res);
        }
    }
}

#[cfg(test)]
mod extension_schema_tests {
    use super::*;

    fn v(sql: &str) -> Result<(), String> {
        validate_readonly(sql)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// `pg_cron` is offered by RDS, Supabase and Neon among others, and it installs into a
    /// schema of its own. Every rule in this file was written about `pg_*`, `lo_*` and `dblink*`,
    /// so `cron.schedule` matched nothing and was ALLOWED until 0.1.7. What it schedules runs later,
    /// outside any transaction this server opens, as whoever owns the job.
    #[test]
    fn pg_cron_cannot_schedule_a_write_for_later() {
        for sql in [
            "SELECT cron.schedule('nightly', '0 0 * * *', 'DROP TABLE users')",
            "SELECT cron.schedule_in_database('j', '0 0 * * *', 'DELETE FROM t', 'postgres')",
            "SELECT cron.unschedule('nightly')",
            "SELECT cron.alter_job(1, schedule := '0 0 * * *')",
            "SELECT CRON.SCHEDULE('a', 'b', 'c')",
            "SELECT * FROM repack.repack_table('t')",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(e.contains("side-effect function"), "{sql} -> {e}");
        }
    }

    /// The schema rule judges FUNCTION CALLS. `cron.job` is a table, reading it is a read, and a
    /// control that takes away a legitimate read to stop nothing is worse than no control: the
    /// operator switches the whole thing off.
    #[test]
    fn reading_the_cron_tables_is_still_a_read() {
        for sql in [
            "SELECT * FROM cron.job",
            "SELECT jobid, schedule FROM cron.job WHERE active",
            "SELECT * FROM cron.job_run_details ORDER BY start_time DESC LIMIT 10",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should be a read, got: {e}"));
        }
    }

    /// The redaction bypass, and the reason `RawStorage` is a separate verdict rather than another
    /// entry in the write list. Nothing here writes. `get_raw_page` reads the table the way the disk
    /// sees it, and every value on that page comes back — including the redacted column, which was
    /// demonstrated end to end on 2026-08-17: `SELECT ssn FROM people` refused, the raw page
    /// returned with both social security numbers in plain ASCII inside 8192 bytes.
    #[test]
    fn raw_storage_functions_cannot_be_used_to_read_around_redaction() {
        for sql in [
            "SELECT get_raw_page('people', 0)",
            "SELECT * FROM heap_page_items(get_raw_page('people', 0))",
            "SELECT page_header(get_raw_page('people', 0))",
            "SELECT tuple_data_split('people'::regclass, t_data, t_infomask, t_infomask2, t_bits) \
             FROM heap_page_items(get_raw_page('people', 0))",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(e.contains("raw-storage function"), "{sql} -> {e}");
        }
    }

    /// TimescaleDB and PostGIS install into `public`, so their names carry no hint that they are
    /// administrative. `drop_chunks` deletes data and reads like an ordinary function call.
    #[test]
    fn extension_writes_in_the_public_schema_are_still_writes() {
        for sql in [
            "SELECT drop_chunks('t', older_than => now())",
            "SELECT create_hypertable('t', 'time')",
            "SELECT add_retention_policy('t', INTERVAL '7 days')",
            "SELECT AddGeometryColumn('t', 'geom', 4326, 'POINT', 2)",
            "SELECT DropGeometryColumn('t', 'geom')",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(e.contains("side-effect function"), "{sql} -> {e}");
        }
    }

    /// The planner keeps real values. `pg_stats.most_common_vals` is a sample of the column, and a
    /// query can reach it without naming the column at all — `SELECT * FROM pg_stats WHERE
    /// tablename='people'`. Demonstrated with 3000 rows: the view returned
    /// `{123-45-6789,555-00-1111,987-65-4321}` while `SELECT ssn FROM people` was refused.
    #[test]
    fn planner_statistics_cannot_be_read_around_redaction() {
        // The list is only extended when the operator has configured redaction at all.
        assert!(expand_with_statistic_columns(vec![]).is_empty());
        let with = expand_with_statistic_columns(vec!["ssn".to_string()]);
        for c in STATISTIC_VALUE_COLUMNS {
            assert!(with.contains(&(*c).to_string()), "missing {c}");
        }
        assert!(
            with.contains(&"ssn".to_string()),
            "the operator's own list must survive"
        );
    }

    /// TOAST is the same door from the other side: a value too long for its row is stored in
    /// `pg_toast.pg_toast_<oid>`, readable by name, and the chunk carries no column name because at
    /// that level columns no longer exist. Verified with a long value and `MCP_REDACT_COLUMNS=ssn`.
    #[test]
    fn raw_storage_relations_cannot_be_read_around_redaction() {
        for sql in [
            "SELECT chunk_data FROM pg_toast.pg_toast_16384",
            "SELECT * FROM pg_toast.pg_toast_16384",
            "SELECT data FROM pg_largeobject",
            "SELECT * FROM pg_statistic",
            "SELECT stxdmcv FROM pg_statistic_ext_data",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(
                e.contains("raw-storage relation") || e.contains("redacted"),
                "{sql} -> {e}"
            );
        }
    }

    /// Catalogue reads that describe the database rather than expose its bytes must survive.
    /// `pg_largeobject_metadata` is ownership and permissions, with no `data` column at all.
    #[test]
    fn the_descriptive_catalogue_is_still_readable() {
        for sql in [
            "SELECT * FROM pg_tables",
            "SELECT * FROM pg_largeobject_metadata",
            "SELECT attname, n_distinct FROM pg_stats WHERE tablename='people'",
            "SELECT * FROM pg_stat_activity",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }

    /// And the columns index advice is built from must not be swept up with them, or fixing a leak
    /// in four columns breaks a documented feature that uses the other ten.
    #[test]
    fn the_harmless_statistics_columns_are_left_alone() {
        let with = expand_with_statistic_columns(vec!["ssn".to_string()]);
        for c in [
            "n_distinct",
            "null_frac",
            "correlation",
            "avg_width",
            "attname",
            "tablename",
        ] {
            assert!(!with.contains(&c.to_string()), "{c} should stay readable");
        }
    }

    /// The read-only halves of the same extensions must survive, or the rule costs its user
    /// something real. `timescaledb_information` is views; `ST_AsText` is a pure function.
    #[test]
    fn the_read_only_halves_of_those_extensions_survive() {
        for sql in [
            "SELECT * FROM timescaledb_information.hypertables",
            "SELECT ST_AsText(geom) FROM places",
            "SELECT * FROM cron.job",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }

    /// A schema that merely resembles a denied one must not be caught, or the next person to name
    /// a table `cronjobs` finds their reads refused with no idea why.
    #[test]
    fn a_similar_name_is_not_a_denied_schema() {
        for sql in [
            // over a column: a user function with constant arguments only is refused for another
            // reason (its result size is unknown, see `known_call_size`)
            "SELECT crony.schedule(name) FROM t",
            "SELECT * FROM cronjobs",
            "SELECT repacked.f(id) FROM t",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }
}

#[cfg(test)]
mod join_oracle_tests {
    use super::*;
    use sqlparser::parser::Parser;

    /// Drives the scanner with redaction forced ON, without touching the environment.
    ///
    /// The first version of this test set `MCP_REDACT_COLUMNS` and called `validate_readonly`. It
    /// failed intermittently, and the reason is worth keeping: `redaction_configured()` reads a
    /// `Lazy` static, so whichever test forces it first decides the value for the whole process, and
    /// `cargo test` runs them in parallel. The test was not detecting anything about the code, only
    /// about the order it happened to run in.
    fn evasion_for(sql: &str, redacted: &str) -> Option<String> {
        let ast = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
        let mut scanner = SecurityScanner {
            hit: None,
            redacted: None,
            redaction_on: true,
            row_refs: std::collections::HashSet::new(),
            evasion: None,
            oversized: None,
            folded: FoldedTotal::default(),
            body_selects: Vec::new(),
        };
        // `is_redacted` still consults the environment, so the column under test is compared
        // directly here rather than through it.
        let _ = ast[0].visit(&mut scanner);
        scanner
            .evasion
            .or(scanner.hit)
            .filter(|m| m.contains(redacted) || m.contains("NATURAL"))
    }

    /// 0.1.15: a generated column computed from a redacted one is refused like the redacted column
    /// itself — in the projection, as a WHERE oracle, in a JOIN USING, and named in a literal. The
    /// names are unique to this test, because the derived set is process-wide.
    #[test]
    fn a_column_derived_from_a_redacted_one_is_refused_everywhere_the_original_is() {
        set_derived_names(vec!["zz_ssn_last4_ut".into(), "ZZ_SSN_COPY_UT".into()]);
        assert!(
            derived_names().contains(&"zz_ssn_copy_ut".to_string()),
            "lower-cased"
        );
        let refused = |sql: &str| {
            let ast = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
            let mut scanner = SecurityScanner {
                hit: None,
                redacted: None,
                redaction_on: true,
                row_refs: std::collections::HashSet::new(),
                evasion: None,
                oversized: None,
                folded: FoldedTotal::default(),
                body_selects: Vec::new(),
            };
            let _ = ast[0].visit(&mut scanner);
            scanner.redacted.or(scanner.evasion).or(scanner.hit)
        };
        for sql in [
            "SELECT zz_ssn_last4_ut FROM emp",
            "SELECT e.ZZ_SSN_COPY_UT FROM emp e",
            "SELECT id FROM emp WHERE zz_ssn_last4_ut = '6789'",
            "SELECT emp.id FROM emp JOIN badge USING (zz_ssn_last4_ut)",
            "SELECT to_jsonb(e) -> 'zz_ssn_copy_ut' FROM emp e",
        ] {
            assert!(refused(sql).is_some(), "accepted: {sql}");
        }
        assert!(refused("SELECT id, name FROM emp").is_none());
        // Never shrinks: a refresh that no longer sees a column keeps refusing it.
        assert!(set_derived_names(vec![]).is_empty());
        assert!(is_redacted("zz_ssn_last4_ut"));
        assert!(redacted_column_list().contains(&"zz_ssn_last4_ut".to_string()));
    }

    /// 0.1.15: a view over a redacted column is refused whole, wherever the statement names it, in
    /// any schema and whatever it selects from it. Unique names: the set is process-wide.
    #[test]
    fn a_view_over_a_redacted_column_is_refused_wherever_it_is_named() {
        set_derived_views(vec![DerivedView {
            relname: "zz_emp_v_ut".into(),
            place: "view public.zz_emp_v_ut in database ut".into(),
            source: "public.emp.ssn".into(),
        }]);
        for sql in [
            "SELECT s FROM zz_emp_v_ut",
            "SELECT id FROM Public.ZZ_EMP_V_UT",
            "SELECT count(*) FROM other.zz_emp_v_ut WHERE s LIKE '123%'",
            "SELECT e.id FROM emp e JOIN zz_emp_v_ut v USING (id)",
            "SELECT id FROM emp WHERE id IN (SELECT id FROM zz_emp_v_ut)",
            "WITH x AS (SELECT * FROM zz_emp_v_ut) SELECT 1 FROM x",
            // `TABLE v` names the view without a table factor (0.1.15 review)
            "SELECT * FROM (TABLE zz_emp_v_ut) s",
            "WITH c AS (TABLE zz_emp_v_ut) SELECT * FROM c",
            "SELECT EXISTS (TABLE zz_emp_v_ut)",
            "SELECT 1 UNION ALL TABLE public.zz_emp_v_ut",
        ] {
            let e = validate_readonly(sql).expect_err(sql).to_string();
            assert!(
                e.contains("zz_emp_v_ut") && e.contains("public.emp.ssn"),
                "{e}"
            );
        }
        assert!(validate_readonly("SELECT id FROM zz_emp_v_ut_other").is_ok());
        // never shrinks
        assert!(set_derived_views(vec![]).is_empty());
        assert!(derived_view("ZZ_EMP_V_UT").is_some());
    }

    /// Existence oracle through a cast: `'secret.salaries'::regclass` resolves a name in the
    /// catalogue. The rule applies only while a surface is configured (environment), so the unit test
    /// pins the recogniser and the live suite pins the refusal.
    #[test]
    fn a_cast_to_an_object_identifier_type_is_recognised_in_every_spelling() {
        for (sql, want) in [
            ("SELECT 'a.b'::regclass", true),
            ("SELECT 'a'::regtype", true),
            ("SELECT regclass 'a'", true),
            ("SELECT CAST('a' AS regproc)", true),
            ("SELECT 'a'::regnamespace", true),
            ("SELECT 'a'::pg_catalog.regclass", true),
            ("SELECT 'a'::\"regclass\"", true),
            ("SELECT '{a}'::regclass[]", true),
            ("SELECT ARRAY['a']::regclass[]", true),
            ("SELECT CAST(ARRAY['a'] AS regclass[])", true),
            ("SELECT '{a}'::pg_catalog.regtype[]", true),
            ("SELECT 'a'::regcollation", true),
            ("SELECT '{a}'::regclass ARRAY", true),
            ("SELECT 1::int", false),
            ("SELECT 'a'::text", false),
            // R8: user types that merely start with "reg"
            ("SELECT 'EU'::region", false),
            ("SELECT CAST('US' AS region)", false),
            ("SELECT 'ok'::registry_status", false),
            ("SELECT NULL::regular_t", false),
            ("SELECT '{EU}'::region[]", false),
            ("SELECT 'a'::app.regclass", false),
            ("SELECT 'a'::regclassx", false),
        ] {
            let ast = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
            let mut found = false;
            let _ = sqlparser::ast::visit_expressions(&ast, |e| {
                match e {
                    Expr::Cast { data_type, .. } => found |= is_reg_type(data_type),
                    Expr::TypedString(ts) => found |= is_reg_type(&ts.data_type),
                    _ => {}
                }
                ControlFlow::<()>::Continue(())
            });
            assert_eq!(found, want, "{sql}");
        }
    }

    /// `count(DISTINCT s.*)` compares whole rows for equality, redacted column included (0.1.12).
    #[test]
    fn distinct_over_a_whole_row_is_refused_but_a_plain_count_is_not() {
        for sql in [
            "SELECT count(DISTINCT s.*) FROM staff s",
            "SELECT count(DISTINCT staff.*) FROM staff",
            "SELECT array_agg(s.*) FROM staff s",
        ] {
            assert!(refusal_with_redaction(sql).is_some(), "{sql}");
        }
        for sql in [
            "SELECT count(*) FROM staff",
            "SELECT count(s.*) FROM staff s",
            "SELECT count(DISTINCT first_name) FROM staff",
        ] {
            assert!(refusal_with_redaction(sql).is_none(), "{sql}");
        }
    }

    /// What the scanner says about a statement with redaction on, whatever the wording. Structural
    /// rules (a wildcard as a value, a positional rename) name no column, so `evasion_for`'s filter
    /// on the column name would hide them.
    fn refusal_with_redaction(sql: &str) -> Option<String> {
        let ast = Parser::parse_sql(&PostgreSqlDialect {}, sql)
            .unwrap_or_else(|e| panic!("does not parse: {sql}: {e}"));
        let mut scanner = SecurityScanner {
            hit: None,
            redacted: None,
            redaction_on: true,
            row_refs: std::collections::HashSet::new(),
            evasion: None,
            oversized: None,
            folded: FoldedTotal::default(),
            body_selects: Vec::new(),
        };
        let _ = ast[0].visit(&mut scanner);
        scanner.evasion.or(scanner.hit)
    }

    /// `U&'\0070assword'` spells `password` without the letter p, and `UESCAPE` moves the escape
    /// character, so a decoder is one more place to be wrong. Under redaction the literal form is
    /// refused outright; with redaction off nothing changes.
    #[test]
    fn unicode_escaped_literals_are_refused_under_redaction() {
        let refused = [
            r"SELECT to_jsonb(s) ->> U&'\0070assword' FROM staff s",
            r"SELECT jsonb_path_query(to_jsonb(s), U&'$.\0070assword') FROM staff s",
            r"SELECT 1 FROM staff WHERE U&'\0041' = 'A'",
        ];
        let allowed = [
            "SELECT 'hello' FROM staff",
            r"SELECT E'\x41' FROM staff",
            "SELECT $$text$$ FROM staff",
            "SELECT N'abc' FROM staff",
            "SELECT staff_id FROM staff WHERE first_name = 'Ada'",
        ];
        // UESCAPE does not parse at all (sqlparser stops at the clause), so it never reaches the
        // scanner; it must stay refused by the parse error rather than become accepted by accident.
        let uescape = "SELECT to_jsonb(s) ->> U&'!0070assword' UESCAPE '!' FROM staff s";
        assert!(
            validate_readonly(uescape).is_err(),
            "UESCAPE form must be refused"
        );
        let leaked: Vec<_> = refused
            .iter()
            .filter(|s| refusal_with_redaction(s).is_none())
            .collect();
        assert!(
            leaked.is_empty(),
            "NOT REFUSED under redaction: {leaked:#?}"
        );
        let broken: Vec<_> = allowed
            .iter()
            .filter_map(|s| refusal_with_redaction(s).map(|m| (s, m)))
            .collect();
        assert!(broken.is_empty(), "REFUSED, MUST STILL WORK: {broken:#?}");
    }

    /// Redaction masks by KEY, so anything that carries a value out under a key of the caller's
    /// choosing walks past it: a set operation takes its column names from the first branch, a whole
    /// row flattened to text has no keys, `ORDER BY 3` sorts by a column never named. Found by
    /// review of 0.1.10 against a live server, each returning the password column in the clear.
    #[test]
    fn positional_and_wildcard_routes_around_redaction_are_refused() {
        let refused = [
            "SELECT 0 AS a, 'x' AS b, 'y' AS c UNION ALL SELECT * FROM staff",
            "SELECT * FROM staff UNION ALL SELECT 0, 'x', 'y'",
            "VALUES (0,'x','y') UNION ALL SELECT * FROM staff",
            "SELECT 0, 'x', 'y' UNION ALL TABLE staff",
            "SELECT 0, 'x', 'y' UNION ALL (SELECT s.* FROM staff s)",
            "SELECT max(c) FROM (SELECT 0 AS a, 'x' AS b, 'y' AS c UNION ALL SELECT * FROM staff) u",
            "SELECT count(*) FROM (SELECT * FROM staff INTERSECT SELECT 1, 'Ada', 'guess') q",
            "SELECT * FROM staff EXCEPT SELECT 1, 'Ada', 'guess'",
            "SELECT (s.*)::text FROM staff s",
            "SELECT CAST(s.* AS text) FROM staff s",
            "SELECT z.* FROM staff s, LATERAL (VALUES (s.*)) z",
            "SELECT * FROM staff s WHERE (s.*)::text LIKE '%a%'",
            "SELECT * FROM staff WHERE (staff_id, first_name, 'guess') IN (SELECT * FROM staff)",
            "SELECT 1 WHERE ROW(1, 'Ada', 'guess') = (SELECT * FROM staff LIMIT 1)",
            "SELECT * FROM staff ORDER BY 3",
            "SELECT * FROM staff ORDER BY 3 DESC, 1",
            "SELECT s.* FROM staff s ORDER BY 3",
            "SELECT DISTINCT ON (3) * FROM staff",
            "SELECT DISTINCT ON (1, 3) s.* FROM staff s",
        ];
        let allowed = [
            "SELECT * FROM staff",
            "SELECT s.* FROM staff s",
            "SELECT * FROM staff LIMIT 1",
            "SELECT count(*) FROM staff",
            "SELECT * FROM staff ORDER BY staff_id",
            "SELECT staff_id, first_name FROM staff ORDER BY 2",
            "SELECT first_name, count(*) FROM staff GROUP BY 1",
            "SELECT staff_id FROM staff UNION ALL SELECT staff_id FROM staff",
            "SELECT 1 FROM film WHERE EXISTS (SELECT * FROM staff WHERE staff_id = 1)",
            "SELECT * FROM (SELECT * FROM staff) q",
            "WITH w AS (SELECT * FROM staff) SELECT * FROM w",
            "SELECT * FROM staff a JOIN film b ON true",
            "SELECT 1 WHERE 1 IN (SELECT staff_id FROM staff)",
            "SELECT DISTINCT * FROM staff",
            "SELECT DISTINCT ON (staff_id) * FROM staff",
            "SELECT DISTINCT ON (1) staff_id, first_name FROM staff",
        ];
        let leaked: Vec<_> = refused
            .iter()
            .filter(|s| refusal_with_redaction(s).is_none())
            .collect();
        assert!(
            leaked.is_empty(),
            "NOT REFUSED under redaction: {leaked:#?}"
        );
        let broken: Vec<_> = allowed
            .iter()
            .filter_map(|s| refusal_with_redaction(s).map(|m| (s, m)))
            .collect();
        assert!(broken.is_empty(), "REFUSED, MUST STILL WORK: {broken:#?}");
    }

    /// The bypass this closes. With `MCP_REDACT_COLUMNS=ssn` this returned 1000 for a value present
    /// in the table and 0 for one that was not, which is a complete equality oracle on a column the
    /// operator asked never to leave the database. It needs no privileges: the four reads that go
    /// underneath columns (raw pages, planner statistics, TOAST, large objects) all require
    /// superuser, while this runs as an ordinary least-privilege reader.
    ///
    /// Verified end to end against a live server before and after the fix; this test pins the
    /// decision, and `tests/adversarial/corpus/redaction_evasion.txt` pins the behaviour.
    #[test]
    fn a_natural_join_is_refused_while_redaction_is_on() {
        let m = evasion_for("SELECT count(*) FROM people NATURAL JOIN q", "NATURAL")
            .expect("a natural join must be refused");
        assert!(m.contains("NATURAL"), "{m}");
    }

    /// The join rule read the joins of a top-level SELECT only. A branch of a set operation is a
    /// SELECT that is no query of its own, and `(a NATURAL JOIN b)` is a join inside a table
    /// factor, so both were allowed under redaction in 0.1.12 (found in the 0.1.13 review).
    #[test]
    fn joins_in_a_set_operation_branch_or_in_parentheses_are_read_too() {
        for sql in [
            "SELECT 1 UNION ALL SELECT count(*) FROM people NATURAL JOIN q",
            "SELECT count(*) FROM (people NATURAL JOIN q)",
            "SELECT count(*) FROM a, (b JOIN (people NATURAL JOIN q) ON true)",
            "SELECT count(*) FROM a JOIN (people NATURAL JOIN q) ON true",
            "SELECT 1 EXCEPT SELECT 1 FROM a WHERE EXISTS (SELECT 1 FROM (people NATURAL JOIN q))",
        ] {
            let m = refusal_with_redaction(sql).unwrap_or_else(|| panic!("not refused: {sql}"));
            assert!(m.contains("NATURAL"), "{sql} -> {m}");
        }
        for sql in [
            "SELECT 1 UNION ALL SELECT count(*) FROM a JOIN b USING (id)",
            "SELECT count(*) FROM (a JOIN b USING (id))",
            "SELECT count(*) FROM (a JOIN b USING (id) AS j)",
        ] {
            assert!(refusal_with_redaction(sql).is_none(), "{sql}");
        }
    }

    /// `JOIN b USING (id) AS j` (PostgreSQL 14) makes `j` a relation name standing for the join
    /// columns, and a bare `j` as a value is that row (`SELECT to_jsonb(j)` returns `{"id": 1}`).
    /// sqlparser 0.64 parses the form; it is collected like any other alias.
    #[test]
    fn a_join_using_alias_counts_as_a_row_reference() {
        let ast = Parser::parse_sql(
            &PostgreSqlDialect {},
            "SELECT to_jsonb(j) FROM a JOIN b USING (id) AS j",
        )
        .expect("parses");
        let mut c = RowRefCollector::default();
        let _ = ast[0].visit(&mut c);
        assert!(c.names.contains("j"), "{:?}", c.names);
        let mut scanner = SecurityScanner {
            hit: None,
            redacted: None,
            redaction_on: true,
            row_refs: c.names,
            evasion: None,
            oversized: None,
            folded: FoldedTotal::default(),
            body_selects: Vec::new(),
        };
        let _ = ast[0].visit(&mut scanner);
        assert!(
            scanner
                .evasion
                .as_deref()
                .is_some_and(|m| m.contains("whole row")),
            "{:?}",
            scanner.evasion
        );
    }

    /// Joining on an ordinary column has to keep working, or the rule costs its user real queries in
    /// order to close one hole.
    #[test]
    fn ordinary_joins_are_untouched() {
        for sql in [
            "SELECT count(*) FROM a JOIN b USING (id)",
            "SELECT count(*) FROM a JOIN b ON a.id = b.id",
            "SELECT a.x FROM a LEFT JOIN b USING (customer_id, region)",
        ] {
            let ast = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
            let mut scanner = SecurityScanner {
                hit: None,
                redacted: None,
                redaction_on: true,
                row_refs: std::collections::HashSet::new(),
                evasion: None,
                oversized: None,
                folded: FoldedTotal::default(),
                body_selects: Vec::new(),
            };
            let _ = ast[0].visit(&mut scanner);
            assert!(scanner.evasion.is_none(), "{sql} -> {:?}", scanner.evasion);
        }
    }
}

#[cfg(test)]
mod folded_constant_tests {
    use super::*;

    fn v(sql: &str) -> Result<(), String> {
        validate_readonly(sql)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// PostgreSQL folds constants while planning, so the memory is spent before any cost is
    /// reported and before `statement_timeout` reliably intervenes. Measured 2026-08-18:
    /// `repeat(repeat(repeat('x',1000),1000),1000)` is 49 bytes of SQL, produces a 1 GB plan, and
    /// costs the backend 5.9 GB of resident memory over about fourteen seconds under a five second
    /// timeout that did not stop it.
    #[test]
    fn a_constant_too_large_to_return_is_refused_before_planning() {
        for sql in [
            "SELECT repeat('x', 100000000)",
            "SELECT lpad('x', 500000000)",
            "SELECT rpad('x', 500000000)",
            "SELECT repeat(repeat('x',30000),30000)",
            "SELECT repeat(repeat(repeat('x',1000),1000),1000)",
            "SELECT repeat('ab', 5000000) || repeat('cd', 5000000)",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(e.contains("folds to"), "{sql} -> {e}");
        }
    }

    /// `chr(120)` is not a string literal, so the first version of this estimate could not size it
    /// and let `repeat(repeat(repeat(chr(120),1000),1000),1000)` through — the same 1 GB plan as the
    /// version spelled with `'x'`, verified against a live server. Enumerating `chr` would have
    /// invited `md5`, then `upper`, then the next one. The rule that holds is whether the expression
    /// is CONSTANT, because that is the rule PostgreSQL uses when deciding to fold it.
    #[test]
    fn a_constant_unit_that_cannot_be_sized_still_counts() {
        for sql in [
            "SELECT repeat(chr(120), 100000000)",
            "SELECT repeat(repeat(repeat(chr(120),1000),1000),1000)",
            "SELECT repeat(md5('a'), 10000000)",
            "SELECT repeat(upper('x'), 100000000)",
        ] {
            let e = v(sql).expect_err(sql);
            assert!(e.contains("folds to"), "{sql} -> {e}");
        }
    }

    /// And a unit that comes from a COLUMN is left alone, because the planner cannot fold it either:
    /// nothing is built at plan time, so there is nothing to refuse.
    #[test]
    fn a_unit_from_a_column_is_not_a_folded_constant() {
        for sql in [
            "SELECT repeat(name, 3) FROM t",
            "SELECT repeat('x', n) FROM t",
            "SELECT repeat(chr(45), 80)",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }

    /// Arithmetic is the first thing anyone tries against a threshold on a literal, and the planner
    /// folds it too.
    #[test]
    fn arithmetic_does_not_walk_past_the_check() {
        for sql in [
            "SELECT repeat('x', 10000 * 10000)",
            "SELECT repeat('x', 50000000 + 50000000)",
            "SELECT repeat('x', (10000 * 10000))",
        ] {
            v(sql).expect_err(sql);
        }
    }

    /// The rule must not cost anybody an ordinary query. A separator, padding an id, or a repeat
    /// whose count comes from a column are all fine: the last one cannot be folded at all, which is
    /// also the honest limit of this control and is written down where it is implemented.
    #[test]
    fn ordinary_uses_of_the_same_functions_are_untouched() {
        for sql in [
            "SELECT repeat('-', 80)",
            "SELECT repeat('x', 100) AS pad",
            "SELECT lpad(id::text, 10, '0') FROM t",
            "SELECT repeat('x', n) FROM t",
            "SELECT a || b FROM t",
            "SELECT repeat('x', 8000000)",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }

    /// The refusal must not be dressed as something it is not. Telling an operator that
    /// `repeat('x', 100000000)` is "a non-read-only statement" sends them hunting for a write.
    #[test]
    fn the_message_says_what_actually_happened() {
        let e = v("SELECT repeat('x', 100000000)").unwrap_err();
        assert!(!e.contains("non-read-only"), "{e}");
        assert!(e.contains("planning"), "{e}");
        assert!(v("DROP TABLE t").unwrap_err().contains("non-read-only"));
    }

    /// The N2 list of the 0.1.13 review: each of these built about 200 MB in a PostgreSQL 17
    /// backend through 0.1.13, plus the shapes found while closing it (a call in `FROM`, a unit
    /// behind `CASE`, a scalar subquery, `substring` or `trim`, a count from `VALUES` or a CTE).
    #[test]
    fn constant_folding_is_refused_as_a_class() {
        for sql in [
            "SELECT length(format('%200000000s', 'x'))",
            "SELECT length(format('%*s', 200000000, 'x'))",
            "SELECT length(format('%-200000000s', 'x'))",
            "SELECT length(format('%1$200000000s', 'x'))",
            "SELECT format(E'\\x25200000000s', 'x')",
            "SELECT format('%' || '200000000s', 'x')",
            "SELECT format('%*2$s', 'x', 200000000)",
            "SELECT format('%200000000s', name) FROM t",
            "SELECT length(regexp_replace(repeat('x', 5000), 'x', repeat('y', 5000), 'g'))",
            "SELECT length(regexp_replace(repeat('x', 10000), '', repeat('y', 10000), 'g'))",
            "SELECT length(repeat('x', (ARRAY[200000000])[1]))",
            "SELECT length(repeat('x', (SELECT max(g) FROM generate_series(200000000,200000000) g)))",
            "SELECT length(repeat(format('%1000s', 'x'), 200000))",
            "SELECT length(repeat(md5('x'), 7000000))",
            "SELECT length(repeat(version(), 1000000))",
            "SELECT length(repeat(overlay(repeat('x', 5000) placing repeat('y', 5000) from 1), 20000))",
            "SELECT length(concat_ws(repeat('x', 4000000), 'a', 'b', 'c', 'd'))",
            "SELECT to_char(now(), repeat('J', 2000000))",
            "SELECT length(r) FROM repeat('x', 200000000) r",
            "SELECT * FROM LATERAL format('%200000000s', 'x') r",
            "SELECT length(repeat(CASE WHEN true THEN repeat('x', 5000000) END, 40))",
            "SELECT length(repeat((SELECT repeat('x', 5000000)), 40))",
            "SELECT length(repeat(substring(repeat('x', 5000000) from 1), 40))",
            "SELECT length(repeat(trim(repeat('x', 5000000)), 40))",
            "WITH c AS (SELECT 200000000 AS n) SELECT length(repeat('x', (SELECT n FROM c)))",
            "SELECT repeat('x', (SELECT n FROM (VALUES (200000000)) v(n)))",
            "SELECT repeat('1e131071'::numeric::text, 100)",
            "SELECT repeat('x'::char(1000000)::text, 100)",
            "SELECT repeat('x', 8000000), repeat('x', 8000000), repeat('x', 8000000), \
             repeat('x', 8000000), repeat('x', 8000000)",
        ] {
            v(sql).expect_err(sql);
        }
    }

    /// Fail-closed: a call with constant arguments only is sized from a list, and one that is not
    /// on it is refused by name (`jsonb_pretty`, which grows with the square of the nesting depth,
    /// is on the list with that bound).
    #[test]
    fn an_unknown_function_over_constants_is_refused_by_name() {
        for (sql, name) in [
            (
                "SELECT repeat(xml_is_well_formed('x')::text, 40)",
                "xml_is_well_formed",
            ),
            (
                "SELECT jsonb_path_query_array_tz('[1]', '$')",
                "jsonb_path_query_array_tz",
            ),
            ("SELECT my_func(1)", "my_func"),
            ("SELECT public.my_func()", "my_func"),
        ] {
            let e = v(sql).expect_err(sql);
            assert!(
                e.contains(&format!("{name}()")) && e.contains("fail-closed"),
                "{sql} -> {e}"
            );
        }
    }

    /// The size list is PostgreSQL's built-ins, which live in pg_catalog. Any other schema is
    /// somebody else's function of the same name, and an extension's schema cannot be known here.
    #[test]
    fn a_qualified_name_is_not_the_builtin() {
        for (sql, shown) in [
            ("SELECT public.upper('x')", "public.upper()"),
            ("SELECT \"public\".\"md5\"('x')", "public.md5()"),
            ("SELECT ext.format('%s', 'x')", "ext.format()"),
            ("SELECT public.repeat('x', 3)", "public.repeat()"),
            ("SELECT mydb.public.lower('x')", "public.lower()"),
            (
                "SELECT * FROM public.generate_series(1, 3)",
                "public.generate_series()",
            ),
            // extensions: unqualified only, whatever the schema
            ("SELECT public.st_makepoint(1, 2)", "public.st_makepoint()"),
            (
                "SELECT extensions.digest('x', 'sha256')",
                "extensions.digest()",
            ),
            (
                "SELECT pg_catalog.levenshtein('a', 'b')",
                "pg_catalog.levenshtein()",
            ),
        ] {
            let e = v(sql).expect_err(sql);
            assert!(
                e.contains(shown) && e.contains("fail-closed"),
                "{sql} -> {e}"
            );
        }
        for sql in [
            "SELECT pg_catalog.upper('x'), \"pg_catalog\".md5('x')",
            "SELECT pg_catalog.format('%s', 'x'), pg_catalog.repeat('-', 3)",
            "SELECT * FROM pg_catalog.generate_series(1, 3)",
            "SELECT st_makepoint(1, 2), digest('x', 'sha256'), levenshtein('a', 'b')",
            // over a column a qualified call is not folded, whatever it is
            "SELECT public.upper(name), public.st_makepoint(x, y) FROM t",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
        // pg_catalog-qualified is the built-in, sized as before
        assert!(v("SELECT pg_catalog.repeat('x', 200000000)")
            .unwrap_err()
            .contains("folds to"));
    }

    /// The look-alikes over columns stay allowed: a call that reads a column is not folded, and
    /// ordinary constants are on the list.
    #[test]
    fn the_same_shapes_over_columns_are_untouched() {
        for sql in [
            "SELECT format('%s-%s', name, id) FROM t",
            "SELECT format('%-10s|', name) FROM t",
            "SELECT regexp_replace(name, 'a', 'b', 'g') FROM t",
            "SELECT translate(name, 'ab', 'xy') FROM t",
            "SELECT overlay(name placing 'x' from 1) FROM t",
            "SELECT concat_ws(',', name, id) FROM t",
            "SELECT to_char(ts, 'YYYY-MM-DD') FROM t",
            "SELECT repeat(md5(name), 2) FROM t",
            "SELECT arr[1] FROM t",
            "SELECT repeat('-', (SELECT max(id) FROM t))",
            "SELECT my_func(id) FROM t",
            "SELECT jsonb_pretty(data) FROM t",
            "SELECT normalize(name, NFC) FROM t",
            "SELECT ssn(t.*) FROM t",
            "SELECT * FROM t WHERE created_at > now() - interval '7 days'",
            "SELECT format('%s', 'x'), md5('x'), version(), current_setting('TimeZone')",
            "SELECT (ARRAY[1,2,3])[2], (SELECT max(g) FROM generate_series(1, 10) g)",
            "SELECT * FROM generate_series(1, 10) g",
            "SELECT pg_size_pretty(pg_database_size(current_database()))",
            "SELECT to_tsvector('english', 'a b') @@ to_tsquery('a')",
            "SELECT repeat('x', 5000000)",
            "SELECT * FROM unnest(ARRAY[1, 2]) WITH ORDINALITY AS u(x, n)",
            "SELECT * FROM jsonb_to_recordset('[{\"a\":1}]') AS x(a int)",
        ] {
            v(sql).unwrap_or_else(|e| panic!("{sql} should pass, got: {e}"));
        }
    }
}

/// The texts a string-literal expression can stand for: every literal spelling (plain, `E''` with
/// its escapes read, `$$..$$`, `U&''` with its escapes read), under parentheses and casts, and the
/// concatenation of such literals. Both the raw and the decoded text are returned when they differ.
/// Empty when the expression is not built from literals alone.
fn literal_texts(e: &Expr) -> Vec<String> {
    match e {
        Expr::Nested(inner) => literal_texts(inner),
        Expr::Cast { expr, .. } => literal_texts(expr),
        Expr::TypedString(ts) => literal_texts(&Expr::Value(ts.value.clone())),
        // `text('x')`, `varchar('x')`: a cast written as a call
        Expr::Function(f)
            if matches!(
                last_part_name(&f.name).as_deref(),
                Some("text" | "varchar" | "name" | "bpchar")
            ) =>
        {
            match &f.args {
                FunctionArguments::List(l) => match l.args.as_slice() {
                    [FunctionArg::Unnamed(FunctionArgExpr::Expr(a))] => literal_texts(a),
                    _ => vec![],
                },
                _ => vec![],
            }
        }
        Expr::Value(v) => {
            let raw = match &v.value {
                Value::SingleQuotedString(s)
                | Value::TripleSingleQuotedString(s)
                | Value::NationalStringLiteral(s) => vec![s.clone()],
                Value::EscapedStringLiteral(s) => vec![s.clone(), decode_c_escapes(s)],
                Value::UnicodeStringLiteral(s) => vec![s.clone(), decode_unicode_escapes(s)],
                Value::DollarQuotedString(d) => vec![d.value.clone()],
                _ => vec![],
            };
            let mut raw = raw;
            raw.dedup();
            raw
        }
        Expr::BinaryOp { left, op, right }
            if matches!(op, BinaryOperator::StringConcat)
                || matches!(op, BinaryOperator::Custom(c) if pg_operator_name(c) == "||") =>
        {
            let (l, r) = (literal_texts(left), literal_texts(right));
            let mut out = Vec::new();
            for a in &l {
                for b in &r {
                    out.push(format!("{a}{b}"));
                }
            }
            out
        }
        _ => vec![],
    }
}

/// `E'...'` escapes: `\n`-style letters, octal, `\xHH`, `\uXXXX`, `\UXXXXXXXX`, and `\c` = `c`.
fn decode_c_escapes(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    let hex = |from: usize, max: usize| -> (Option<char>, usize) {
        let digits: String = c[from..]
            .iter()
            .take(max)
            .take_while(|d| d.is_ascii_hexdigit())
            .collect();
        let n = digits.len();
        (
            u32::from_str_radix(&digits, 16)
                .ok()
                .and_then(char::from_u32),
            n,
        )
    };
    while i < c.len() {
        if c[i] != '\\' || i + 1 >= c.len() {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let k = c[i + 1];
        let (ch, used) = match k {
            'n' => (Some('\n'), 1),
            't' => (Some('\t'), 1),
            'r' => (Some('\r'), 1),
            'b' => (Some('\u{8}'), 1),
            'f' => (Some('\u{c}'), 1),
            'x' => {
                let (ch, n) = hex(i + 2, 2);
                (ch, 1 + n)
            }
            'u' => {
                let (ch, n) = hex(i + 2, 4);
                (ch, 1 + n)
            }
            'U' => {
                let (ch, n) = hex(i + 2, 8);
                (ch, 1 + n)
            }
            '0'..='7' => {
                let digits: String = c[i + 1..]
                    .iter()
                    .take(3)
                    .take_while(|d| ('0'..='7').contains(d))
                    .collect();
                let n = digits.len();
                (
                    u32::from_str_radix(&digits, 8)
                        .ok()
                        .and_then(char::from_u32),
                    n,
                )
            }
            other => (Some(other), 1),
        };
        if let Some(ch) = ch {
            out.push(ch);
        }
        i += 1 + used;
    }
    out
}

/// `U&'...'` escapes with the default escape character: `\XXXX` and `\+XXXXXX`.
fn decode_unicode_escapes(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut i) = (String::new(), 0);
    while i < c.len() {
        if c[i] == '\\' {
            let (start, len) = if c.get(i + 1) == Some(&'+') {
                (i + 2, 6)
            } else {
                (i + 1, 4)
            };
            let digits: String = c
                .get(start..start + len)
                .map(|d| d.iter().collect())
                .unwrap_or_default();
            if digits.len() == len {
                if let Some(ch) = u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                    i = start + len;
                    continue;
                }
            }
            if c.get(i + 1) == Some(&'\\') {
                out.push('\\');
                i += 2;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// The object-identifier aliases whose input function resolves a name through the catalogue. An
/// exact list: "starts with reg" also caught a user's `region` enum (R8 of the 0.1.12 review).
pub(crate) const REG_TYPES: &[&str] = &[
    "regclass",
    "regtype",
    "regproc",
    "regprocedure",
    "regoper",
    "regoperator",
    "regnamespace",
    "regrole",
    "regconfig",
    "regdictionary",
    "regcollation",
];

/// Built-in PostgreSQL types sqlparser 0.64 parses as `DataType::Custom`, accepted in the
/// `type 'literal'` form. Base types in `pg_catalog` whose input functions only parse text; the
/// reg* types are listed in `REG_TYPES` and keep their own surface rule.
const TYPED_LITERAL_BUILTINS: &[&str] = &[
    "xml",
    "name",
    "bpchar",
    "oid",
    "xid",
    "xid8",
    "cid",
    "tid",
    "inet",
    "cidr",
    "macaddr",
    "macaddr8",
    "money",
    "tsvector",
    "tsquery",
    "jsonpath",
    "pg_lsn",
    "int2vector",
    "oidvector",
    "varbit",
    "int4range",
    "int8range",
    "numrange",
    "daterange",
    "tsrange",
    "tstzrange",
    // N3 of the 0.1.13 re-review: the types sqlparser knows by keyword (`date '..'` was always
    // accepted) reach this check as `Custom` names when written `pg_catalog.date '..'` or
    // `"date" '..'`, and were refused
    "bool",
    "boolean",
    "int2",
    "int4",
    "int8",
    "int",
    "integer",
    "smallint",
    "bigint",
    "float4",
    "float8",
    "real",
    "numeric",
    "decimal",
    "text",
    "varchar",
    "char",
    "character",
    "bytea",
    "date",
    "time",
    "timetz",
    "timestamp",
    "timestamptz",
    "interval",
    "json",
    "jsonb",
    "uuid",
    "bit",
    "point",
    "line",
    "lseg",
    "box",
    "path",
    "polygon",
    "circle",
];

/// The name of the first type in `dt` that the `type 'literal'` form may not use, if any.
fn unlisted_typed_literal_type(dt: &sqlparser::ast::DataType) -> Option<String> {
    use sqlparser::ast::{ArrayElemTypeDef, DataType};
    match dt {
        DataType::Custom(name, _) => {
            let parts: Vec<Option<String>> = name
                .0
                .iter()
                .map(|p| {
                    p.as_ident().map(|i| {
                        if i.quote_style.is_some() {
                            i.value.clone()
                        } else {
                            i.value.to_lowercase()
                        }
                    })
                })
                .collect();
            let ok = |t: &str| TYPED_LITERAL_BUILTINS.contains(&t) || REG_TYPES.contains(&t);
            match parts.as_slice() {
                [Some(t)] if ok(t) => None,
                [Some(s), Some(t)] if s == "pg_catalog" && ok(t) => None,
                _ => Some(name.to_string()),
            }
        }
        DataType::Array(
            ArrayElemTypeDef::AngleBracket(inner)
            | ArrayElemTypeDef::SquareBracket(inner, _)
            | ArrayElemTypeDef::Parenthesis(inner)
            | ArrayElemTypeDef::ParenthesisNotNull(inner)
            | ArrayElemTypeDef::Qualified(inner, _),
        ) => unlisted_typed_literal_type(inner),
        DataType::Collate(inner, _) | DataType::Zerofill(inner) => {
            unlisted_typed_literal_type(inner)
        }
        // Every other variant is a type sqlparser names by keyword, which 0.63 accepted in this form
        // as well; the compound ones (STRUCT, MAP, OBJECT...) are dialect-gated off for PostgreSQL.
        _ => None,
    }
}

/// A reg* type in any spelling: bare or `pg_catalog.`-qualified, quoted, or as the element of an
/// array (`regclass[]`, R7 of the 0.1.12 review: `'{secret.t}'::regclass[]` was the same oracle).
fn is_reg_type(dt: &sqlparser::ast::DataType) -> bool {
    use sqlparser::ast::{ArrayElemTypeDef, DataType};
    match dt {
        DataType::Regclass => true,
        DataType::Array(
            ArrayElemTypeDef::AngleBracket(inner)
            | ArrayElemTypeDef::SquareBracket(inner, _)
            | ArrayElemTypeDef::Parenthesis(inner)
            | ArrayElemTypeDef::ParenthesisNotNull(inner)
            | ArrayElemTypeDef::Qualified(inner, _),
        ) => is_reg_type(inner),
        // `regclass COLLATE x` (sqlparser 0.64; dialect-gated off for PostgreSQL) is still a regclass.
        DataType::Collate(inner, _) => is_reg_type(inner),
        DataType::Custom(name, _) => {
            let parts: Vec<String> = name
                .0
                .iter()
                .map(|p| {
                    p.as_ident()
                        .map(|i| i.value.to_lowercase())
                        .unwrap_or_default()
                })
                .collect();
            match parts.as_slice() {
                [t] => REG_TYPES.contains(&t.as_str()),
                [schema, t] => schema == "pg_catalog" && REG_TYPES.contains(&t.as_str()),
                _ => false,
            }
        }
        _ => false,
    }
}

// --- Operators (P1 of the 0.1.12 review) ---
//
// An operator is a function call written as a symbol: `1 ### 1` runs whatever function the operator
// names, SECURITY DEFINER included, and the surface rule for functions never saw it because there was
// no call in the statement to look at. These helpers list every place a statement makes PostgreSQL
// look an operator up by name, so `cost_guard` can resolve each one against `pg_operator`.

/// The operator name that never exists, used to make PostgreSQL report the operand types of one use.
pub(crate) const PROBE_OPERATOR: &str = "pg_catalog.@@@@@";
const PROBE_PLACEHOLDER: &str = "__mcp_operator_probe__";

/// One use of an operator in a statement.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OperatorSite {
    /// the operator's name, e.g. `=` or `###`
    pub(crate) symbol: String,
    /// the schema written in `OPERATOR(schema.op)`, lowercased; `None` when unqualified
    pub(crate) schema: Option<String>,
    /// the statement with this use replaced by the same operands around [`PROBE_OPERATOR`], whose
    /// "operator does not exist" error names the operand types; `None` when it cannot be built
    pub(crate) probe: Option<String>,
}

fn is_operator_symbol(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| "+-*/<>=~!@#%^&|`?".contains(c))
}

fn probe_op() -> BinaryOperator {
    BinaryOperator::PGCustomBinaryOperator(vec!["pg_catalog".into(), "@@@@@".into()])
}

/// The operator name PostgreSQL's lexer reads from `s`. A multi-character operator ends where `/*`
/// or `--` begins, and cannot end in `+` or `-` unless it also contains one of `~ ! @ # % ^ & | ` ?`.
/// sqlparser lexes a custom operator greedily, so `1 ###/**/ 1` reached here as the operator
/// `###/**/`, which exists nowhere, while PostgreSQL ran `###` (found by the fuzzer in the 0.1.12
/// review round: it walked straight past the operator check).
pub(crate) fn pg_operator_name(s: &str) -> String {
    let end = ["/*", "--"]
        .iter()
        .filter_map(|p| s.find(p))
        .min()
        .unwrap_or(s.len());
    let mut name = &s[..end];
    if !name.contains(['~', '!', '@', '#', '%', '^', '&', '|', '`', '?']) {
        while name.len() > 1 && (name.ends_with('+') || name.ends_with('-')) {
            name = &name[..name.len() - 1];
        }
    }
    name.to_string()
}

fn binary_symbol(op: &BinaryOperator) -> Option<(String, Option<String>)> {
    if let BinaryOperator::Custom(c) = op {
        let name = pg_operator_name(c);
        return is_operator_symbol(&name).then_some((name, None));
    }
    if let BinaryOperator::PGCustomBinaryOperator(parts) = op {
        return Some(match parts.as_slice() {
            [o] => (pg_operator_name(o), None),
            [s, o] => (pg_operator_name(o), Some(s.to_lowercase())),
            // a name we cannot read is judged as qualified with a schema that matches nothing safe
            _ => (parts.join("."), Some(String::new())),
        });
    }
    let s = op.to_string();
    is_operator_symbol(&s).then_some((s, None))
}

fn nested(e: &Expr) -> Box<Expr> {
    Box::new(Expr::Nested(Box::new(e.clone())))
}

/// `(L) OPERATOR(pg_catalog.@@@@@) (R)` as text.
fn binary_probe(l: &Expr, r: &Expr) -> String {
    Expr::Nested(Box::new(Expr::BinaryOp {
        left: nested(l),
        op: probe_op(),
        right: nested(r),
    }))
    .to_string()
}

/// The probe for `x [I]LIKE p` and `x [I]LIKE ANY (array)`: the latter compares with each element.
fn like_probe(expr: &Expr, pattern: &Expr, any: bool) -> String {
    if !any {
        return binary_probe(expr, pattern);
    }
    Expr::Nested(Box::new(Expr::AnyOp {
        left: nested(expr),
        compare_op: probe_op(),
        right: Box::new(pattern.clone()),
        is_some: false,
    }))
    .to_string()
}

/// The operator uses one expression node makes, each with the probe text for that use.
fn expr_operator_uses(expr: &Expr) -> Vec<(String, Option<String>, Option<String>)> {
    use sqlparser::ast::UnaryOperator;
    let eq = |l: &Expr, r: &Expr, sym: &str| (sym.to_string(), None, Some(binary_probe(l, r)));
    match expr {
        Expr::BinaryOp { left, op, right } => match binary_symbol(op) {
            Some((sym, None)) => vec![(sym, None, Some(binary_probe(left, right)))],
            Some((sym, schema)) => vec![(sym, schema, None)],
            None => vec![],
        },
        Expr::AnyOp {
            left,
            compare_op,
            right,
            is_some,
        } => match binary_symbol(compare_op) {
            Some((sym, None)) => {
                let probe = Expr::Nested(Box::new(Expr::AnyOp {
                    left: nested(left),
                    compare_op: probe_op(),
                    right: right.clone(),
                    is_some: *is_some,
                }))
                .to_string();
                vec![(sym, None, Some(probe))]
            }
            Some((sym, schema)) => vec![(sym, schema, None)],
            None => vec![],
        },
        Expr::AllOp {
            left,
            compare_op,
            right,
        } => match binary_symbol(compare_op) {
            Some((sym, None)) => {
                let probe = Expr::Nested(Box::new(Expr::AllOp {
                    left: nested(left),
                    compare_op: probe_op(),
                    right: right.clone(),
                }))
                .to_string();
                vec![(sym, None, Some(probe))]
            }
            Some((sym, schema)) => vec![(sym, schema, None)],
            None => vec![],
        },
        Expr::UnaryOp { op, expr } => {
            let sym = op.to_string();
            if !is_operator_symbol(&sym) {
                return vec![];
            }
            // postfix operators are gone since PostgreSQL 14; no probe, judged by name alone
            let probe = (*op != UnaryOperator::PGPostfixFactorial)
                .then(|| format!("(OPERATOR({PROBE_OPERATOR}) ({expr}))"));
            vec![(sym, None, probe)]
        }
        // The forms that look `=`, `<>`, `<`, `~~` and friends up by name without writing them.
        Expr::In {
            expr,
            target: InTarget::List(list),
            negated,
            ..
        } => list
            .iter()
            .map(|e| eq(expr, e, if *negated { "<>" } else { "=" }))
            .collect(),
        Expr::In {
            expr,
            target: InTarget::Subquery(subquery),
            negated,
            ..
        } => {
            let probe = Expr::Nested(Box::new(Expr::AnyOp {
                left: nested(expr),
                compare_op: probe_op(),
                right: Box::new(Expr::Subquery(subquery.clone())),
                is_some: false,
            }))
            .to_string();
            vec![(
                (if *negated { "<>" } else { "=" }).into(),
                None,
                Some(probe),
            )]
        }
        // Refused by the validator (`refuse_unwritten`) before an operator site matters; listed so
        // that a new `InTarget` stops the build here.
        Expr::In {
            target: InTarget::Unnest(_) | InTarget::Table { .. },
            ..
        } => vec![],
        Expr::Between {
            expr,
            negated,
            low,
            high,
        } => {
            let (lo, hi) = if *negated { ("<", ">") } else { (">=", "<=") };
            vec![eq(expr, low, lo), eq(expr, high, hi)]
        }
        Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) => vec![eq(a, b, "=")],
        Expr::Like {
            negated,
            any,
            expr,
            pattern,
            ..
        } => {
            let sym = if *negated { "!~~" } else { "~~" };
            vec![(sym.into(), None, Some(like_probe(expr, pattern, *any)))]
        }
        Expr::ILike {
            negated,
            any,
            expr,
            pattern,
            ..
        } => {
            let sym = if *negated { "!~~*" } else { "~~*" };
            vec![(sym.into(), None, Some(like_probe(expr, pattern, *any)))]
        }
        Expr::SimilarTo {
            negated,
            expr,
            pattern,
            ..
        } => vec![eq(expr, pattern, if *negated { "!~" } else { "~" })],
        Expr::Case {
            operand: Some(o),
            conditions,
            ..
        } => conditions
            .iter()
            .map(|c| eq(o, &c.condition, "="))
            .collect(),
        Expr::Function(f) if last_part_name(&f.name).as_deref() == Some("nullif") => {
            match &f.args {
                FunctionArguments::List(l) => match l.args.as_slice() {
                    [FunctionArg::Unnamed(FunctionArgExpr::Expr(a)), FunctionArg::Unnamed(FunctionArgExpr::Expr(b))] =>
                    {
                        vec![eq(a, b, "=")]
                    }
                    _ => vec![("=".into(), None, None)],
                },
                _ => vec![("=".into(), None, None)],
            }
        }
        _ => vec![],
    }
}

/// Every place `sql` makes PostgreSQL look an operator up by name, in the order a pre-order walk of
/// the statement meets them, followed by the `ORDER BY ... USING` operators (read from the tokens,
/// because they appear in window and aggregate orderings too). An unparsable statement has none;
/// the validator refuses it anyway.
pub(crate) fn operator_sites(sql: &str) -> Vec<OperatorSite> {
    let Ok(ast) = parse(sql) else {
        return Vec::new();
    };
    let Some(mut stmt) = ast.into_iter().next() else {
        return Vec::new();
    };
    // the probe text is sent to PostgreSQL too, so it gets the same numbers as the canonical text
    // (a number too large for that is refused by `enforce_limit` before anything runs)
    let _ = normalize_numbers(&mut stmt);
    struct Collect {
        uses: Vec<(usize, String, Option<String>, Option<String>)>,
        n: usize,
    }
    impl sqlparser::ast::VisitorMut for Collect {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<()> {
            for (sym, schema, probe) in expr_operator_uses(expr) {
                self.uses.push((self.n, sym, schema, probe));
            }
            self.n += 1;
            ControlFlow::Continue(())
        }
    }
    struct Replace {
        target: usize,
        n: usize,
    }
    impl sqlparser::ast::VisitorMut for Replace {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<()> {
            if self.n == self.target {
                *expr = Expr::Identifier(sqlparser::ast::Ident::new(PROBE_PLACEHOLDER));
                return ControlFlow::Break(());
            }
            self.n += 1;
            ControlFlow::Continue(())
        }
    }
    use sqlparser::ast::VisitMut;
    let mut walk = stmt.clone();
    let mut c = Collect {
        uses: Vec::new(),
        n: 0,
    };
    let _ = VisitMut::visit(&mut walk, &mut c);
    let mut out: Vec<OperatorSite> = c
        .uses
        .into_iter()
        .map(|(ordinal, symbol, schema, probe)| {
            let probe = probe.and_then(|p| {
                let mut copy = stmt.clone();
                let _ = VisitMut::visit(
                    &mut copy,
                    &mut Replace {
                        target: ordinal,
                        n: 0,
                    },
                );
                let text = copy.to_string();
                (text.matches(PROBE_PLACEHOLDER).count() == 1)
                    .then(|| text.replace(PROBE_PLACEHOLDER, &p))
            });
            OperatorSite {
                symbol,
                schema,
                probe,
            }
        })
        .collect();
    out.extend(
        order_by_using_operators(sql)
            .into_iter()
            .map(|(symbol, schema)| OperatorSite {
                symbol,
                schema,
                probe: None,
            }),
    );
    out
}

/// `USING <op>` and `USING OPERATOR(schema.op)` after an ordering expression, read from the tokens.
/// A join's `USING (cols)` is followed by a parenthesis and is not an operator.
pub(crate) fn order_by_using_operators(sql: &str) -> Vec<(String, Option<String>)> {
    let Ok(tokens) = Tokenizer::new(&PostgreSqlDialect {}, sql).tokenize() else {
        return Vec::new();
    };
    let t: Vec<&Token> = tokens
        .iter()
        .filter(|t| !matches!(t, Token::Whitespace(_)))
        .collect();
    let mut out = Vec::new();
    for i in 0..t.len() {
        let Token::Word(w) = t[i] else { continue };
        if !w.value.eq_ignore_ascii_case("using") || w.quote_style.is_some() {
            continue;
        }
        match t.get(i + 1) {
            Some(Token::Word(o)) if o.value.eq_ignore_ascii_case("operator") => {
                // OPERATOR ( [schema .] op )
                let mut inner = Vec::new();
                for tok in t.iter().skip(i + 2) {
                    match tok {
                        Token::LParen => continue,
                        Token::RParen => break,
                        other => inner.push(other.to_string()),
                    }
                }
                let joined = inner.concat();
                match joined.rsplit_once('.') {
                    Some((s, o)) => out.push((
                        pg_operator_name(o),
                        Some(s.trim_matches('"').to_lowercase()),
                    )),
                    None => out.push((pg_operator_name(&joined), None)),
                }
            }
            Some(Token::LParen) | Some(Token::Word(_)) | None => {}
            Some(_) => {
                let mut sym = String::new();
                for tok in t.iter().skip(i + 1) {
                    let s = tok.to_string();
                    if is_operator_symbol(&s) {
                        sym.push_str(&s);
                    } else {
                        break;
                    }
                }
                if !sym.is_empty() {
                    out.push((pg_operator_name(&sym), None));
                }
            }
        }
    }
    out
}

/// What a statement can make PostgreSQL run without naming it (P2 of the 0.1.12 review): the
/// relations it reads (their column types, and a view's own calls), every type it converts a value
/// to (a domain's CHECK, a cast function, a composite's fields), and names called like functions,
/// which may be a type cast written as a call (`dpeek(150)`). Names are returned quoted exactly as
/// PostgreSQL folds them, ready for `to_regclass`/`to_regtype`. `unsure` is set for a `FROM`
/// item whose column types this collector does not read (none that PostgreSQL has, today).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct ImplicitCodeInputs {
    pub(crate) relations: Vec<String>,
    pub(crate) types: Vec<String>,
    pub(crate) unsure: bool,
}

fn quoted_name(name: &ObjectName) -> Option<String> {
    let parts: Option<Vec<String>> = name
        .0
        .iter()
        .map(|p| {
            let id = p.as_ident()?;
            let v = if id.quote_style.is_some() {
                id.value.clone()
            } else {
                id.value.to_lowercase()
            };
            Some(format!("\"{}\"", v.replace('"', "\"\"")))
        })
        .collect();
    parts.map(|p| p.join("."))
}

pub(crate) fn implicit_code_inputs(sql: &str) -> ImplicitCodeInputs {
    let mut out = ImplicitCodeInputs::default();
    let Ok(ast) = parse(sql) else {
        return out;
    };
    struct C<'a>(&'a mut ImplicitCodeInputs);
    /// `TABLE v` reads the relation `v` like `SELECT * FROM v`, but its name is not a table factor,
    /// so a view's own calls were never looked at for `.. UNION TABLE v` (0.1.12 and before) or
    /// `(TABLE v)` (parsed since sqlparser 0.64).
    fn table_bodies(se: &SetExpr, out: &mut Vec<String>) {
        match se {
            SetExpr::Table(t) => {
                let parts: Vec<String> = t
                    .schema_name
                    .iter()
                    .chain(t.table_name.iter())
                    .map(|id| {
                        let v = if id.quote_style.is_some() {
                            id.value.clone()
                        } else {
                            id.value.to_lowercase()
                        };
                        format!("\"{}\"", v.replace('"', "\"\""))
                    })
                    .collect();
                if !parts.is_empty() {
                    out.push(parts.join("."));
                }
            }
            SetExpr::SetOperation { left, right, .. } => {
                table_bodies(left, out);
                table_bodies(right, out);
            }
            // a nested query is visited on its own
            SetExpr::Query(_)
            | SetExpr::Select(_)
            | SetExpr::Values(_)
            | SetExpr::Insert(_)
            | SetExpr::Update(_)
            | SetExpr::Delete(_)
            | SetExpr::Merge(_) => {}
        }
    }
    impl Visitor for C<'_> {
        type Break = ();
        fn pre_visit_query(&mut self, q: &Query) -> ControlFlow<()> {
            table_bodies(&q.body, &mut self.0.relations);
            ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, e: &Expr) -> ControlFlow<()> {
            match e {
                Expr::Cast { data_type, .. } => self.0.types.push(data_type.to_string()),
                Expr::TypedString(ts) => self.0.types.push(ts.data_type.to_string()),
                Expr::Function(f) => {
                    if let Some(n) = quoted_name(&f.name) {
                        self.0.types.push(n);
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_table_factor(&mut self, tf: &TableFactor) -> ControlFlow<()> {
            let alias = match tf {
                TableFactor::Table {
                    name, alias, args, ..
                } => {
                    if args.is_none() {
                        if let Some(n) = quoted_name(name) {
                            self.0.relations.push(n);
                        }
                    } else if let Some(n) = quoted_name(name) {
                        self.0.types.push(n);
                    }
                    alias
                }
                TableFactor::Derived { alias, .. }
                | TableFactor::TableFunction { alias, .. }
                | TableFactor::Function { alias, .. }
                | TableFactor::UNNEST { alias, .. }
                | TableFactor::NestedJoin { alias, .. } => alias,
                TableFactor::XmlTable { columns, alias, .. } => {
                    for c in columns {
                        if let sqlparser::ast::XmlTableColumnOption::NamedInfo { r#type, .. } =
                            &c.option
                        {
                            self.0.types.push(r#type.to_string());
                        }
                    }
                    alias
                }
                TableFactor::JsonTable { columns, alias, .. } => {
                    fn walk(cs: &[sqlparser::ast::JsonTableColumn], out: &mut Vec<String>) {
                        for c in cs {
                            match c {
                                sqlparser::ast::JsonTableColumn::Named(n) => {
                                    out.push(n.r#type.to_string())
                                }
                                sqlparser::ast::JsonTableColumn::Nested(n) => walk(&n.columns, out),
                                sqlparser::ast::JsonTableColumn::ForOrdinality(_) => {}
                            }
                        }
                    }
                    walk(columns, &mut self.0.types);
                    alias
                }
                _ => {
                    self.0.unsure = true;
                    return ControlFlow::Continue(());
                }
            };
            if let Some(a) = alias {
                for c in &a.columns {
                    if let Some(dt) = &c.data_type {
                        self.0.types.push(dt.to_string());
                    }
                }
            }
            ControlFlow::Continue(())
        }
    }
    for st in &ast {
        let _ = st.visit(&mut C(&mut out));
    }
    out.relations.sort();
    out.relations.dedup();
    out.types.sort();
    out.types.dedup();
    out
}

#[cfg(test)]
mod implicit_code_tests {
    use super::*;

    #[test]
    fn casts_relations_and_call_shaped_casts_are_collected() {
        let i = implicit_code_inputs(
            "SELECT 150::dpeek, CAST(x AS public.\"Dom\"[]), dpeek(1), int4 '5' \
             FROM \"VPeek\" v JOIN s.t ON true, jsonb_to_record('{}') AS r(a dpeek)",
        );
        for t in ["dpeek", "public.\"Dom\"[]", "\"dpeek\"", "INT4"] {
            assert!(
                i.types.iter().any(|x| x.eq_ignore_ascii_case(t)),
                "{t} in {:?}",
                i.types
            );
        }
        assert!(
            i.relations.contains(&"\"VPeek\"".to_string()),
            "{:?}",
            i.relations
        );
        assert!(
            i.relations.contains(&"\"s\".\"t\"".to_string()),
            "{:?}",
            i.relations
        );
        assert!(!i.unsure);
        let j = implicit_code_inputs(
            "SELECT * FROM JSON_TABLE('[1]'::jsonb, '$[*]' COLUMNS (a dpeek PATH '$')) jt",
        );
        assert!(!j.unsure && j.types.iter().any(|t| t == "dpeek"), "{j:?}");
        let x = implicit_code_inputs(
            "SELECT * FROM XMLTABLE('/r' PASSING '<r/>' COLUMNS a dpeek PATH 'a') x",
        );
        assert!(!x.unsure && x.types.iter().any(|t| t == "dpeek"), "{x:?}");
        // `TABLE v` is `SELECT * FROM v`: the view is read, so its calls count (0.1.13)
        // (a bare top-level `TABLE v` does not parse in sqlparser 0.63 or 0.64 and is refused)
        for sql in [
            "(TABLE \"VPeek\")",
            "((TABLE \"VPeek\"))",
            "SELECT 1 UNION ALL TABLE \"VPeek\"",
        ] {
            let t = implicit_code_inputs(sql);
            assert!(
                t.relations.contains(&"\"VPeek\"".to_string()),
                "{sql}: {t:?}"
            );
        }
        let q = implicit_code_inputs("(TABLE s.vpeek)");
        assert!(
            q.relations.contains(&"\"s\".\"vpeek\"".to_string()),
            "{q:?}"
        );
    }
}

#[cfg(test)]
mod operator_site_tests {
    use super::*;

    fn syms(sql: &str) -> Vec<(String, Option<String>, bool)> {
        operator_sites(sql)
            .into_iter()
            .map(|s| (s.symbol, s.schema, s.probe.is_some()))
            .collect()
    }

    #[test]
    fn every_way_of_naming_an_operator_is_found() {
        let has = |sql: &str, sym: &str| syms(sql).iter().any(|(s, _, _)| s == sym);
        assert!(has("SELECT 1 ### 1", "###"));
        // a comment glued to a custom operator is not part of its name (sqlparser lexes it in)
        assert!(has("SELECT 1 ###/**/ 1", "###"));
        assert!(has("SELECT 1 ###/*?*/ 1", "###"));
        assert_eq!(pg_operator_name("<<<-"), "<<<");
        assert_eq!(pg_operator_name("@-"), "@-");
        assert_eq!(pg_operator_name("||/*?*/"), "||");
        assert_eq!(pg_operator_name("###--x"), "###");
        assert!(has("SELECT a FROM t WHERE a = 1", "="));
        assert!(has("SELECT a FROM t WHERE a IN (1, 2)", "="));
        assert!(has("SELECT a FROM t WHERE a NOT IN (1, 2)", "<>"));
        assert!(has("SELECT a FROM t WHERE a IN (SELECT b FROM u)", "="));
        assert!(has("SELECT a FROM t WHERE a BETWEEN 1 AND 2", ">="));
        assert!(has("SELECT a FROM t WHERE a BETWEEN 1 AND 2", "<="));
        assert!(has("SELECT a FROM t WHERE a LIKE 'x%'", "~~"));
        assert!(has("SELECT a FROM t WHERE a NOT ILIKE 'x%'", "!~~*"));
        let any = operator_sites("SELECT a FROM t WHERE a ILIKE ANY (ARRAY['a%', 'b%'])");
        assert!(
            any.iter().any(|s| s.symbol == "~~*" && s.probe.as_deref().is_some_and(|p| p.contains("ANY"))),
            "{any:?}"
        );
        assert!(has("SELECT a FROM t WHERE a IS DISTINCT FROM 1", "="));
        assert!(has("SELECT CASE a WHEN 1 THEN 2 END FROM t", "="));
        assert!(has("SELECT nullif(a, 1) FROM t", "="));
        assert!(has("SELECT a FROM t WHERE a = ANY(ARRAY[1])", "="));
        assert!(has("SELECT a FROM t WHERE a < ALL(ARRAY[1])", "<"));
        assert!(has("SELECT -a FROM t", "-"));
        assert!(has("SELECT j ->> 'k' FROM t", "->>"));
        assert!(has("SELECT a FROM t ORDER BY a USING <", "<"));
        let q = syms("SELECT 1 OPERATOR(ext.<<<) 1");
        assert!(
            q.contains(&("<<<".into(), Some("ext".into()), false)),
            "{q:?}"
        );
        let u = operator_sites("SELECT a FROM t ORDER BY a USING OPERATOR(ext.<<<)");
        assert!(
            u.iter()
                .any(|s| s.symbol == "<<<" && s.schema.as_deref() == Some("ext")),
            "{u:?}"
        );
        // a join's USING is not an operator
        assert!(operator_sites("SELECT * FROM a JOIN b USING (id)").is_empty());
        assert!(operator_sites("SELECT 1").is_empty());
    }

    #[test]
    fn the_probe_keeps_the_rest_of_the_statement_and_replaces_one_use() {
        let s = operator_sites("SELECT a + 1 FROM t WHERE a = 2 AND b = 3");
        let probes: Vec<String> = s.iter().filter_map(|x| x.probe.clone()).collect();
        assert_eq!(probes.len(), 3);
        for p in &probes {
            assert_eq!(p.matches(PROBE_OPERATOR).count(), 1, "{p}");
            assert!(p.contains("FROM t"), "{p}");
        }
        assert!(probes
            .iter()
            .any(|p| p.contains("(a) OPERATOR(pg_catalog.@@@@@) (2)")));
    }
}

#[cfg(test)]
mod sqlparser_064_tests {
    use super::*;

    /// sqlparser 0.64 writes a prefix minus before an operator character with a space. 0.63
    /// rendered `SELECT - -1` as `SELECT --1`, which PostgreSQL reads as the start of a comment;
    /// the round-trip gate refused it then, so this was a false refusal, not a bypass.
    #[test]
    fn the_canonical_text_keeps_a_double_minus_apart() {
        for sql in ["SELECT - -1", "SELECT |/ 25, @ -5"] {
            let c = enforce_limit(sql, 1000).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert!(!c.contains("--"), "{sql} -> {c}");
        }
    }

    /// Every spelling of a number PostgreSQL reads, for the folded-constant rule and the canonical
    /// text.
    #[test]
    fn integer_literals_are_read_in_every_postgresql_spelling() {
        for (lit, want) in [
            ("100", Some(100u128)),
            ("1_000_000", Some(1_000_000)),
            ("0x7FFFFFFF", Some(0x7FFF_FFFF)),
            ("0X_1f", Some(31)),
            ("0o17", Some(15)),
            ("0b101", Some(5)),
            ("0xFFFFFFFFFFFFFFFFF", Some(0xF_FFFF_FFFF_FFFF_FFFF)),
            ("0x", None),
            ("1.5", None),
            ("1e3", None),
        ] {
            assert_eq!(pg_integer_literal(lit), want, "{lit}");
        }
        for (lit, want) in [
            ("2e7", Some(2e7)),
            (".2e8", Some(2e7)),
            ("20000000.4", Some(20000000.4)),
            (" 200 ", Some(200.0)),
            ("1_000", Some(1000.0)),
            ("0x10", Some(16.0)),
            ("-5", Some(-5.0)),
            ("abc", None),
            ("", None),
        ] {
            assert_eq!(pg_number_literal(lit), want, "{lit}");
        }
    }

    /// R2 of the 0.1.13 review: a constant count is evaluated through every spelling PostgreSQL
    /// accepts, or refused; a count read from a column is left to run time. Each of the refused
    /// lines built 200 MB on PostgreSQL 17 against the first 0.1.13 build.
    #[test]
    fn a_constant_count_is_evaluated_or_refused() {
        for sql in [
            "SELECT repeat('x', '200000000')",
            "SELECT repeat('x', 2e8::int)",
            "SELECT repeat('x', +200000000)",
            "SELECT repeat('x', int '200000000')",
            "SELECT repeat('x', CAST('200000000' AS int))",
            "SELECT repeat('x', 400000000 / 2)",
            "SELECT repeat('x', 400000000 % 300000000)",
            "SELECT repeat('x', 1 << 28)",
            "SELECT repeat('x', abs(-200000000))",
            "SELECT repeat('x', greatest(200000000, 1))",
            "SELECT repeat('x', (SELECT 200000000))",
            "SELECT repeat(repeat('x', '10000'), '20000')",
            "SELECT lpad('x', '200000000')",
            "SELECT length(repeat('x', 0x0BEBC200))",
            "SELECT array_fill(1, ARRAY[200000000])",
            "SELECT replace(repeat('x', 5000), 'x', repeat('y', 5000))",
            "SELECT repeat(upper(repeat('x', 5000)), 5000)",
            // constant, but nothing here can evaluate it: refused rather than guessed
            "SELECT repeat('x', extract(day from now())::int * 100000000)",
            "SELECT repeat(str := 'x', number := 200000000)",
        ] {
            let e = validate_readonly(sql).expect_err(sql).to_string();
            assert!(
                e.contains("folds to") || e.contains("cannot"),
                "{sql} -> {e}"
            );
        }
        for sql in [
            "SELECT repeat('-', 80)",
            "SELECT repeat('x', '80')",
            "SELECT lpad(first_name, 20, '.') FROM staff",
            "SELECT repeat(first_name, staff_id) FROM staff",
            "SELECT repeat('x', staff_id * 1000000) FROM staff",
            "SELECT repeat('x', (SELECT max(staff_id) FROM staff))",
            "SELECT replace(first_name, 'a', 'b') FROM staff",
            "SELECT lpad(staff_id::text, 8, '0') FROM staff",
        ] {
            assert!(validate_readonly(sql).is_ok(), "{sql}");
        }
    }

    /// R3 of the 0.1.13 review: PostgreSQL 13 to 15 read `0x1F` as `0 AS x1F` and `1_000` as
    /// `1 AS _000`, so the canonical text writes every number in decimal.
    #[test]
    fn the_canonical_text_writes_numbers_in_decimal() {
        let c = enforce_limit(
            "SELECT 0x1F, 0o17, 0b101, 1_000, 1_000.5 FROM t LIMIT 0x10",
            1000,
        )
        .expect("canon");
        assert_eq!(c, "SELECT 31, 15, 5, 1000, 1000.5 FROM t LIMIT 16", "{c}");
        assert!(enforce_limit("SELECT 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 1000).is_err());
        // N1 of the 0.1.13 re-review: the paged form and the uncapped canonical text too
        let p =
            enforce_limit_offset("SELECT g, 0x1F, 1_000 FROM t ORDER BY g", 11, 1).expect("paged");
        assert!(p.contains("31, 1000"), "{p}");
        assert_eq!(version_dependent_number(&p), None, "{p}");
        let c = canonical_text("SELECT id FROM t WHERE id < 0x10").expect("canonical");
        assert_eq!(c, "SELECT id FROM t WHERE id < 16");
        assert_eq!(
            version_dependent_number("SELECT 0x10, 1_000, 10, 1.5e3"),
            Some("0x10".into())
        );
        assert_eq!(version_dependent_number("SELECT 10, 1.5e3, 0.5"), None);
    }

    /// R1 of the 0.1.13 review: sqlparser 0.64 reads any non-reserved name before a string as a
    /// typed literal, which runs the type's input function (a domain's CHECK, a composite's
    /// fields). Only built-in types are accepted in that form.
    #[test]
    fn a_typed_literal_of_a_user_type_is_refused() {
        for sql in [
            "SELECT vpeek '(1)'",
            "SELECT public.vpeek '(1)'",
            "SELECT \"VPeek\" '(1)'",
            "SELECT dpeek '150'",
            "SELECT region 'EU'",
            "SELECT dpeek[] '{150}'",
            "SELECT citext 'a'",
            "SELECT public.hstore 'a=>1'",
            "SELECT \"Date\" '2020-01-01'",
            "SELECT app.date '2020-01-01'",
            "SELECT 1 WHERE cpeek '(150)' IS NULL",
            "SELECT current_setting(E$$data_directory'--%')",
        ] {
            let e = validate_readonly(sql).expect_err(sql).to_string();
            assert!(e.contains("typed literal"), "{sql} -> {e}");
        }
        for sql in [
            "SELECT int4 '5'",
            "SELECT date '2020-01-01'",
            "SELECT timestamptz '2020-01-01 00:00+00'",
            "SELECT inet '10.0.0.1'",
            "SELECT pg_catalog.xid8 '1'",
            "SELECT regconfig 'english'",
            "SELECT xml '<a/>'",
            "SELECT 'EU'::region",
            // N3 of the 0.1.13 re-review: qualified and quoted spellings of built-in types
            "SELECT pg_catalog.date '2020-01-01'",
            "SELECT pg_catalog.int4 '5'",
            "SELECT pg_catalog.text 'x'",
            "SELECT pg_catalog.numeric '1.5'",
            "SELECT pg_catalog.jsonb '{}'",
            "SELECT pg_catalog.timestamptz '2020-01-01 00:00+00'",
            "SELECT \"date\" '2020-01-01'",
            "SELECT CAST('a' AS citext)",
            "SELECT 'a=>1'::hstore",
        ] {
            assert!(validate_readonly(sql).is_ok(), "{sql}");
        }
    }

    /// R4 of the 0.1.13 review: the argument rule of `current_setting` reads named arguments too.
    #[test]
    fn current_setting_is_read_through_named_arguments() {
        for sql in [
            "SELECT current_setting(setting_name := 'data_directory')",
            "SELECT current_setting(setting_name => 'hba_file')",
            "SELECT current_setting(missing_ok => true, setting_name => 'data_directory')",
        ] {
            assert!(validate_readonly(sql).is_err(), "{sql}");
        }
    }

    /// Expression forms of other dialects that sqlparser builds from PostgreSQL-dialect input.
    #[test]
    fn other_dialects_expressions_are_refused_by_name() {
        // (`STRUCT(1)` parses as a call to a function named struct, which PostgreSQL does not have)
        for sql in [
            "SELECT 1 MEMBER OF('[1]')",
            "SELECT a RLIKE 'x' FROM t",
            "SELECT CONVERT('x' USING utf8)",
        ] {
            let e = validate_readonly(sql).expect_err(sql).to_string();
            assert!(e.contains("not PostgreSQL syntax"), "{sql} -> {e}");
        }
    }

    /// The forms sqlparser 0.64 can build and PostgreSQL does not have are refused by name.
    #[test]
    fn syntax_postgresql_does_not_have_is_refused_by_name() {
        let sql = "SELECT 1 WHERE 1 IN UNNEST(ARRAY[1])";
        let e = validate_readonly(sql).expect_err(sql).to_string();
        assert!(e.contains("not PostgreSQL syntax"), "{sql} -> {e}");
    }
}

/// Findings of the independent review of the 0.1.14 validator branch, each verified there against
/// PostgreSQL 17 with a 1 GB memory limit.
#[cfg(test)]
mod review_0114_tests {
    use super::validate_readonly;

    fn refused(sql: &str) {
        assert!(validate_readonly(sql).is_err(), "should be refused: {sql}");
    }

    fn allowed(sql: &str) {
        if let Err(e) = validate_readonly(sql) {
            panic!("{sql} should pass, got: {e}");
        }
    }

    /// Numbers with an exponent inside a composite literal each become a numeric of up to 147 kB
    /// when the literal is read as jsonb or numeric[] (OOM in the cost guard's EXPLAIN VERBOSE).
    #[test]
    fn every_exponent_in_a_literal_counts() {
        let many = |open: &str, close: &str, ty: &str| {
            format!(
                "SELECT length('{open}{}{close}'::{ty}::text)",
                vec!["1e131071"; 80].join(",")
            )
        };
        refused(&many("[", "]", "jsonb"));
        refused(&many("{", "}", "numeric[]"));
        refused(&format!(
            "SELECT '{{{}}}'::numeric[]",
            vec!["1e-16383"; 600].join(",")
        ));
        // a digest is a word, not a number
        allowed("SELECT md5('x') = 'd41d8cd98f00b204e9800998ecf8427e'");
        allowed("SELECT '[1e3, 2.5e-2]'::jsonb, 1e10, '1e5'::numeric");
    }

    /// regexp_match returns every capture group, and each can hold the whole input: 2000 groups
    /// over 400 kB is 800 MB.
    #[test]
    fn regexp_match_is_the_input_times_its_groups() {
        refused(
            "SELECT length(regexp_match(repeat('x',400000), \
             repeat('(',2000)||'.*'||repeat(')',2000))::text)",
        );
        refused("SELECT regexp_matches(repeat('x', 500000), '((((((((((((((((((((.*))))))))))))))))))))')");
        refused("SELECT regexp_match(repeat('x', 400000), upper('(.*)'))");
        allowed("SELECT regexp_match('2024-01-05', '(\\d+)-(\\d+)-(\\d+)')");
        allowed("SELECT regexp_matches('a1b2', '([a-z])(\\d)', 'g')");
        allowed("SELECT regexp_match(name, repeat('(', 2000) || '.*' || repeat(')', 2000)) FROM t");
    }

    /// A bit string is shown as one character per bit, X'..' as four per hex digit, and a bytea
    /// as two per byte.
    #[test]
    fn bit_strings_and_bytea_are_counted_as_shown() {
        refused("SELECT length(B'1'::bit(9000000)::text)");
        refused("SELECT length(repeat(B'1'::bit(4000000)::text, 3))");
        refused("SELECT length(repeat('x', 5000000)::bytea::text)");
        allowed("SELECT B'101'::bit(8), 'abc'::bytea, X'FF'");
    }

    /// Each level of an array or a row shown as text can double the quoting.
    #[test]
    fn nested_arrays_and_rows_double_their_quoting() {
        let nest = |open: &str, close: &str, n: usize| {
            format!("SELECT length({}'\"'{})", open.repeat(n), close.repeat(n))
        };
        refused(&nest("ARRAY[", "]::text", 29));
        refused(&nest("ROW(", ")::text", 29));
        allowed(&nest("ARRAY[", "]::text", 5));
        allowed("SELECT ARRAY[1, 2, 3], ROW(1, 'a'), ARRAY[ARRAY[1, 2], ARRAY[3, 4]]");
    }

    /// PostgreSQL pulls a derived table, a CTE, a VALUES list or a LATERAL subquery up into the
    /// query that reads it and folds the result: a reference to such a column is its definition.
    #[test]
    fn a_column_of_a_derived_table_is_its_definition() {
        for sql in [
            "SELECT length(repeat(v,120)) a, length(repeat(v,120)) b \
             FROM (SELECT repeat('x',8000000) v) s",
            "SELECT length(repeat('x', n)) FROM (SELECT 200000000 AS n) s",
            "WITH c AS (SELECT 200000000 AS n) SELECT length(repeat('x', n)) FROM c",
            "SELECT length(repeat('x', n)) FROM (VALUES (200000000)) v(n)",
            "SELECT length(repeat('x', s.n)) FROM t, LATERAL (SELECT 200000000 n) s",
            "SELECT length(repeat('x', n)) FROM (SELECT 200000000 AS n FROM t) s",
            "SELECT length(repeat('x', s.n)) FROM t CROSS JOIN (SELECT 200000000 AS n) s WHERE false",
            "SELECT 1 FROM (SELECT repeat('x', 8000000) v) s ORDER BY repeat(v, 120)",
            "SELECT repeat(x, 120) FROM (SELECT repeat('x', 8000000)) s(x)",
            "SELECT repeat(column1, 120) FROM (VALUES (repeat('x', 8000000))) v",
            "SELECT repeat(a.v, 120) FROM (SELECT * FROM (SELECT repeat('x', 8000000) v) i) a",
            "SELECT repeat(v, 120) FROM (SELECT repeat('x', 8000000) v UNION ALL SELECT 'y') s",
            "WITH a AS (SELECT repeat('x', 8000000) v), b AS (SELECT v FROM a) \
             SELECT repeat(v, 120) FROM b",
            "WITH RECURSIVE r(n) AS (SELECT 200000000 UNION ALL SELECT n FROM r WHERE false) \
             SELECT repeat('x', n) FROM r",
            "SELECT repeat(r, 120) FROM repeat('x', 8000000) r",
            "SELECT repeat('x', (SELECT n FROM (SELECT 200000000 AS n) s))",
            "SELECT repeat('x', CASE WHEN true THEN n END) FROM (SELECT 200000000 AS n) s",
            // ambiguous with a stored table: the constant definition is taken
            "SELECT lpad('x', n) FROM t, (SELECT 200000000 AS n) s",
        ] {
            refused(sql);
        }
        for sql in [
            "SELECT repeat(name, n) FROM (SELECT first_name AS name, 3 AS n FROM t) s",
            "SELECT repeat('*', n) FROM (VALUES (3), (5)) v(n)",
            "WITH c AS (SELECT 10 AS n) SELECT repeat('-', (SELECT n FROM c))",
            "WITH c AS (SELECT 10 AS n) SELECT repeat('-', n) FROM c",
            "SELECT g, repeat('*', g) FROM generate_series(1, 5) g",
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) \
             SELECT repeat('*', n) FROM r",
            "SELECT x.id, repeat('-', x.depth) FROM (SELECT id, 2 AS depth FROM t) x",
            "SELECT repeat(name, 2) FROM t s1, LATERAL (SELECT s1.name AS name) l",
            "SELECT s.total FROM t JOIN (SELECT id, count(*) AS total FROM t GROUP BY 1) s USING (id)",
        ] {
            allowed(sql);
        }
    }

    /// CTE constness follows references in either order, in time linear in the statement.
    #[test]
    fn cte_constness_follows_references_in_any_order() {
        allowed(
            "WITH RECURSIVE a AS (SELECT n FROM b), b AS (SELECT id AS n FROM t) \
             SELECT repeat('x', (SELECT max(n) FROM a))",
        );
        refused(
            "WITH RECURSIVE a AS (SELECT n FROM b), b AS (SELECT g AS n FROM \
             generate_series(200000000, 200000000) g) SELECT repeat('x', (SELECT max(n) FROM a))",
        );
        let n = 2900;
        let chain = (0..n)
            .rev()
            .map(|i| {
                if i == 0 {
                    "c0 AS (SELECT id AS n FROM t)".to_string()
                } else {
                    format!("c{i} AS (SELECT n FROM c{})", i - 1)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("WITH RECURSIVE {chain} SELECT n FROM c{}", n - 1);
        let t = std::time::Instant::now();
        allowed(&sql);
        assert!(t.elapsed().as_secs_f64() < 2.0, "{:?}", t.elapsed());
    }

    /// Literal-only calls 0.1.13 allowed, now sized with an honest bound instead of refused.
    #[test]
    fn literal_calls_with_a_known_bound_are_sized_not_refused() {
        for sql in [
            "SELECT jsonb_pretty('{\"a\": {\"b\": 1}}'::jsonb)",
            "SELECT jsonb_path_query_array('{\"a\":[1,2,3]}'::jsonb, '$.a[*] ? (@ > 1)')",
            "SELECT normalize('zażółć', NFC), normalize('x'), normalize('ﷺ', NFKD)",
            "SELECT casefold('Straße')",
            "SELECT ST_Buffer(ST_MakePoint(0,0), 10)",
            "SELECT ST_Buffer(ST_MakePoint(0,0), 10, 'quad_segs=16')",
            "SELECT '{\"a\":{\"b\":{\"c\":1}}}'::jsonb -> 'a' -> 'b' ->> 'c'",
            "SELECT '{\"a\":{\"b\":1}}'::jsonb #> '{a,b}'",
        ] {
            allowed(sql);
        }
        // the same calls past their bound
        let deep = format!("{}1{}", "[".repeat(2000), "]".repeat(2000));
        refused(&format!("SELECT jsonb_pretty('{deep}'::jsonb)"));
        refused(&format!(
            "SELECT jsonb_path_query_array('{deep}'::jsonb, '$.**')"
        ));
        refused("SELECT normalize(repeat('x', 1000000), NFKD)");
        refused("SELECT casefold(repeat('x', 3000000))");
        refused("SELECT ST_Buffer(ST_MakePoint(0,0), 10, 1000000)");
        refused("SELECT ST_Buffer(ST_MakePoint(0,0), 10, upper('quad_segs=8'))");
        refused("SELECT jsonb_pretty(jsonb_build_array(repeat('x', 3000)))");
    }

    /// An array or record literal unescapes backslashes and quotes, so `{1\e131071}` is a number.
    #[test]
    fn an_escaped_exponent_still_counts() {
        for one in ["1\\e131071", "\\1e131071", "1e\\131071", "\"1e131071\""] {
            refused(&format!(
                "SELECT length('{{{}}}'::numeric[]::text)",
                vec![one; 80].join(",")
            ));
        }
        refused(&format!(
            "SELECT length(E'{{{}}}'::numeric[]::text)",
            vec!["1\\\\e131071"; 80].join(",")
        ));
        refused(&format!(
            "SELECT length(U&'{{{}}}'::numeric[]::text)",
            vec!["1\\0065131071"; 80].join(",")
        ));
        allowed("SELECT '{\"a\\\\b\", \"c\"}'::text[], '{\"k\": \"v\\\\n\"}'::jsonb");
    }

    /// Text built by the planner can hold numbers a literal scan never sees.
    #[test]
    fn numbers_in_built_text_count_when_read_as_numbers() {
        refused("SELECT length(('{' || repeat('1e131071,', 6000) || '1}')::numeric[]::text)");
        refused("SELECT length(('[' || repeat('1e131071,', 6000) || '1]')::jsonb::text)");
        allowed("SELECT ('1' || 'e5')::numeric, (2 + 3)::numeric, ('{' || '1,2' || '}')::int[]");
        allowed("SELECT ('{\"a\":' || 1 || '}')::jsonb");
    }

    /// A name an inner scope with a stored table does not prove to be its own keeps the search
    /// going outward, and `(s).n` is `s.n`.
    #[test]
    fn a_name_not_proven_inner_is_searched_outward() {
        for sql in [
            "SELECT (SELECT length(repeat(v,120)) FROM t LIMIT 1) a, \
             (SELECT length(repeat(v,120)) FROM t LIMIT 1) b FROM (SELECT repeat('x',8000000) v) s",
            "SELECT (SELECT length(repeat('x', n)) FROM t LIMIT 1) FROM (SELECT 200000000 n) s",
            "SELECT (SELECT length(repeat('x', s.n)) FROM t LIMIT 1) FROM (SELECT 200000000 n) s",
            "SELECT length(repeat('x', (s).n)) FROM (SELECT 200000000 n) s",
            "SELECT length(repeat('x', m)) FROM (SELECT 200000000 AS n) s, \
             LATERAL (SELECT n AS m FROM t LIMIT 1) l",
        ] {
            refused(sql);
        }
        allowed("SELECT (SELECT max(id) FROM t) FROM (SELECT 1 AS n) s");
        allowed("SELECT (SELECT repeat(name, 2) FROM t LIMIT 1) FROM (SELECT 'x' AS v) s");
    }

    /// ST_Buffer: (4 x quad_segs + 1) points of 16 bytes per input vertex, twice as text.
    #[test]
    fn st_buffer_counts_every_vertex() {
        let pts = (0..5000)
            .map(|i| format!("{} {}", i % 100, i / 100))
            .collect::<Vec<_>>()
            .join(",");
        refused(&format!(
            "SELECT length(ST_AsText(ST_Buffer(ST_GeomFromText('MULTIPOINT({pts})'), 1, 'quad_segs=64')))"
        ));
        allowed("SELECT ST_Buffer(ST_MakePoint(0,0), 10)");
        allowed("SELECT ST_Buffer(ST_MakePoint(0,0), 10, 'quad_segs=16')");
    }

    // END review_0114_tests
}
