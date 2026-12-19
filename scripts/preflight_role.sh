#!/bin/sh
# Pre-flight check of the server's database role (readiness A5). A thin wrapper around
# scripts/preflight_role.sql that turns the protocol into an exit status.
#
#   scripts/preflight_role.sh <role> [psql connection arguments...]
#
#   MCP_REDACT_COLUMNS=ssn,email MCP_ALLOW_SCHEMAS=app \
#     scripts/preflight_role.sh mcp_reader "postgres://admin@db.internal/sales" | tee preflight.txt
#
# Connect as a superuser or a monitoring role, to the database (and host) the server will use.
# The lists come from the same variables the server reads, so the check is of the configuration you
# are about to start: MCP_REDACT_COLUMNS, MCP_ALLOW_TABLES, MCP_ALLOW_SCHEMAS. PSQL overrides the
# client command (word-split on purpose), e.g. PSQL="docker exec -i pg psql -U postgres".
#
# Exit status: 0 no FAIL (MANUAL and WARN items still need recording), 1 at least one FAIL,
# 2 usage, 3 the check did not run to the end.
set -u

[ $# -ge 1 ] || { sed -n '5,7p' "$0" >&2; exit 2; }
role=$1
shift
here=$(dirname "$0")
sql="$here/preflight_role.sql"
[ -r "$sql" ] || { echo "cannot read $sql" >&2; exit 2; }

out=$(${PSQL:-psql} -X -v role="$role" \
        -v redact="${MCP_REDACT_COLUMNS:-}" \
        -v tables="${MCP_ALLOW_TABLES:-}" \
        -v schemas="${MCP_ALLOW_SCHEMAS:-}" \
        -f - "$@" < "$sql")
rc=$?
printf '%s\n' "$out"

if [ $rc -ne 0 ] || ! printf '%s\n' "$out" | grep -q '^Summary: '; then
  echo "preflight: psql did not complete the check (exit $rc)" >&2
  exit 3
fi
if printf '%s\n' "$out" | grep -q '^FAIL '; then
  exit 1
fi
exit 0
