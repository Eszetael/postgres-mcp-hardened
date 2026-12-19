# Rollback and incident procedure

Two things you hope not to need: going back to a previous version, and acting when something is
wrong. Written against release 0.1.15. Fields in angle brackets (`<contact>`, `<hours>`) are for the
owner of the deployment to fill in before go-live; the deployment record has a place for each.

See also [`RUNBOOK.md`](RUNBOOK.md) (deploying), [`MONITORING.md`](MONITORING.md) (what raises an
alarm) and [`DEPLOYMENT_RECORD_TEMPLATE.md`](DEPLOYMENT_RECORD_TEMPLATE.md).

## Part 1 - Rolling back to a previous version

### 1.1 Decide whether to roll back

Rolling back swaps one set of known problems for another. Look at what the older version lacks
before you do it (all from `CHANGELOG.md`):

| Going back to | What you give up |
|---|---|
| 0.1.14 or older | The 0.1.15 fix for redaction through views, materialized views and generated columns ([GHSA-cc72-8pjp-7c27](https://github.com/Eszetael/postgres-mcp-hardened/security/advisories/GHSA-cc72-8pjp-7c27)). `MCP_REDACT_REQUIRE_REVOKE=1` can say "verified" and be wrong on those versions. Also the 0.1.15 change that a connection's lifetime no longer cuts a request in progress. |
| 0.1.13 or older | Fail-closed audit log (the log can fail silently with results still served), the periodic posture re-check, the bounded wait on a database that stops answering, and the 0.1.14 model for constant-folding memory use. |
| 0.1.11 or older | Fixes for [GHSA-cxv3-jw58-9gr9](https://github.com/Eszetael/postgres-mcp-hardened/security/advisories/GHSA-cxv3-jw58-9gr9); the changelog says upgrade, and to rotate the database password if audit logs from those versions went to a log collector. |

If the reason for rolling back is a false refusal or a behaviour change, the cheaper fix is often a
setting (`MCP_ALLOW_FUNCTIONS`, `MCP_TRUSTED_EXTENSIONS`), not an older binary. If the reason is that
you suspect an exposure, this is an incident: go to Part 2 first and roll back second.

Also check the configuration the older version will see. A name that is near a real setting but
spelt differently stops start-up (README, "A misspelt setting is fatal"), so remove variables the
older version does not define before starting it, and read the "Behaviour changes" of every release
between the two in `CHANGELOG.md`. In particular, `MCP_REDACT_REQUIRE_REVOKE=1` requires
`MCP_POSTURE_RECHECK_SECS` above 0 from 0.1.15.

### 1.2 Verifying what you install

Do this for the version you roll back to, as for any install. Replace `<X.Y.Z>` with the version and
`<target>` with the platform (for example `x86_64-unknown-linux-gnu`).

**Binary from the release page** (Linux and macOS archives are `.tar.gz`, Windows `.zip`):

```sh
V=<X.Y.Z>; T=<target>; F=postgres-mcp-hardened-$T.tar.gz
B=https://github.com/Eszetael/postgres-mcp-hardened/releases/download/v$V
curl -fLO $B/$F; curl -fLO $B/$F.sha256; curl -fLO $B/$F.bundle

# 1. checksum
sha256sum -c $F.sha256            # macOS: shasum -a 256 -c $F.sha256

# 2. signature, with the identity pinned (the signature alone only says "somebody signed this")
cosign verify-blob $F --bundle $F.bundle \
  --certificate-identity-regexp '^https://github.com/Eszetael/postgres-mcp-hardened/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 3. unpack, and record the hash of the binary itself
tar -xzf $F
sha256sum postgres-mcp-hardened   # this is the "binary sha256" in the deployment record
./postgres-mcp-hardened --version # expect: postgres-mcp-hardened <X.Y.Z>
```

Older cosign without `--bundle` uses `--signature $F.sig --certificate $F.pem` (published alongside
the bundle). SLSA provenance, `gh attestation verify <file> --repo Eszetael/postgres-mcp-hardened`,
exists only when the release was built in a public repository (the workflow says so itself when it
is not); a failure there on a private-repository release is not evidence of tampering.

**npm.** The package is a launcher; the version of the package is the version of the binary it
downloads from the release of the same number, and it checks the download against a SHA-256 stored
inside the package. Pin the version in the client configuration:

```json
{ "command": "npx", "args": ["-y", "postgres-mcp-hardened@<X.Y.Z>", "--stdio"] }
```

npm's own tools can additionally check the registry signature and the provenance that
`npm publish --provenance` recorded (`npm audit signatures` after an install into a project). The
launcher downloads and caches the binary on first run; confirm what actually runs with
`npx -y postgres-mcp-hardened@<X.Y.Z> --version`.

**Container.** Tags are `<X.Y.Z>`, `<X.Y>` and `latest`. Pull the exact version, and record the digest:

```sh
docker pull ghcr.io/eszetael/postgres-mcp-hardened:<X.Y.Z>
docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/eszetael/postgres-mcp-hardened:<X.Y.Z>
```

Run by digest (`ghcr.io/eszetael/postgres-mcp-hardened@sha256:<digest>`) so that the thing you tested
is the thing that runs, whatever happens to the tag. Images from 0.1.16 on are signed by digest; verify before
running one:

```bash
cosign verify ghcr.io/eszetael/postgres-mcp-hardened@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/Eszetael/postgres-mcp-hardened/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Images of 0.1.15 and older are not signed. Rolling back to one of those, the digest you pulled is a
record, not a proof; prefer the signed release binary.
The binary inside the image is built by the image's own `cargo build --locked --release`, so its hash
does not equal the release archive's.

### 1.3 The rollback, step by step

Time limit for deciding and acting: `<hours>` (fill in).

1. **Say so.** Tell `<contact>` (the customer's incident contact) that a rollback is starting, to
   which version, and why. Write the time in the deployment record.
2. **Take the server out of rotation.** HTTP: remove the proxy route or the firewall rule, or stop the
   service. stdio: ask the user to close the MCP client. Stop a process you started by hand with
   `kill <pid>` (use the pid you started; do not match by name).
3. **Preserve the audit log before anything else changes.** Copy the log and its `.hwm` sidecar
   together to a place the service cannot write to, make the copies read-only, and verify (Part 2,
   section 2.4). Note the last hash.
4. **Install the previous version** and verify it as in 1.2. Keep the current binary or image
   beside it, unchanged, so you can go forward again.
5. **Reconcile the configuration** as in 1.1.
6. **Start it and check what it says.**
   - Process start-up: `MCP HTTP listening on http://<addr>` for HTTP, and for a non-loopback
     address `Role <name>: read-only as far as the database is concerned (<n> tables examined).`
   - `curl -fsS http://<addr>/health` then `/ready`; `/ready` must say `ready`, not 503.
   - `--version` of what is running matches the target.
   - Call `security_posture` and compare the grade with the deployment record.
   - Run one known read-only query that the customer uses, and one that must be refused (`DROP TABLE`
     comes back as `-32602 non-read-only statement: Drop` per the README).
7. **Audit chain continuity.** The new process resumes the same chain: its `startup` record names the
   version, so the rollback is visible in the log. Verify the whole log again afterwards. Verify
   with the newest binary you have: the verifier works on the file and is independent of the
   version that is serving. If an old log fails under a different version's verifier, check with the
   version that wrote it before concluding that anything was tampered with; cross-version log
   verification has not been exercised in this branch.
8. **Return to service**, tell `<contact>`, and record the new version and the binary sha256 or image
   digest in the deployment record.
9. **Write down why**, and what has to be true before moving forward again.

Rolling forward is the same procedure.

## Part 2 - Incident procedure

### 2.1 What counts as an incident

Any of these, whatever the apparent cause:

- `/ready` answers 503 and the cause is not a planned database or log-volume event, in particular
  after `POSTURE CHANGED` (the role gained a privilege) or `POSTURE UNVERIFIED`;
- `--verify-audit` prints `TAMPERED:`, or start-up prints an `AUDIT:` line about a shortened, missing or
  unreadable log;
- audit records from a caller, token or address nobody can account for;
- a bearer token, an OAuth key, the audit HMAC key or the database password has left the people who
  should hold it;
- a statement that writes or reads what it should not came back as allowed (a bypass);
- the database role has been found with more privileges than the deployment record says;
- the memory limit on the database host was hit, or the database restarted without a known reason.

### 2.2 Who, and how fast

Fill this in before go-live. A blank in this table is a deployment that is not ready.

| Role | Name and contact | Within |
|---|---|---|
| Incident owner on our side | `<contact>` | acknowledge within `<hours>` |
| Customer incident contact | `<contact>` | informed within `<hours>` of detection |
| Customer DBA (can run the SQL in 2.3) | `<contact>` | reachable within `<hours>` |
| Customer security / data protection contact | `<contact>` | informed within `<hours>` if data may have been exposed |
| Who may order a rollback or a shutdown | `<contact>` | decision within `<hours>` |

Times to agree and write down: time to contain (access revoked) `<hours>`; time to first written
report `<hours>`; time to final report `<hours>`; whether a regulatory notification period applies
and who decides `<contact>`.

Contain first, then investigate. Containing is cheap and reversible; an investigation that runs while
the access is open is not.

A suspected **bypass of the read-only guard** (something that writes, or reads what it should not,
came back allowed) is also a vulnerability report: send it privately, as `SECURITY.md` describes,
to the address given there with `[SECURITY]` in the subject, and do not open a public issue. The
project aims to acknowledge within 72 hours. Include the version, the statement, and the sha256 of
the binary you ran.

### 2.3 Revoke access

In order of speed and certainty. Do the first that applies, then the others you need. Items 1 and 2
work whether or not the server is behaving.

**1. At the database (the control that does not depend on this server).** As an administrator:

```sql
-- stop new logins by the server's role
ALTER ROLE mcp_reader NOLOGIN;

-- end sessions that are already open (needs superuser or membership of pg_signal_backend)
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE usename = 'mcp_reader' AND pid <> pg_backend_pid();

-- and, where the role must stay unusable even if somebody sets LOGIN again
REVOKE CONNECT ON DATABASE <database> FROM mcp_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA <schema> FROM mcp_reader;   -- per schema in use
```

`NOLOGIN` does not close existing sessions; `pg_terminate_backend` does. With the role locked out,
the server answers requests with database errors and, within one posture interval, refuses data
requests (`/ready` 503). That is the expected shape of a contained incident. Undo with
`ALTER ROLE mcp_reader LOGIN;` and the grants you removed, after the review.

**2. At the network.** Remove the proxy route or the firewall rule that lets clients reach the server.

**3. Rotate the HTTP credential.**

- Shared token (`MCP_BEARER_TOKEN`): the server reads the value from its environment, so rotating
  means changing it in the secret store or unit and **restarting** the process. The old token stops
  working at the restart. Generate the new one with `openssl rand -hex 32`, give it only to clients
  that are meant to have it, and rotate `MCP_METRICS_TOKEN` too if it could have been seen with it.
  The audit log names the credential on each request as `bearer:<8 hex>`, a fingerprint, so you can
  list what the old token did: its fingerprint is the first 8 hex characters of an HMAC-SHA256 the
  server computes (`authz.rs`); read it from the `caller` of a request you know used the old token,
  then filter on it.
- OAuth: revoke at the identity provider. If the signing key is suspect, replace `JWT_PUBKEY_PEM`
  and restart; tokens signed with the old key stop validating. Records name the caller by the token's
  `sub` claim.
- stdio: there is no token. Remove the client's configuration entry (it holds the connection string),
  and rotate the database password (next item).

**4. Rotate the database password.** `ALTER ROLE mcp_reader PASSWORD '<new>';`, update the
secret behind `MCP_PASSWORD_FILE` or `DATABASE_URL`, restart the server. Do this whenever the
connection string may have been seen. The changelog also asks for it where audit logs from 0.1.11 or
older went to a log collector.

**5. Stop the server.** The service manager's stop, or `kill <pid>` for the pid you know. The chain
does not depend on a graceful shutdown: the server re-reads the last entry from the file at start. An unclean stop can still make start-up report a log/sidecar disagreement (2.4, step 5).

**6. Rotate the audit HMAC key** only if the key itself is suspect: set the new key in
`MCP_AUDIT_HMAC_KEY` or `MCP_AUDIT_HMAC_KEY_FILE`, list the previous key in `MCP_AUDIT_HMAC_KEYS_OLD`
so the log still verifies end to end, and restart. If the old key was exposed, a log written before
the rotation can have been rewritten by someone holding it; the off-host anchor (2.4) is what settles
that.

### 2.4 Preserve and verify the audit log

Do this before restarting anything that writes to the log, and before any rollback.

1. **Copy, do not move.** Copy `MCP_AUDIT_LOG` and `<log>.hwm` together to storage the service cannot
   write, preserving timestamps, and make the copies read-only. Also copy the process's stderr or
   journal for the period: every record is mirrored there as an `AUDIT {...}` line, and the posture,
   audit and connection warnings live only there. Also collect the PostgreSQL server log, and take
   a snapshot of `pg_stat_activity` and `pg_roles` for the role, for what the database saw.
2. **Hash the copies**: `sha256sum` on each, written into the incident record.
3. **Verify the chain.** With the key, if one is configured (the verifier reads the same
   `MCP_AUDIT_HMAC_KEY`, `MCP_AUDIT_HMAC_KEY_FILE` and `MCP_AUDIT_HMAC_KEYS_OLD` settings):

   ```sh
   postgres-mcp-hardened --verify-audit /evidence/audit.log
   # OK [HMAC-SHA256] 4031 entries, last seq 4031
   #   last hash: <64 hex>
   #   STORE this hash off-host - without an external anchor, truncating the tail ...

   postgres-mcp-hardened --verify-audit /evidence/audit.log --expect-last <hash stored off-host>
   ```

   Exit status is 0 on `OK` and 1 on `TAMPERED: <reason>`. The second form needs the last hash you
   stored off the host earlier (the verification job in `MONITORING.md` stores one); without it a
   truncated tail is invisible.
4. **Read the result as `SECURITY.md` defines it.**

   | Result | Meaning |
   |---|---|
   | `TAMPERED: line N: hash mismatch` | entry N was modified |
   | broken link or gap in `seq` | an entry was removed from the middle |
   | log does not start at entry 1 | head cut off (or the log was started anew; see the archive step in the runbook) |
   | unsigned entry after signed ones, or nothing signed with a key given | the signatures were stripped from a recomputed tail |
   | `tail truncated or rewritten` with `--expect-last` | entries after the anchor are gone |
   | `OK` without `--expect-last` | the file is internally consistent, which does not exclude a cut tail |

   Without `MCP_AUDIT_HMAC_KEY`, anyone who can write the file can delete entries and recompute a
   valid chain, so an `OK` proves less. Say so in the report.
5. **Check the sidecar story.** At start-up the server compares the log with `<log>.hwm` and prints
   `AUDIT: ...` for entries missing from the end, a rewritten last entry, or a log that has gone away.
   An unclean shutdown looks the same, so it is a question, not a verdict.

### 2.5 Establish what was done

Records are JSON lines: `seq`, `ts` (Unix seconds), `tool`, `decision`, `sql_fp`, `caller`, and the
chain fields. The log holds a **fingerprint** of each statement, never its text, so what a statement
said has to come from the client's side or the PostgreSQL log. `decision` values you will meet:
`allowed`, `denied_validation`, `denied_cost`, `denied_surface`, `denied_auth`, `denied_rate`,
`denied_origin`, `denied_busy`, `error`, `timeout`, `completed_after_timeout`, `startup`, `posture`,
`posture_changed`, `posture_restored`, `posture_unverified`, `posture_verified`, `audit_resumed`.

- Everything one caller did in a window: filter on `caller` and `ts`.
- What was returned: `allowed` on the `query` tool (and the schema tools) by that caller.
  `completed_after_timeout` means the database finished work whose answer was never sent.
- Under what settings: the `startup` record names the version, the transport and every setting in
  force, with passwords stripped and secrets reduced to fingerprints, plus `config_fp`.
- When the role changed: `posture_changed` carries what was gained.

### 2.6 Recover and close

1. Remove the cause (revoke the grant the re-check found, fix the exposure, replace the credential).
2. Re-run the checks in `RUNBOOK.md`: role checks, `scripts/preflight_role.sql` once available (see
   A5 in the runbook), start-up lines, `/ready`, `security_posture`.
3. Restore access in the reverse order of 2.3, narrowest first, and watch `MONITORING.md` closely
   for the next `<hours>`.
4. Write the incident record: timeline from the audit log, what was exposed or not, what was
   changed, who was told and when, and what will stop it happening again. Attach the hashes from 2.4.
5. If a control of this project was bypassed, make sure it has been reported (2.2). Accepted
   reports become permanent tests in `tests/adversarial/corpus/`, credited.
