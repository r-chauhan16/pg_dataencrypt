# pg_dataencrypt

**Dynamic Column-Level Data Masking for PostgreSQL 18**

A PostgreSQL shared-library extension that intercepts every outgoing query result
and replaces sensitive column values with masked text — transparently, per role,
without changing the schema or the application.

---

## How it works

`pg_dataencrypt` hooks into the PostgreSQL **ExecutorRun** pipeline using a
`DestReceiver` wrapper. Every tuple the executor is about to send to the client
passes through `mask_slot()`, which consults a rules table (`pg_anon_rules`) and
rewrites column values in-memory before they are serialised over the wire.

The data on disk is **never changed**. Two users running the same `SELECT`
statement see different results based on their PostgreSQL role membership.

```
Executor → ExecutorRun hook → MaskingDestReceiver
                                      │
                               mask_slot() per row
                                      │
                          SPI → pg_anon_rules lookup
                                      │
                           tts_values[i] rewritten
                                      │
                               real DestRemote (wire)
```

---

## Files

| File | Purpose |
|---|---|
| `pg_dataencrypt.c` | Full C source — hook, DestReceiver wrapper, SPI masking logic |
| `pg_dataencrypt.control` | Extension metadata (name, version, library path) |
| `pg_dataencrypt--1.0.sql` | SQL run by `CREATE EXTENSION` — creates `pg_anon_rules` table |
| `Makefile` | PGXS build rules |

---

## Requirements

- PostgreSQL 18 (uses PG 18 `ExecutorRun` hook signature — no `execute_once` parameter)
- `pg_config` on `PATH`
- macOS: Xcode Command Line Tools; Linux: `build-essential`, `postgresql-server-dev-18`

---

## Build & Install

```bash
# 1. Compile
make

# 2. Install into PostgreSQL's extension directories
sudo make install
```

---

## Setup

### Step 1 — Register in `postgresql.conf`

```
shared_preload_libraries = 'pg_dataencrypt'
```

> **Important:** `CREATE EXTENSION` alone does NOT activate the hook.
> The library must be loaded at server start via `shared_preload_libraries`.

### Step 2 — Restart PostgreSQL

```bash
# macOS Homebrew
brew services restart postgresql@18

# Linux systemd
sudo systemctl restart postgresql
```

Check the server log — you should see:
```
LOG:  pg_dataencrypt: loaded — ExecutorRun hook installed
```

### Step 3 — Create the extension in your database

```sql
CREATE EXTENSION pg_dataencrypt;
```

This creates the `pg_anon_rules` table and the `pg_dataencrypt_version()` function.

---

## Defining masking rules

```sql
-- Allow-list: ONLY hr_manager sees real email; everyone else sees masked
INSERT INTO pg_anon_rules (schema_name, table_name, column_name, who_can_see)
VALUES ('public', 'employees', 'email', ARRAY['hr_manager']);

-- Deny-list: intern_user always sees masked salary_notes
INSERT INTO pg_anon_rules (schema_name, table_name, column_name, who_cannot_see)
VALUES ('public', 'employees', 'salary_notes', ARRAY['intern_user']);
```

### Rule logic

| Column set | `who_can_see` populated | `who_cannot_see` populated |
|---|---|---|
| User in list | **Not masked** | **Masked** |
| User NOT in list | **Masked** | **Not masked** |

Role membership is checked using `is_member_of_role()`, which follows
`GRANT role TO user` inheritance chains but does **not** grant a free pass
to superusers (unlike `has_privs_of_role()`).

---

## Verifying masking

```sql
-- Enable log output in psql session
SET client_min_messages = log;

-- Run a query — you will see masking decisions in the output
SELECT * FROM employees;
```

Example log output:
```
LOG:  pg_dataencrypt: col public.employees.salary_notes — who_cannot_see check: in_deny_list=true → mask=YES
LOG:  pg_dataencrypt: MASKING column public.employees.salary_notes for user_oid=16384
```

---

## Masking format

Currently TEXT columns only. Interior characters are replaced with `*`:

```
"john@example.com"  →  "j**************m"
"Base salary: confidential"  →  "B***********************l"
```

Values of 2 characters or fewer become `**`.

---

## Debug logging

| `client_min_messages` level | What you see |
|---|---|
| `log` | Every masking YES/NO decision, SPI errors |
| `debug1` | Every column evaluated, every role check, every SPI call |

```sql
SET client_min_messages = debug1;   -- verbose trace in psql
SET client_min_messages = log;      -- decisions only
```

---

## Known limitations

- Only `TEXT` columns are masked (`VARCHAR`, `INT`, `DATE` etc. are skipped with a LOG warning)
- No per-row SPI caching — one SPI call per (row × masked column); add a hash-table cache for production load
- Superusers are subject to masking rules (by design — `is_member_of_role` is used, not `has_privs_of_role`)
- `SELECT FOR UPDATE` on a masked column raises an error (intentional security safeguard)
- Physical backups (`pg_basebackup`) contain plaintext — combine with `pg_tde` for at-rest encryption

---

## Uninstall

```sql
DROP EXTENSION pg_dataencrypt;
```

Remove `pg_dataencrypt` from `shared_preload_libraries` and restart the server.

---

## License

MIT
