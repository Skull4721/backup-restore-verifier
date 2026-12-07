# backup-restore-verifier

[![CI](https://github.com/Skull4721/backup-restore-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/backup-restore-verifier/actions/workflows/ci.yml)

> A backup you haven't restored is just a hope.

`brv` backs up a small business's PostgreSQL database and file share, encrypts everything,
and then **proves** each backup can be restored: it restores the newest backup into a
throwaway database, checks row counts, runs sanity queries, compares files by hash, and
records how long the restore took. If anything is off you get an alert and a non-zero exit
code.

![Status report](docs/status-report.png)

## The problem

Small offices usually do have "backups": a nightly `pg_dump` to a USB disk, or a sync to a
cloud bucket. What they rarely have is evidence those backups work. Common ways they fail
without anyone noticing:

* the dump job broke weeks ago (password changed, disk full, `pg_dump` version mismatch)
* the file was copied but corrupted on the way, or bit-rotted on the disk
* the dump is fine but can't be restored (missing extension, wrong client version)
* nobody knows how long a restore takes, so "we'll restore from backup" has no time frame
* the only good copy was deleted by a retention script

`brv` turns "we have backups" into a pass/fail record you can show a manager or an auditor.

## Features

* **Backup**: `pg_dump` custom format plus a `tar.gz` of a folder. The row counts in the
  manifest come from the **same snapshot** as the dump (`pg_export_snapshot` + `pg_dump
  --snapshot`), so they match exactly even while people keep working.
* **Encryption**: AES-256-GCM, streamed in 1 MiB chunks (constant memory). Every chunk is
  authenticated; reordering, truncation and trailing data are detected. A key ID in the
  header makes **key rotation** work: new backups use the active key, old ones still
  decrypt with theirs.
* **Signed manifest**: SHA-256 and size of every artifact (encrypted and plaintext),
  per-file hashes, per-table row counts, tool versions (`pg_dump`, server, Python), and
  timings. Signed with an HMAC derived from the encryption key, so editing a checksum in
  the manifest is detected too.
* **Storage backends** behind one interface: local folder (NAS, USB disk) and any
  S3-compatible service. Uploads are atomic, and the manifest is written last, so a crashed
  backup is never mistaken for a complete one.
* **Restore verification** (`brv verify --latest`):
  checksums -> decrypt -> `pg_restore` into a uniquely named scratch database -> row counts ->
  sanity SQL (read-only) -> file archive contents -> random sample of files by SHA-256 ->
  RPO/RTO targets -> scratch database dropped, **always**, even after a failure.
* **GFS retention** (keep N daily / weekly / monthly / yearly) as a pure function with
  human-readable reasons. It never deletes the newest good backup and never deletes a
  backup whose verification hasn't completed.
* **Alerts**: webhook (Slack / Teams / Mattermost-compatible JSON) and email (SMTP with
  STARTTLS), plus documented exit codes for cron and Task Scheduler.
* **Safe restore**: `brv restore --to <db>` asks you to type the database name, restores into
  a staging database first, and only then swaps it in. An existing database is renamed
  aside, never dropped.
* **Status report**: a single self-contained HTML page of recent backups, restore tests and
  what retention will do next.

## Architecture

```mermaid
flowchart LR
    subgraph Source
        PG[(PostgreSQL)]
        FS[/File share/]
    end

    subgraph brv
        B[backup.py<br/>snapshot + pg_dump<br/>tar.gz + per-file SHA-256]
        C[crypto.py<br/>AES-256-GCM chunks<br/>key ID header]
        M[manifest.py<br/>checksums, row counts,<br/>timings, HMAC]
        V[verify.py<br/>restore + checks]
        R[retention.py<br/>pure GFS planner]
        N[notify.py<br/>webhook / email]
        H[report.py<br/>HTML status]
    end

    subgraph Storage["Storage (interface)"]
        L[(Local folder)]
        S[(S3-compatible)]
    end

    PG --> B
    FS --> B
    B --> C --> Storage
    B --> M --> Storage
    Storage --> V
    V -->|scratch DB, dropped after| PG
    V -->|verification record| Storage
    V -->|on failure| N
    Storage --> R
    Storage --> H
```

Layout inside any storage backend:

```text
backups/20261206T013000Z/database.dump.enc
backups/20261206T013000Z/files.tar.gz.enc
backups/20261206T013000Z/manifest.json      <- written last = backup is complete
verifications/20261206T013000Z/20261206T013012Z.json
```

| Module | Responsibility | I/O? |
| --- | --- | --- |
| `brv/retention.py` | GFS keep/delete decisions with reasons | pure |
| `brv/crypto.py` | streaming AES-GCM format, key parsing, manifest HMAC | streams only |
| `brv/manifest.py` | manifest model, signing, backup IDs | pure |
| `brv/verify.py` | verification runner + pure comparison helpers | yes |
| `brv/backup.py`, `brv/restore.py` | orchestration | yes |
| `brv/pg.py` | `pg_dump`/`pg_restore`, scratch databases, row counts | yes |
| `brv/storage/` | `Storage` interface, `LocalStorage`, `S3Storage` | yes |
| `brv/catalog.py` | what is in the store; verification history | yes |
| `brv/cli.py` | Typer commands, exit codes, alerts | yes |

## Backup basics, in plain words

### The 3-2-1 rule

Keep **3** copies of your data (the live one plus two backups), on **2** different kinds
of storage (say, a NAS and a cloud bucket), with **1** copy off-site. A fire, a ransomware
infection or a stolen server should never take out every copy at once.

`brv` helps with this: point one scheduled job at a local folder and a second at an S3
bucket (or sync the local folder off-site). Because every artifact is encrypted before it
leaves the machine, the off-site provider never sees your data. Add a bucket with
**object lock / versioning** turned on and ransomware on the office network can't delete
the off-site copy either.

### RPO and RTO

* **RPO (Recovery Point Objective)**: how much work you can afford to lose. With nightly
  backups, a crash at 5 pm loses everything since last night: about 16 hours. `brv` records
  the backup's age at each verification and fails the check when it is older than
  `rpo_target_hours`.
* **RTO (Recovery Time Objective)**: how long you can afford to be down while restoring.
  Most people guess. `brv` measures it on every restore test (download + decrypt +
  `pg_restore` + file extraction) and fails when it exceeds `rto_target_minutes`. That
  number is what you tell the owner when they ask "how long until we're back?"

## Quick start (demo in under 5 minutes)

You need Python 3.12+ and PostgreSQL 16 (server and client tools). The demo password below
is for local testing only.

**1. Create a database user for the demo** (as the PostgreSQL superuser):

```bash
psql -h localhost -U postgres -c "CREATE ROLE backup_restore_verifier LOGIN CREATEDB PASSWORD 'local-dev-only'"
psql -h localhost -U postgres -c "CREATE DATABASE backup_restore_verifier OWNER backup_restore_verifier"
```

`CREATEDB` is needed because verification creates (and drops) scratch databases.

**2. Install**

Mac / Linux:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
cp brv.example.yaml brv.yaml
brv keygen > keys.txt                 # your encryption key; keep a copy somewhere safe
export BRV_KEYS="$(cat keys.txt)" BRV_PG_PASSWORD=local-dev-only
```

Windows (PowerShell):

```powershell
py -3.12 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -e .
Copy-Item brv.example.yaml brv.yaml
brv keygen | Out-File -Encoding ascii keys.txt
$env:BRV_KEYS = Get-Content keys.txt; $env:BRV_PG_PASSWORD = "local-dev-only"
```

For scheduled runs, put the same variables in a `.env` file (see `.env.example`); the
nightly scripts load it. On Windows, set `postgres.bin_dir` in `brv.yaml` to
`C:/Program Files/PostgreSQL/16/bin`. On macOS with Homebrew it is
`/opt/homebrew/opt/postgresql@16/bin`.

**3. Run it**

```bash
brv demo-seed                 # ~22k rows in 5 tables + 60 files in ./demo-data/share
brv backup --verify           # back up, then prove the backup restores
brv list
brv prune --dry-run
brv report --out brv-status.html   # open it in a browser
```

**4. Break it on purpose**

Flip one byte in the stored database artifact and verify again:

```bash
python -c "import glob; p=sorted(glob.glob('backup-store/backups/*/database.dump.enc'))[-1]; d=bytearray(open(p,'rb').read()); d[len(d)//2]^=1; open(p,'wb').write(d)"
brv verify --latest; echo "exit code: $?"      # FAILED, exit code 1
```

![A failed restore test, with each check listed](docs/failed-verification.png)

## Configuration

Settings live in `brv.yaml` ([annotated example](brv.example.yaml)). Secrets never do:
the file names the environment variable that holds each one (`password_env:
BRV_PG_PASSWORD`), so the config can be shared or committed.

| Secret | Variable |
| --- | --- |
| Encryption keys (`id:base64key`, comma separated) | `BRV_KEYS` (or `encryption.key_file`) |
| Key ID for new backups (default: first key) | `BRV_ACTIVE_KEY_ID` |
| Database password | `BRV_PG_PASSWORD` |
| Webhook URL | `BRV_WEBHOOK_URL` |
| SMTP password | `BRV_SMTP_PASSWORD` |
| S3 credentials | standard `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / profile / instance role |

**Sanity checks** are SQL queries that return one value, run read-only against the restored
copy:

```yaml
verification:
  sanity_checks:
    - name: every invoice has an order
      sql: SELECT count(*) FROM shop.invoices i LEFT JOIN shop.orders o ON o.id = i.order_id WHERE o.id IS NULL
      expect_equals: 0
    - name: customers exist
      sql: SELECT count(*) FROM shop.customers
      expect_min: 1
```

**Key rotation**: run `brv keygen --key-id k202701`, put the new entry **first** in
`BRV_KEYS` (or set `BRV_ACTIVE_KEY_ID=k202701`) and keep the old entries. New backups use
the new key; old backups keep decrypting with theirs. Remove an old key only after every
backup that uses it has been pruned (`brv list` + the manifests show which key each uses).

### PostgreSQL version requirement

`pg_dump` must be the **same major version as the server or newer**, and `pg_restore`
must be able to read that dump. `brv` checks this before every backup and fails with a
clear message (for example "pg_dump 15 cannot dump a PostgreSQL 16.4 server; install
postgresql-client-16") instead of producing a bad backup. Point `postgres.bin_dir` at the
matching client tools. CI uses a `postgres:16` service container and installs
`postgresql-client-16` if the runner lacks it.

## CLI

| Command | What it does |
| --- | --- |
| `brv backup [--verify] [--skip-files] [--skip-database]` | create a backup set |
| `brv verify --latest` / `--id <backup>` | restore test, saves a verification record |
| `brv list [--json]` | backups with status and measured restore time |
| `brv prune --dry-run` / `--yes` | apply GFS retention (asks unless `--yes`) |
| `brv restore --to <db> [--id] [--files-to DIR] [--overwrite] [--yes]` | real restore, with confirmation |
| `brv report --out status.html` | HTML status page |
| `brv keygen [--key-id ID]` | new 256-bit key |
| `brv demo-seed` | generated demo data |

Exit codes: `0` ok, `1` verification failed, `2` configuration/usage error, `3` backup
failed, `4` restore failed, `5` prune failed.

Scheduling with cron, systemd timers and Windows Task Scheduler:
[docs/scheduling.md](docs/scheduling.md).

## Restore runbook

For the day it matters. Print it and keep it with the encryption key.

1. **Stop writes.** Put the application in maintenance mode or stop its service, so
   nobody writes to a database you are about to replace.
2. **Pick the backup.** `brv list` shows each backup and whether its last restore test
   passed. Prefer the newest `passed` one. `brv verify --id <backup>` re-tests a specific
   backup if you have doubts (it doesn't touch the live database).
3. **Restore next to production first** (safest):
   `brv restore --id <backup> --to shop_restored`
   Check it: row counts in `brv verify` output, a few known records, the application
   pointed at `shop_restored` in a test window.
4. **Swap it in.**
   `brv restore --id <backup> --to <live_db_name> --overwrite`
   You'll be asked to type the database name. The restore goes into a staging database;
   only when it succeeds is the current database renamed to
   `<live_db_name>_pre_restore_<timestamp>` and the staging copy renamed into place.
5. **Restore files** into an empty folder, then move what you need back:
   `brv restore --id <backup> --files-to D:\restore\2026-12-06`
6. **Restart the application** and check it.
7. **Clean up later.** Drop `<live_db_name>_pre_restore_<timestamp>` once you're sure you
   don't need anything from it. Write down what happened and how long the restore took,
   and compare it with the RTO the restore tests predicted.

If the key is lost, the backups cannot be decrypted. That is the point of encryption, and
why step zero is storing the key outside the backup storage.

## Testing

```bash
pip install -r requirements-dev.txt -e .
ruff check . && ruff format --check .
pytest --cov
```

The suite (174 tests, 97% line coverage on the last local run) runs against a **real
PostgreSQL server**. It creates a demo database per test, backs it up, restores it,
verifies it, and then breaks things on purpose:

* a flipped byte in a stored artifact -> checksum check fails, restore is skipped
* artifact **and** manifest checksum edited -> manifest signature fails
* artifact edited and manifest re-signed with the key -> AES-GCM authentication fails
* a dump that decrypts fine but `pg_restore` rejects -> restore fails, scratch DB is still dropped
* row count mismatch, failing / broken / write-attempting sanity queries, RPO/RTO targets
* key rotation; a missing old key; rows deleted after the backup (snapshot consistency)
* restore into a new database, `--overwrite` renaming the old one aside, refusal on corrupt input
* the S3 backend end to end with `moto`
* every CLI command, including the confirmation guard and the exit codes

Plus pure tests for encryption (every single byte flip of a sample file, truncation,
reordering, trailing data), retention (ISO weeks across New Year, leap day, gaps, failed and
pending backups, zero policies), configuration, storage contract tests run against both
backends, files (symlinks, excludes, path traversal in archives), alerts and the report.

Connection settings for the database tests come from `BRV_TEST_PG_HOST`, `_PORT`, `_USER`,
`_PASSWORD` and `BRV_TEST_PG_BIN`; see `tests/conftest.py`. Without a reachable server the
database tests are skipped locally; CI sets `BRV_REQUIRE_PG=1` so they fail instead.

## Measured timings

Measured on the development machine (2 CPUs, PostgreSQL 16.15 on the same host, local
folder storage) with `brv demo-seed --customers 20000 --orders 200000 --files 300`:
870,200 rows in 5 tables (80 MB database on disk) and 300 files (12 MB).

| | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| Backup total (manifest `total_seconds`) | 2.27 s | 0.96 s | 0.85 s |
| of which `pg_dump` | 1.78 s | 0.71 s | 0.61 s |
| of which file archive | 0.34 s | 0.20 s | 0.19 s |
| Restore test: `pg_restore` into scratch DB | 1.71 s | 1.29 s | 0.96 s |
| RTO estimate (download + decrypt + restore + extract) | 1.78 s | 1.34 s | 1.03 s |

Stored sizes: database dump 4.75 MB, file archive 10.9 MB (both encrypted; encryption adds
about 120-240 bytes per artifact). The first run was slower because the data was not yet in
the OS cache. These numbers describe this demo only; a real database will take longer, which
is exactly why `brv` measures it on your own data every night.

The full test suite took 11-30 s locally (other jobs were sharing the CPUs).

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.12+ |
| CLI | Typer |
| Database | PostgreSQL (psycopg 3, pg_dump / pg_restore) |
| Storage | Local disk and S3 (boto3) |
| Encryption | AES-GCM authenticated encryption (cryptography) |
| Config | YAML (PyYAML) |
| Quality | pytest, moto (S3 mocks), Ruff |
| CI | GitHub Actions with a real PostgreSQL service |

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Lint**: Ruff lint; Ruff format check
- **Test**: Tests (real PostgreSQL, moto S3); CLI smoke test (demo data, backup, restore test, report)

## Design decisions and trade-offs

* **Verify the backup the way you'd use it.** Checksums only prove the bytes didn't change.
  A real `pg_restore` into a scratch database proves the dump is usable, and timing it gives
  a real RTO instead of a guess.
* **Snapshot-consistent row counts.** Counting rows in a separate query would race with
  live writes and give false alarms. Exporting a snapshot and passing it to `pg_dump
  --snapshot` makes the counts exact.
* **Custom chunked AES-GCM format instead of encrypting in one call.** One-shot AES-GCM
  needs the whole file in memory. The chunked format keeps memory flat, and putting the
  chunk counter and a "final" flag in the nonce blocks reordering and truncation.
* **Manifest written last, deleted first.** That one ordering rule makes "complete" a
  property of storage itself, with no locks or database. It works the same on a folder
  and on S3.
* **Retention is a pure function.** The rules that decide what gets deleted are the
  riskiest code in a backup tool, so they take plain data in, return decisions with
  reasons, and are tested with fixed dates. `prune --dry-run` prints those reasons.
* **Restore swaps instead of dropping.** Restoring into a staging database and renaming
  costs disk space for a while, but a failed restore can no longer destroy the current
  data.
* **Failures don't stop verification.** Each step records pass/fail and later steps are
  marked "skipped" with the reason, so one record shows everything that's wrong.
* **Plain `pg_dump`, not WAL archiving.** Logical dumps are simple, portable across
  versions, and enough for a small business with a nightly RPO. They don't give
  point-in-time recovery (see limitations).

## Limitations

* RPO is as good as the schedule: nightly backups mean up to a day of lost work. For
  minutes-level RPO you need WAL archiving / point-in-time recovery (e.g. pgBackRest),
  which this tool does not do.
* Exact `count(*)` row counts are slow on very large tables (hundreds of millions of rows).
* Every backup is a full backup; there is no deduplication or incremental mode, so storage
  grows with database size times the number of kept backups.
* The verification restore needs enough free disk space on the PostgreSQL server for a
  second copy of the database, and a role with `CREATEDB`.
* Roles, passwords and other cluster-wide objects are not backed up (`pg_dumpall
  --globals-only` would cover them), and restores use `--no-owner --no-privileges`.
* Symlinks and special files in the file share are skipped (and reported), not archived.
  File permissions/ACLs (for example Windows NTFS ACLs) are not preserved.
* No locking between concurrent `brv` runs against the same storage; schedule one job.
* The file sample is random, so one restore test checks `sample_files` files, not all of
  them. Over many nights the samples cover more of the share.
* The S3 backend is tested with `moto`, not against a real cloud account.
* The Windows Task Scheduler script (`scripts/nightly.ps1`) was written carefully but not
  run during development (no Windows machine available).

## Ideas for later

* `pg_dumpall --globals-only` as a third artifact
* parallel `pg_restore -j` for faster restore tests on big databases
* an "off-site copy" command that copies verified backups from local storage to S3
* S3 Object Lock retention settings applied at upload time
* Prometheus metrics (last success time, RTO, sizes) for existing monitoring
* a small web view of the status report with history charts

## License

MIT
