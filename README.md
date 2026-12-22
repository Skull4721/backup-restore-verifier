# Backup Restore Verifier

A backup job can finish successfully and still leave a database that won’t restore. This Python tool checks a PostgreSQL dump and a file archive by restoring them to temporary locations. It records what passed, which step failed and how long recovery took.

![Restore checks for a sample database and file share](docs/status-report.png)

## What gets checked

PostgreSQL exports a single snapshot for the dump and table counts. Writes that happen later don’t change the expected counts. The verifier loads the dump into a scratch database, counts every user table and runs the configured read-only checks. In the example database, one check looks for invoices with no matching order.

The file backup records each relative path, size and SHA-256 hash as it writes the archive. A verification run checks the complete file list and compares a random sample of extracted files. An actual file restore checks every file before moving the folder into place.

## Recovery and retention

The encrypted artifacts live in a local directory or an S3-compatible store. A signed manifest marks a completed set. It contains file names, row counts and source metadata in plain text. Access to the backup store and reports matters even when the files themselves are encrypted.

The [status report](docs/failed-verification.png) distinguishes a failed restore from a missing test. It compares backup age and measured restore time with configurable recovery targets. The timing covers retrieval, decryption and restoration. Application cutover and service recovery take additional time.

The [retention policy](brv/retention.py) keeps daily, weekly, monthly and yearly copies plus the newest verified backup. Unsigned verification history leaves a backup pending. A separate restore operation can replace an existing database with a checked staging database while retaining the previous database under a new name.
