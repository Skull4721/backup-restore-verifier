"""Command line interface: ``brv backup | verify | list | prune | restore | report``.

Exit codes (for cron, Task Scheduler and monitoring):
    0  success
    1  verification failed
    2  configuration or usage error
    3  backup failed
    4  restore failed
    5  prune failed
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from . import __version__
from .backup import BackupError, run_backup
from .catalog import Catalog, VerificationRecord
from .config import Config, ConfigError, find_config_path, load_config, load_keyring, pg_password
from .crypto import CryptoError, Keyring, generate_key
from .files import FilesError
from .manifest import ManifestError
from .notify import Alert, build_notifiers, dispatch
from .pg import PgError, PgTools
from .report import human_bytes, render_report
from .restore import RestoreError, restore_backup
from .retention import deletions, plan_retention
from .storage import Storage, StorageError, open_storage
from .verify import VerificationError, format_duration, run_verification

EXIT_VERIFY_FAILED = 1
EXIT_CONFIG = 2
EXIT_BACKUP_FAILED = 3
EXIT_RESTORE_FAILED = 4
EXIT_PRUNE_FAILED = 5

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Encrypted PostgreSQL + file backups that prove they can be restored.",
)


@dataclass
class State:
    config_path: str | None = None


state = State()


def _now() -> datetime:
    return datetime.now(UTC)


@app.callback()
def main(
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Path to brv.yaml (or set BRV_CONFIG).")
    ] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show progress logs.")] = False,
) -> None:
    state.config_path = config
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _fail(message: str, code: int) -> typer.Exit:
    typer.secho(f"error: {message}", fg=typer.colors.RED, err=True)
    return typer.Exit(code)


@dataclass
class Env:
    cfg: Config
    storage: Storage
    keyring: Keyring
    pg: PgTools


def _env() -> Env:
    try:
        cfg = load_config(find_config_path(state.config_path))
        keyring = load_keyring(cfg)
        storage = open_storage(cfg)
    except (ConfigError, StorageError) as exc:
        raise _fail(str(exc), EXIT_CONFIG) from exc
    return Env(cfg, storage, keyring, PgTools(cfg.postgres, pg_password(cfg)))


def _alert(env: Env, alert: Alert) -> None:
    if alert.ok and not env.cfg.notifications.on_success:
        return
    try:
        notifiers = build_notifiers(env.cfg)
    except ValueError as exc:
        typer.secho(f"warning: notifications misconfigured: {exc}", fg="yellow", err=True)
        return
    for error in dispatch(alert, notifiers, on_success=env.cfg.notifications.on_success):
        typer.secho(f"warning: {error}", fg="yellow", err=True)


def _print_verification(record: VerificationRecord) -> None:
    for check in record.checks:
        mark = typer.style("PASS", fg="green") if check.passed else typer.style("FAIL", fg="red")
        timing = f" ({check.seconds:.2f}s)" if check.seconds else ""
        typer.echo(f"  {mark}  {check.name}{timing}  {check.detail}")
    verdict = (
        typer.style("PASSED", fg="green", bold=True)
        if record.passed
        else typer.style("FAILED", fg="red", bold=True)
    )
    typer.echo(
        f"Verification of {record.backup_id}: {verdict}  "
        f"RTO estimate {format_duration(record.rto_seconds)}, "
        f"RPO (backup age) {format_duration(record.rpo_seconds)}"
    )


def _verify_and_report(env: Env, backup_id: str | None) -> VerificationRecord:
    try:
        record = run_verification(env.cfg, env.storage, env.keyring, env.pg, backup_id)
    except (VerificationError, StorageError) as exc:
        _alert(env, Alert("verification_failed", "Backup verification could not run", str(exc)))
        raise _fail(str(exc), EXIT_VERIFY_FAILED) from exc
    _print_verification(record)
    failed = record.failed_checks
    _alert(
        env,
        Alert(
            event="verification_passed" if record.passed else "verification_failed",
            title=f"Restore test {'passed' if record.passed else 'FAILED'} for {record.backup_id}",
            summary=(
                f"{len(record.checks) - len(failed)}/{len(record.checks)} checks passed; "
                f"RTO estimate {format_duration(record.rto_seconds)}, "
                f"backup age {format_duration(record.rpo_seconds)}."
            ),
            ok=record.passed,
            details={c.name: c.detail for c in failed},
        ),
    )
    return record


@app.command()
def backup(
    skip_files: Annotated[bool, typer.Option(help="Back up only the database.")] = False,
    skip_database: Annotated[bool, typer.Option(help="Back up only the files.")] = False,
    verify: Annotated[bool, typer.Option(help="Run a restore test right after.")] = False,
) -> None:
    """Dump the database and archive the files, encrypted, with a signed manifest."""
    env = _env()
    try:
        result = run_backup(
            env.cfg,
            env.storage,
            env.keyring,
            env.pg,
            include_database=not skip_database,
            include_files=not skip_files,
        )
    except (BackupError, PgError, ConfigError, CryptoError) as exc:
        _alert(env, Alert("backup_failed", "Backup FAILED", str(exc)))
        raise _fail(str(exc), EXIT_BACKUP_FAILED) from exc
    m = result.manifest
    for warning in result.warnings:
        typer.secho(f"warning: {warning}", fg="yellow", err=True)
    typer.echo(
        f"Backup {m.backup_id} complete: {len(m.row_counts)} tables, "
        f"{sum(m.row_counts.values()):,} rows, {len(m.files)} files, "
        f"{human_bytes(m.total_size)} stored in {m.timings.get('total_seconds', 0):.2f}s "
        f"(key {m.key_id}) -> {env.storage.describe()}"
    )
    if verify:
        record = _verify_and_report(env, m.backup_id)
        if not record.passed:
            raise typer.Exit(EXIT_VERIFY_FAILED)


@app.command()
def verify(
    latest: Annotated[bool, typer.Option("--latest", help="Verify the newest backup.")] = False,
    backup_id: Annotated[str | None, typer.Option("--id", help="Verify this backup.")] = None,
) -> None:
    """Restore a backup into a scratch database and prove it matches the manifest."""
    if latest == (backup_id is not None):
        raise _fail("pass exactly one of --latest or --id", EXIT_CONFIG)
    env = _env()
    record = _verify_and_report(env, backup_id)
    if not record.passed:
        raise typer.Exit(EXIT_VERIFY_FAILED)


@app.command("list")
def list_backups(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List backups with their verification status."""
    env = _env()
    backups = Catalog(env.storage, env.keyring).list_backups()
    if as_json:
        rows = [
            {
                "backup_id": b.backup_id,
                "created_at": b.created_at.isoformat(),
                "complete": b.complete,
                "state": b.state.value if b.complete else "incomplete",
                "size": b.manifest.total_size if b.manifest else None,
                "rto_seconds": b.last_verification.rto_seconds if b.last_verification else None,
                "error": b.manifest_error,
            }
            for b in backups
        ]
        typer.echo(json.dumps(rows, indent=2))
        return
    if not backups:
        typer.echo(f"No backups in {env.storage.describe()}")
        return
    typer.echo(f"{'BACKUP':<22}{'CREATED (UTC)':<19}{'SIZE':>10}  {'STATUS':<13}{'RTO':>9}")
    for b in backups:
        status = b.state.value if b.complete else "incomplete"
        size = human_bytes(b.manifest.total_size) if b.manifest else "-"
        rto = format_duration(b.last_verification.rto_seconds) if b.last_verification else "-"
        typer.echo(
            f"{b.backup_id:<22}{b.created_at:%Y-%m-%d %H:%M}  {size:>10}  {status:<13}{rto:>9}"
        )


@app.command()
def prune(
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the plan only.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Apply the GFS retention policy (keeps unverified and the newest good backup)."""
    env = _env()
    catalog = Catalog(env.storage, env.keyring)
    backups = catalog.list_backups()
    if any(b.manifest_error for b in backups):
        raise _fail("retention suspended: inaccessible or invalid manifest", EXIT_PRUNE_FAILED)
    decisions = plan_retention([b.to_record() for b in backups], env.cfg.retention, _now())
    for d in decisions:
        action = typer.style("keep  ", fg="green") if d.keep else typer.style("DELETE", fg="red")
        typer.echo(f"{action} {d.backup_id:<22} {', '.join(d.reasons)}")
    doomed = deletions(decisions)
    if not doomed:
        typer.echo("Nothing to delete.")
        return
    if dry_run:
        typer.echo(f"Dry run: {len(doomed)} backup(s) would be deleted.")
        return
    if not yes:
        typer.confirm(f"Delete {len(doomed)} backup(s)?", abort=True)
    try:
        for backup_id in doomed:
            catalog.delete_backup(backup_id)
    except StorageError as exc:
        raise _fail(str(exc), EXIT_PRUNE_FAILED) from exc
    typer.echo(f"Deleted {len(doomed)} backup(s).")


@app.command()
def restore(
    to: Annotated[str | None, typer.Option("--to", help="Target database name.")] = None,
    backup_id: Annotated[str | None, typer.Option("--id", help="Backup to restore.")] = None,
    files_to: Annotated[
        Path | None, typer.Option("--files-to", help="Empty folder to restore files into.")
    ] = None,
    overwrite: Annotated[
        bool, typer.Option(help="Restore over an existing database (old one is renamed aside).")
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the confirmation prompt.")] = False,
) -> None:
    """Restore a backup into a database and/or folder (asks for confirmation)."""
    if to is None and files_to is None:
        raise _fail("give --to <database> and/or --files-to <folder>", EXIT_CONFIG)
    env = _env()
    target_desc = ", ".join(
        x for x in (f"database {to!r}" if to else "", f"folder {files_to}" if files_to else "") if x
    )
    typer.echo(f"About to restore {backup_id or 'the newest backup'} into {target_desc}.")
    if to and to == env.cfg.postgres.database:
        typer.secho(
            "WARNING: this is the live source database configured for backups.", fg="red", err=True
        )
    if not yes:
        expected = to or "restore"
        typed = typer.prompt(f"Type '{expected}' to continue")
        if typed != expected:
            raise _fail("confirmation did not match; nothing was changed", EXIT_RESTORE_FAILED)
    try:
        result = restore_backup(
            env.storage,
            env.keyring,
            env.pg,
            backup_id=backup_id,
            target_db=to,
            files_to=files_to,
            overwrite=overwrite,
        )
    except (
        RestoreError,
        PgError,
        StorageError,
        CryptoError,
        ManifestError,
        FilesError,
        OSError,
    ) as exc:
        raise _fail(str(exc), EXIT_RESTORE_FAILED) from exc
    typer.echo(f"Restored backup {result.backup_id}.")
    if result.previous_database_kept_as:
        typer.echo(
            f"The previous database was renamed to {result.previous_database_kept_as}; "
            "drop it once you have checked the restore."
        )


@app.command()
def report(
    out: Annotated[Path, typer.Option("--out", "-o", help="HTML file to write.")] = Path(
        "brv-status.html"
    ),
) -> None:
    """Write an HTML status page of recent backups and restore tests."""
    env = _env()
    catalog = Catalog(env.storage, env.keyring)
    backups = catalog.list_backups()
    verifications = [r for b in backups if b.complete for r in catalog.verifications(b.backup_id)]
    decisions = plan_retention([b.to_record() for b in backups], env.cfg.retention, _now())
    html = render_report(
        backups,
        verifications,
        decisions,
        storage=env.storage.describe(),
        now=_now(),
        rpo_target_hours=env.cfg.verification.rpo_target_hours,
    )
    import tempfile

    if out.is_symlink():
        raise _fail("report path cannot be a symbolic link", EXIT_CONFIG)
    with tempfile.NamedTemporaryFile(dir=out.parent, delete=False) as fh:
        tmp = Path(fh.name)
    try:
        tmp.write_text(html, encoding="utf-8")
        tmp.replace(out)
    finally:
        tmp.unlink(missing_ok=True)
    typer.echo(f"Wrote {out}")


@app.command()
def keygen(
    key_id: Annotated[
        str, typer.Option("--key-id", help="Name for the key, e.g. the year-month.")
    ] = "",
) -> None:
    """Print a new random 256-bit key as a BRV_KEYS entry."""
    key_id = key_id or _now().strftime("k%Y%m")
    typer.echo(f"{key_id}:{generate_key()}")


@app.command("demo-seed")
def demo_seed(
    customers: Annotated[int, typer.Option(min=1)] = 500,
    orders: Annotated[int, typer.Option(min=1)] = 5000,
    files: Annotated[int, typer.Option(min=0)] = 60,
) -> None:
    """Fill the configured database and files folder with generated demo data."""
    from .demo import seed_database, seed_files

    env = _env()
    if env.cfg.files.path and files:
        root = env.cfg.resolve_path(env.cfg.files.path)
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            raise _fail("sample files require an empty directory", EXIT_CONFIG)
    try:
        counts = seed_database(env.pg, customers=customers, orders=orders)
    except PgError as exc:
        raise _fail(str(exc), EXIT_CONFIG) from exc
    typer.echo(f"Seeded {sum(counts.values()):,} rows in {len(counts)} tables.")
    if env.cfg.files.path and files:
        root = env.cfg.resolve_path(env.cfg.files.path)
        try:
            seed_files(root, files)
        except (PgError, OSError) as exc:
            raise _fail(str(exc), EXIT_CONFIG) from exc
        typer.echo(f"Created {files} demo files in {root}.")


@app.command()
def version() -> None:
    """Show the version."""
    typer.echo(__version__)


def run() -> None:  # pragma: no cover - console script entry point
    app()
