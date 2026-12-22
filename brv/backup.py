"""Create a backup set: dump, archive, encrypt, upload, then write the manifest last."""

from __future__ import annotations

import logging
import platform
import secrets
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .catalog import BACKUPS, manifest_key
from .config import Config
from .crypto import Keyring, encrypt_file
from .files import FilesError, create_archive, scan_directory
from .manifest import Artifact, Manifest, dump_manifest, new_backup_id, sha256_file
from .pg import PgError, PgTools
from .storage import Storage, StorageError

log = logging.getLogger(__name__)

DB_ARTIFACT = "database"
FILES_ARTIFACT = "files"
ARTIFACT_FILENAMES = {DB_ARTIFACT: "database.dump", FILES_ARTIFACT: "files.tar.gz"}


class BackupError(Exception):
    """Raised when a backup could not be completed."""


@dataclass
class BackupResult:
    manifest: Manifest
    warnings: list[str] = field(default_factory=list)


def run_backup(
    cfg: Config,
    storage: Storage,
    keyring: Keyring,
    pg: PgTools | None,
    *,
    include_database: bool = True,
    include_files: bool = True,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> BackupResult:
    if include_database and pg is None:
        raise BackupError("database backup requested but PostgreSQL is not configured")
    files_root = cfg.resolve_path(cfg.files.path) if cfg.files.path else None
    if include_files and files_root is None:
        include_files = False
    if not include_database and not include_files:
        raise BackupError("nothing to back up: enable the database and/or set files.path")

    started = clock()
    t_start = time.perf_counter()
    # Independent writers must never share object names, even across machines.
    backup_id = f"{new_backup_id(started)}-{secrets.randbits(96)}"
    prefix = f"{BACKUPS}{backup_id}/"
    manifest = Manifest(
        backup_id=backup_id,
        created_at=started.isoformat(),
        completed_at="",
        key_id=keyring.active_key_id,
        source={"host": platform.node(), "storage": storage.describe()},
        tool_versions={"brv": __version__, "python": platform.python_version()},
    )
    warnings: list[str] = []
    log.info("backup %s starting", backup_id)

    try:
        with tempfile.TemporaryDirectory(prefix="brv-backup-") as tmp_name:
            tmp = Path(tmp_name)
            plain: dict[str, Path] = {}

            if include_database:
                assert pg is not None
                dump_path = tmp / ARTIFACT_FILENAMES[DB_ARTIFACT]
                t0 = time.perf_counter()
                with pg.snapshot() as (conn, snapshot_id):
                    pg.check_dump_compatible(conn)
                    _, server_text = pg.server_version(conn)
                    manifest.tool_versions["postgres_server"] = server_text
                    manifest.tool_versions["pg_dump"] = pg.tool_version("pg_dump")
                    manifest.row_counts = pg.row_counts(conn)
                    pg.dump(dump_path, snapshot=snapshot_id)
                manifest.timings["dump_seconds"] = round(time.perf_counter() - t0, 3)
                manifest.source.update(
                    database=pg.cfg.database, db_host=pg.cfg.host, db_port=pg.cfg.port
                )
                plain[DB_ARTIFACT] = dump_path
                log.info(
                    "dumped %s (%d tables) in %.2fs",
                    pg.cfg.database,
                    len(manifest.row_counts),
                    manifest.timings["dump_seconds"],
                )

            if include_files:
                assert files_root is not None
                t0 = time.perf_counter()
                if cfg.storage.backend == "local":
                    store = cfg.resolve_path(cfg.storage.local.path).resolve()
                    if store.is_relative_to(files_root.resolve()):
                        raise BackupError("backup store must be outside the file share")
                scan = scan_directory(files_root, cfg.files.exclude)
                warnings.extend(f"skipped {s}" for s in scan.skipped)
                archive_path = tmp / ARTIFACT_FILENAMES[FILES_ARTIFACT]
                manifest.files = create_archive(files_root, scan.files, archive_path)
                if len(manifest.files) != len(scan.files):
                    raise FilesError("source files disappeared while archiving")
                manifest.timings["archive_seconds"] = round(time.perf_counter() - t0, 3)
                manifest.source["files_path"] = str(cfg.files.path)
                plain[FILES_ARTIFACT] = archive_path
                log.info(
                    "archived %d files in %.2fs",
                    len(manifest.files),
                    manifest.timings["archive_seconds"],
                )

            encrypt_total = upload_total = 0.0
            for name, path in plain.items():
                plain_sha, plain_size = sha256_file(path)
                enc_path = path.with_name(path.name + ".enc")
                t0 = time.perf_counter()
                encrypt_file(path, enc_path, keyring)
                encrypt_total += time.perf_counter() - t0
                enc_sha, enc_size = sha256_file(enc_path)
                key = prefix + enc_path.name
                t0 = time.perf_counter()
                storage.put_file(enc_path, key)
                upload_total += time.perf_counter() - t0
                manifest.artifacts.append(
                    Artifact(
                        name=name,
                        kind="pg_dump_custom" if name == DB_ARTIFACT else "tar_gz",
                        key=key,
                        size=enc_size,
                        sha256=enc_sha,
                        plain_size=plain_size,
                        plain_sha256=plain_sha,
                    )
                )
            manifest.timings["encrypt_seconds"] = round(encrypt_total, 3)
            manifest.timings["upload_seconds"] = round(upload_total, 3)

            manifest.completed_at = clock().isoformat()
            manifest.timings["total_seconds"] = round(time.perf_counter() - t_start, 3)
            storage.put_bytes(dump_manifest(manifest, keyring), manifest_key(backup_id))
    except (PgError, FilesError, StorageError, OSError) as exc:
        # A failed response can follow a successful manifest PUT. Leave ambiguous
        # uploads for reconciliation instead of deleting potentially committed data.
        raise BackupError(f"backup {backup_id} failed: {exc}") from exc

    log.info("backup %s complete in %.2fs", backup_id, manifest.timings["total_seconds"])
    return BackupResult(manifest=manifest, warnings=warnings)
