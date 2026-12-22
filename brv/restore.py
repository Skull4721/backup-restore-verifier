"""Restore a backup into a real database (and optionally the files into a folder).

Safety design: the dump is restored into a temporary database first. Only when that
succeeds is it renamed to the target name. If the target already exists (and the operator
passed --overwrite), the old database is renamed aside rather than dropped, so a bad
restore can never destroy the only copy of the data.
"""

from __future__ import annotations

import logging
import secrets
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .backup import DB_ARTIFACT, FILES_ARTIFACT
from .catalog import Catalog
from .crypto import Keyring, decrypt_file
from .files import compare_sample, extract_archive
from .manifest import Artifact, sha256_file
from .pg import PgTools, validate_dbname
from .storage import Storage

log = logging.getLogger(__name__)


class RestoreError(Exception):
    """Raised when a restore is refused or fails."""


@dataclass
class RestoreResult:
    backup_id: str
    database: str | None
    previous_database_kept_as: str | None
    files_dir: Path | None


def _fetch(storage: Storage, keyring: Keyring, artifact: Artifact, tmp: Path) -> Path:
    key = artifact.key
    enc = tmp / Path(key).name
    storage.get_file(key, enc)
    digest, _ = sha256_file(enc)
    if digest != artifact.sha256:
        raise RestoreError(f"{key} does not match its manifest checksum; refusing to restore")
    plain = tmp / Path(key).name.removesuffix(".enc")
    decrypt_file(enc, plain, keyring)
    if sha256_file(plain) != (artifact.plain_sha256, artifact.plain_size):
        raise RestoreError("decrypted artifact does not match the manifest")
    enc.unlink()
    return plain


def restore_backup(
    storage: Storage,
    keyring: Keyring,
    pg: PgTools | None,
    *,
    backup_id: str | None,
    target_db: str | None,
    files_to: Path | None = None,
    overwrite: bool = False,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> RestoreResult:
    if target_db is None and files_to is None:
        raise RestoreError("nothing to restore: give a target database and/or a files folder")
    catalog = Catalog(storage, keyring)
    if backup_id is None:
        latest = catalog.latest_complete()
        if latest is None:
            raise RestoreError("no complete backups found")
        backup_id = latest.backup_id
    manifest = catalog.load_manifest(backup_id)

    if files_to is not None and files_to.exists() and any(files_to.iterdir()):
        raise RestoreError(f"{files_to} is not empty; restore files into an empty folder")

    stamp = clock().strftime("%m%d%H%M%S") + secrets.token_hex(4)
    kept_as: str | None = None
    if target_db is not None:
        if pg is None:
            raise RestoreError("PostgreSQL is not configured")
        validate_dbname(target_db)
        if target_db in {pg.cfg.maintenance_db, "postgres", "template0", "template1"}:
            raise RestoreError("system and maintenance databases are protected")
        if manifest.artifact(DB_ARTIFACT) is None:
            raise RestoreError(f"backup {backup_id} has no database artifact")
        if pg.database_exists(target_db) and not overwrite:
            raise RestoreError(
                f"database {target_db!r} already exists; pass --overwrite to restore over it "
                "(the current database is renamed aside, not dropped)"
            )

    with tempfile.TemporaryDirectory(prefix="brv-restore-") as tmp_name:
        tmp = Path(tmp_name)
        if files_to is not None:
            art = manifest.artifact(FILES_ARTIFACT)
            if art is None:
                raise RestoreError(f"backup {backup_id} has no file archive")
            archive = _fetch(storage, keyring, art, tmp)
            files_to.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=files_to.parent) as stage_dir:
                staged = Path(stage_dir) / "files"
                extract_archive(archive, staged)
                paths = sorted(
                    p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()
                )
                if (
                    paths != sorted(manifest.files)
                    or not compare_sample(staged, manifest.files, paths).ok
                ):
                    raise RestoreError("restored file set differs from manifest")
                if files_to.is_symlink():
                    raise RestoreError("refusing to replace linked folder")
                if files_to.exists():
                    files_to.rmdir()
                staged.rename(files_to)
        if target_db is not None:
            assert pg is not None
            art = manifest.artifact(DB_ARTIFACT)
            assert art is not None
            dump = _fetch(storage, keyring, art, tmp)
            staging = f"{target_db[:30]}_brv_restoring_{stamp}"
            pg.create_database(staging)
            try:
                pg.restore(dump, staging)
                with pg.connect(staging) as conn:
                    if pg.row_counts(conn) != manifest.row_counts:
                        raise RestoreError("database row counts differ from manifest")
                if pg.database_exists(target_db):
                    if not overwrite:
                        raise RestoreError("target database already exists")
                    kept_as = f"{target_db[:30]}_pre_restore_{stamp}"
                pg.publish_restore(staging, target_db, kept_as)
            except Exception:
                pg.drop_database(staging)
                raise
    return RestoreResult(backup_id, target_db, kept_as, files_to)
