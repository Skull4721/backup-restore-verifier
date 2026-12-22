"""Restore verification: prove a backup can actually be restored.

Steps (each recorded as a check with its own timing):

1. manifest signature
2. encrypted artifact size + SHA-256 (catches storage corruption without the key)
3. decrypt (AES-GCM authenticates every chunk) + plaintext SHA-256
4. pg_restore into a uniquely named scratch database
5. per-table row counts vs. the manifest
6. configured sanity SQL queries
7. file archive member list vs. manifest, and a random sample of files by hash
8. RPO/RTO targets, if configured
9. scratch database dropped (always attempted, even after a failure)

A failed step makes the steps that depend on it fail as "skipped", so the record always
shows the full picture instead of stopping at the first error.
"""

from __future__ import annotations

import contextlib
import logging
import math
import platform
import random
import secrets
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from . import __version__
from .backup import DB_ARTIFACT, FILES_ARTIFACT
from .catalog import Catalog, CheckResult, VerificationRecord
from .config import Config, SanityCheck
from .crypto import Keyring, decrypt_file
from .files import archive_members, choose_sample, compare_sample, extract_archive
from .manifest import Artifact, Manifest, sha256_file
from .pg import PgTools
from .storage import Storage

log = logging.getLogger(__name__)


class VerificationError(Exception):
    """Raised when verification cannot even start (e.g. no backups)."""


# ---------------------------------------------------------------- pure helpers


def compare_row_counts(expected: Mapping[str, int], actual: Mapping[str, int]) -> list[str]:
    """Return human-readable differences; an empty list means they match."""
    problems = []
    for table in sorted(set(expected) | set(actual)):
        if table not in actual:
            problems.append(f"{table}: missing after restore (expected {expected[table]} rows)")
        elif table not in expected:
            problems.append(f"{table}: not in manifest ({actual[table]} rows)")
        elif expected[table] != actual[table]:
            problems.append(f"{table}: expected {expected[table]} rows, got {actual[table]}")
    return problems


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float | Decimal):
        return float(value) if math.isfinite(value) else None
    return None


def evaluate_sanity(check: SanityCheck, value: Any) -> tuple[bool, str]:
    """Compare a sanity query's single result against the configured expectation."""
    shown = repr(value)
    if check.expect_equals is not None:
        number, expected_number = _as_number(value), _as_number(check.expect_equals)
        if number is not None and expected_number is not None:
            ok = number == expected_number
        else:
            ok = str(value) == str(check.expect_equals)
        if not ok:
            return False, f"got {shown}, expected {check.expect_equals!r}"
    if check.expect_min is not None or check.expect_max is not None:
        number = _as_number(value)
        if number is None:
            return False, f"got {shown}, expected a number"
        if check.expect_min is not None and number < check.expect_min:
            return False, f"got {shown}, expected at least {check.expect_min:g}"
        if check.expect_max is not None and number > check.expect_max:
            return False, f"got {shown}, expected at most {check.expect_max:g}"
    return True, f"got {shown}"


def scratch_db_name(prefix: str, backup_id: str, token: str | None = None) -> str:
    token = token or secrets.token_hex(4)
    safe_id = "".join(c for c in backup_id.lower() if c.isalnum() or c == "_")
    return (prefix + safe_id)[: 62 - len(token)] + "_" + token


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes}m {sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours}h {minutes:02d}m"
    return f"{hours // 24}d {hours % 24}h"


# ---------------------------------------------------------------- runner


class _Checks:
    def __init__(self) -> None:
        self.results: list[CheckResult] = []

    @contextlib.contextmanager
    def check(self, name: str) -> Iterator[dict[str, str]]:
        """Record a check. The body sets out['detail']; any exception fails the check."""
        out: dict[str, str] = {"detail": ""}
        t0 = time.perf_counter()
        try:
            yield out
        except _CheckFailedError as exc:
            self.add(name, False, str(exc), time.perf_counter() - t0)
        except Exception as exc:  # noqa: BLE001 - a broken step must not abort verification
            self.add(name, False, f"{type(exc).__name__}: {exc}", time.perf_counter() - t0)
        else:
            self.add(name, True, out["detail"], time.perf_counter() - t0)

    def add(self, name: str, passed: bool, detail: str, seconds: float = 0.0) -> bool:
        self.results.append(CheckResult(name, passed, detail, round(seconds, 3)))
        return passed

    def skip(self, name: str, because: str) -> None:
        self.add(name, False, f"skipped: {because}")

    def last_ok(self) -> bool:
        return bool(self.results) and self.results[-1].passed


class _CheckFailedError(Exception):
    """A check failed with a clean message (no exception type prefix)."""


def _fetch_and_decrypt(
    storage: Storage,
    keyring: Keyring,
    artifact: Artifact,
    tmp: Path,
    checks: _Checks,
    timings: dict[str, float],
) -> Path | None:
    enc_path = tmp / Path(artifact.key).name
    plain_path = tmp / Path(artifact.key).name.removesuffix(".enc")

    with checks.check(f"checksum: {artifact.name} (stored artifact)") as out:
        t0 = time.perf_counter()
        storage.get_file(artifact.key, enc_path)
        timings[f"download_{artifact.name}_seconds"] = round(time.perf_counter() - t0, 3)
        digest, size = sha256_file(enc_path)
        if size != artifact.size:
            raise _CheckFailedError(f"size {size} != manifest {artifact.size}")
        if digest != artifact.sha256:
            raise _CheckFailedError(
                f"SHA-256 {digest[:16]}... != manifest {artifact.sha256[:16]}..."
            )
        out["detail"] = f"{size:,} bytes, sha256 {digest[:16]}..."
    if not checks.last_ok():
        checks.skip(f"decrypt: {artifact.name}", "stored artifact did not match the manifest")
        return None

    with checks.check(f"decrypt: {artifact.name}") as out:
        t0 = time.perf_counter()
        key_id = decrypt_file(enc_path, plain_path, keyring)
        timings[f"decrypt_{artifact.name}_seconds"] = round(time.perf_counter() - t0, 3)
        enc_path.unlink(missing_ok=True)
        digest, size = sha256_file(plain_path)
        if size != artifact.plain_size or digest != artifact.plain_sha256:
            raise _CheckFailedError("decrypted content does not match the manifest checksum")
        out["detail"] = f"key {key_id}, {size:,} bytes plaintext, checksum ok"
    return plain_path if checks.last_ok() else None


def _verify_database(
    cfg: Config,
    pg: PgTools,
    manifest: Manifest,
    dump_path: Path | None,
    checks: _Checks,
    timings: dict[str, float],
    record: VerificationRecord,
) -> None:
    sanity = cfg.verification.sanity_checks
    if dump_path is None:
        for name in ["restore: database", "row counts", *(f"sanity: {s.name}" for s in sanity)]:
            checks.skip(name, "database artifact could not be decrypted")
        return

    scratch = scratch_db_name(cfg.verification.scratch_prefix, manifest.backup_id)
    record.scratch_database = scratch
    created = False
    try:
        with checks.check("restore: database") as out:
            t0 = time.perf_counter()
            pg.create_database(scratch)
            created = True
            pg.restore(dump_path, scratch)
            timings["restore_database_seconds"] = round(time.perf_counter() - t0, 3)
            out["detail"] = f"restored into scratch database {scratch}"
        if not checks.last_ok():
            checks.skip("row counts", "restore failed")
            for s in sanity:
                checks.skip(f"sanity: {s.name}", "restore failed")
            return

        try:
            _check_restored(pg, scratch, manifest, sanity, checks)
        except Exception as exc:  # noqa: BLE001 - e.g. cannot connect to the scratch db
            checks.add("row counts", False, f"could not inspect restored database: {exc}")
    finally:
        if created:
            with checks.check("cleanup: scratch database dropped") as out:
                pg.drop_database(scratch)
                out["detail"] = scratch


def _check_restored(
    pg: PgTools,
    scratch: str,
    manifest: Manifest,
    sanity: tuple[SanityCheck, ...],
    checks: _Checks,
) -> None:
    with pg.connect(scratch) as conn:
        with checks.check("row counts") as out:
            actual = pg.row_counts(conn)
            problems = compare_row_counts(manifest.row_counts, actual)
            if problems:
                raise _CheckFailedError(
                    "; ".join(problems[:10]) + (" ..." if len(problems) > 10 else "")
                )
            out["detail"] = (
                f"{len(actual)} tables, {sum(actual.values()):,} rows match the manifest"
            )
        conn.rollback()
        conn.read_only = True
        for s in sanity:
            with checks.check(f"sanity: {s.name}") as out:
                try:
                    conn.execute("SET LOCAL statement_timeout = '60s'")
                    rows = conn.execute(s.sql).fetchmany(2)  # type: ignore[arg-type]
                finally:
                    conn.rollback()
                if len(rows) != 1 or len(rows[0]) != 1:
                    raise _CheckFailedError("query must return exactly one row with one column")
                ok, detail = evaluate_sanity(s, rows[0][0])
                if not ok:
                    raise _CheckFailedError(detail)
                out["detail"] = detail


def _verify_files(
    cfg: Config,
    manifest: Manifest,
    archive: Path | None,
    tmp: Path,
    checks: _Checks,
    timings: dict[str, float],
    rng: random.Random | None,
) -> None:
    if archive is None:
        checks.skip("files: archive contents", "file archive could not be decrypted")
        checks.skip("files: sample hashes", "file archive could not be decrypted")
        return
    with checks.check("files: archive contents") as out:
        members = archive_members(archive)
        expected = sorted(manifest.files)
        if members != expected:
            missing = sorted(set(expected) - set(members))
            extra = sorted(set(members) - set(expected))
            raise _CheckFailedError(
                f"{len(missing)} missing, {len(extra)} unexpected files in archive"
            )
        out["detail"] = f"{len(members)} files listed, matches manifest"

    with checks.check("files: sample hashes") as out:
        restored = tmp / "files-restored"
        t0 = time.perf_counter()
        extract_archive(archive, restored)
        timings["extract_files_seconds"] = round(time.perf_counter() - t0, 3)
        sample = choose_sample(sorted(manifest.files), cfg.verification.sample_files, rng)
        result = compare_sample(restored, manifest.files, sample)
        if not result.ok:
            raise _CheckFailedError(
                f"{len(result.mismatched)} changed, {len(result.missing)} missing of "
                f"{result.checked} sampled: {', '.join((result.mismatched + result.missing)[:5])}"
            )
        out["detail"] = f"{result.checked} of {len(manifest.files)} files match by SHA-256"


def run_verification(
    cfg: Config,
    storage: Storage,
    keyring: Keyring,
    pg: PgTools | None,
    backup_id: str | None = None,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    rng: random.Random | None = None,
    save: bool = True,
) -> VerificationRecord:
    """Verify ``backup_id`` (or the newest complete backup) and store the record."""
    catalog = Catalog(storage, keyring)
    if backup_id is None:
        latest = catalog.latest_complete()
        if latest is None:
            raise VerificationError("no complete backups found to verify")
        backup_id = latest.backup_id

    started = clock()
    t_start = time.perf_counter()
    checks = _Checks()
    timings: dict[str, float] = {}
    record = VerificationRecord(
        backup_id=backup_id,
        started_at=started.isoformat(),
        finished_at="",
        passed=False,
        host=platform.node(),
        brv_version=__version__,
    )
    log.info("verifying backup %s", backup_id)

    manifest: Manifest | None = None
    with checks.check("manifest signature") as out:
        manifest = catalog.load_manifest(backup_id)
        out["detail"] = f"signed with key {manifest.key_id}"

    if manifest is not None and checks.last_ok():
        with tempfile.TemporaryDirectory(prefix="brv-verify-") as tmp_name:
            tmp = Path(tmp_name)
            db_art = manifest.artifact(DB_ARTIFACT)
            files_art = manifest.artifact(FILES_ARTIFACT)
            if db_art is not None:
                dump = _fetch_and_decrypt(storage, keyring, db_art, tmp, checks, timings)
                if pg is None:
                    checks.skip("restore: database", "PostgreSQL is not configured")
                else:
                    _verify_database(cfg, pg, manifest, dump, checks, timings, record)
                if dump is not None:
                    dump.unlink(missing_ok=True)
            if files_art is not None:
                archive = _fetch_and_decrypt(storage, keyring, files_art, tmp, checks, timings)
                _verify_files(cfg, manifest, archive, tmp, checks, timings, rng)

        restored_everything = (db_art is None or "restore_database_seconds" in timings) and (
            files_art is None or "extract_files_seconds" in timings
        )
        if restored_everything:
            # RTO estimate: time to fetch, decrypt and restore everything we just did.
            record.rto_seconds = round(
                sum(v for k, v in timings.items() if k.startswith(("download_", "decrypt_")))
                + timings.get("restore_database_seconds", 0.0)
                + timings.get("extract_files_seconds", 0.0),
                3,
            )
        record.rpo_seconds = round((clock() - manifest.created).total_seconds(), 1)
        if record.rpo_seconds < 0:
            checks.add("backup time", False, "backup date is in the future")
        _check_targets(cfg, record, checks)

    record.checks = checks.results
    record.timings = {**timings, "total_seconds": round(time.perf_counter() - t_start, 3)}
    record.finished_at = clock().isoformat()
    record.passed = bool(record.checks) and all(c.passed for c in record.checks)
    if save:
        catalog.save_verification(record)
    log.info("verification of %s %s", backup_id, "PASSED" if record.passed else "FAILED")
    return record


def _check_targets(cfg: Config, record: VerificationRecord, checks: _Checks) -> None:
    v = cfg.verification
    if v.rpo_target_hours is not None and record.rpo_seconds is not None:
        limit = v.rpo_target_hours * 3600
        checks.add(
            "RPO target",
            record.rpo_seconds <= limit,
            f"backup age {format_duration(record.rpo_seconds)}, target {format_duration(limit)}",
        )
    if v.rto_target_minutes is not None and record.rto_seconds is not None:
        limit = v.rto_target_minutes * 60
        checks.add(
            "RTO target",
            record.rto_seconds <= limit,
            f"estimated restore time {format_duration(record.rto_seconds)}, "
            f"target {format_duration(limit)}",
        )
