"""End-to-end tests against a REAL PostgreSQL server: back up, restore, verify, break it."""

from __future__ import annotations

import json
import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import psycopg
import pytest
from conftest import PG_PASSWORD, list_databases, with_checks
from moto import mock_aws

from brv.backup import BackupError, run_backup
from brv.catalog import Catalog, manifest_key
from brv.config import Config, SanityCheck
from brv.crypto import Keyring, encrypt_file
from brv.manifest import dump_manifest, sha256_file
from brv.pg import PgError, PgTools, parse_major_version, validate_dbname
from brv.restore import RestoreError, restore_backup
from brv.storage import LocalStorage, S3Storage
from brv.verify import VerificationError, run_verification

pytestmark = pytest.mark.usefixtures("pg_required")


def check(record, name: str):
    return next(c for c in record.checks if c.name == name)


def failed_names(record) -> set[str]:
    return {c.name for c in record.failed_checks}


def query(pg: PgTools, db: str, sql: str):
    with pg.connect(db) as conn:
        return conn.execute(sql).fetchall()


def test_backup_then_verify_passes(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    result = run_backup(cfg, store, keyring, pg)
    m = result.manifest
    assert m.row_counts["shop.customers"] == 40
    assert m.row_counts["shop.orders"] == 300
    assert set(m.row_counts) == {
        "shop.customers",
        "shop.products",
        "shop.orders",
        "shop.order_items",
        "shop.invoices",
    }
    assert "~$lockfile.tmp" not in " ".join(m.files)
    assert len(m.files) == 24
    assert {a.name for a in m.artifacts} == {"database", "files"}
    assert m.tool_versions["pg_dump"].startswith("pg_dump (PostgreSQL)")
    assert "postgres_server" in m.tool_versions
    assert {"dump_seconds", "archive_seconds", "encrypt_seconds", "total_seconds"} <= set(m.timings)
    # the manifest is the last thing written and everything it lists exists
    keys = store.list_keys()
    assert manifest_key(m.backup_id) in keys
    assert all(a.key in keys for a in m.artifacts)
    # stored artifacts are encrypted: no plaintext table names in the dump artifact
    db_blob = (store.root / m.artifact("database").key).read_bytes()
    assert b"customers" not in db_blob and db_blob.startswith(b"BRV1")

    record = run_verification(cfg, store, keyring, pg, rng=random.Random(0))
    assert record.passed, [(c.name, c.detail) for c in record.failed_checks]
    assert record.backup_id == m.backup_id
    assert check(record, "row counts").detail.startswith("5 tables")
    assert check(record, "sanity: customers").detail == "got 40"
    assert check(record, "files: sample hashes").detail == "10 of 24 files match by SHA-256"
    assert record.rto_seconds is not None and record.rto_seconds > 0
    assert record.rpo_seconds is not None and record.rpo_seconds >= 0
    assert record.timings["restore_database_seconds"] > 0
    # scratch database is always dropped
    assert record.scratch_database
    assert list_databases(cfg.verification.scratch_prefix) == []
    # the verification record is stored and makes the backup "passed"
    summary = Catalog(store, keyring).latest_complete()
    assert summary is not None and summary.state.value == "passed"


def test_row_counts_match_snapshot_not_later_writes(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    """Rows written after the backup must not affect the backup's own verification."""
    m = run_backup(cfg, store, keyring, pg).manifest
    with pg.connect() as conn:
        conn.execute("DELETE FROM shop.invoices WHERE id % 2 = 0")
        conn.commit()
    record = run_verification(cfg, store, keyring, pg, m.backup_id)
    assert record.passed


def test_corrupted_byte_in_stored_artifact_fails(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    m = run_backup(cfg, store, keyring, pg).manifest
    path = store.root / m.artifact("database").key
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))

    record = run_verification(cfg, store, keyring, pg)
    assert not record.passed
    assert "checksum: database (stored artifact)" in failed_names(record)
    assert check(record, "decrypt: database").detail.startswith("skipped")
    assert check(record, "restore: database").detail.startswith("skipped")
    # the files artifact is still checked independently and passes
    assert check(record, "files: sample hashes").passed
    assert record.rto_seconds is None  # no restore happened, so no restore time to report
    assert list_databases(cfg.verification.scratch_prefix) == []


def test_corruption_with_forged_checksum_caught_by_signature(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    """An attacker who edits the artifact AND the manifest checksum still fails."""
    m = run_backup(cfg, store, keyring, pg).manifest
    art = m.artifact("files")
    path = store.root / art.key
    data = bytearray(path.read_bytes())
    data[-20] ^= 0x01
    path.write_bytes(bytes(data))
    raw = json.loads(store.get_bytes(manifest_key(m.backup_id)))
    for a in raw["artifacts"]:
        if a["name"] == "files":
            a["sha256"] = sha256_file(path)[0]
    store.put_bytes(json.dumps(raw).encode(), manifest_key(m.backup_id))

    record = run_verification(cfg, store, keyring, pg)
    assert not record.passed
    assert failed_names(record) == {"manifest signature"}


def test_tampering_with_valid_signature_caught_by_aes_gcm(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    """Even an attacker holding the key for the manifest can't silently flip artifact bytes."""
    m = run_backup(cfg, store, keyring, pg).manifest
    art = m.artifact("database")
    path = store.root / art.key
    data = bytearray(path.read_bytes())
    data[100] ^= 0x01
    path.write_bytes(bytes(data))
    art.sha256, art.size = sha256_file(path)
    store.put_bytes(dump_manifest(m, keyring), manifest_key(m.backup_id))

    record = run_verification(cfg, store, keyring, pg)
    assert "authentication failed" in check(record, "decrypt: database").detail
    assert not record.passed


def test_row_count_mismatch_detected(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    m = run_backup(cfg, store, keyring, pg).manifest
    m.row_counts["shop.orders"] += 1
    m.row_counts["shop.ghost"] = 5
    store.put_bytes(dump_manifest(m, keyring), manifest_key(m.backup_id))
    record = run_verification(cfg, store, keyring, pg)
    detail = check(record, "row counts").detail
    assert "shop.orders: expected 301 rows, got 300" in detail
    assert "shop.ghost: missing after restore" in detail
    assert failed_names(record) == {"row counts"}


def test_sanity_checks_fail_and_bad_sql_is_reported(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    cfg = with_checks(
        cfg,
        SanityCheck("too many customers", "SELECT count(*) FROM shop.customers", expect_max=10),
        SanityCheck("broken sql", "SELECT * FROM no_such_table", expect_equals=1),
        SanityCheck("two columns", "SELECT 1, 2", expect_equals=1),
        SanityCheck("still fine afterwards", "SELECT 1", expect_equals=1),
        SanityCheck("writes are blocked", "DELETE FROM shop.invoices RETURNING 1", expect_equals=1),
    )
    run_backup(cfg, store, keyring, pg)
    record = run_verification(cfg, store, keyring, pg)
    assert failed_names(record) == {
        "sanity: too many customers",
        "sanity: broken sql",
        "sanity: two columns",
        "sanity: writes are blocked",
    }
    assert "expected at most 10" in check(record, "sanity: too many customers").detail
    assert "UndefinedTable" in check(record, "sanity: broken sql").detail
    assert "read-only" in check(record, "sanity: writes are blocked").detail


def test_unrestorable_dump_fails_and_scratch_db_still_dropped(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring, tmp_path: Path
) -> None:
    """A dump that decrypts fine but pg_restore rejects (e.g. a broken pg_dump run)."""
    m = run_backup(cfg, store, keyring, pg).manifest
    art = m.artifact("database")
    junk, enc = tmp_path / "junk.dump", tmp_path / "junk.enc"
    junk.write_bytes(b"PGDMP this is not really a dump" * 50)
    encrypt_file(junk, enc, keyring)
    store.put_file(enc, art.key)
    art.sha256, art.size = sha256_file(enc)
    art.plain_sha256, art.plain_size = sha256_file(junk)
    store.put_bytes(dump_manifest(m, keyring), manifest_key(m.backup_id))

    record = run_verification(cfg, store, keyring, pg)
    assert "pg_restore failed" in check(record, "restore: database").detail
    assert check(record, "row counts").detail == "skipped: restore failed"
    assert check(record, "cleanup: scratch database dropped").passed
    assert list_databases(cfg.verification.scratch_prefix) == []


def test_rpo_and_rto_targets(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    created = datetime.now(UTC) - timedelta(hours=30)
    run_backup(cfg, store, keyring, pg, clock=lambda: created)
    cfg = replace(
        cfg,
        verification=replace(cfg.verification, rpo_target_hours=26, rto_target_minutes=0.0001),
    )
    record = run_verification(cfg, store, keyring, pg)
    assert failed_names(record) == {"RPO target", "RTO target"}
    assert check(record, "RPO target").detail.startswith("backup age 30h")


def test_key_rotation_end_to_end(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    old = run_backup(cfg, store, keyring, pg).manifest
    rotated = Keyring(keys=keyring.keys, active_key_id="k2")
    new = run_backup(cfg, store, rotated, pg).manifest
    assert (old.key_id, new.key_id) == ("k1", "k2")
    assert run_verification(cfg, store, rotated, pg, old.backup_id).passed
    assert run_verification(cfg, store, rotated, pg, new.backup_id).passed
    # dropping the old key makes the old backup unverifiable, loudly
    only_new = Keyring(keys={"k2": keyring.keys["k2"]}, active_key_id="k2")
    record = run_verification(cfg, store, only_new, pg, old.backup_id, save=False)
    assert "not in the keyring" in check(record, "manifest signature").detail


def test_same_second_backups_get_unique_ids(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    fixed = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    a = run_backup(cfg, store, keyring, pg, clock=lambda: fixed, include_files=False)
    b = run_backup(cfg, store, keyring, pg, clock=lambda: fixed, include_files=False)
    assert a.manifest.backup_id != b.manifest.backup_id
    assert all(r.manifest.backup_id.startswith("20260102T030405Z-") for r in (a, b))
    assert b.manifest.files == {}


def test_backup_failure_cleans_up_partial_uploads(
    cfg: Config, store: LocalStorage, keyring: Keyring
) -> None:
    broken = PgTools(replace(cfg.postgres, bin_dir="/nonexistent"), PG_PASSWORD)
    with pytest.raises(BackupError, match="pg_dump not found"):
        run_backup(cfg, store, keyring, broken)
    assert store.list_keys() == []


def test_backup_input_validation(cfg: Config, store: LocalStorage, keyring: Keyring) -> None:
    with pytest.raises(BackupError, match="nothing to back up"):
        run_backup(cfg, store, keyring, None, include_database=False, include_files=False)
    with pytest.raises(BackupError, match="not configured"):
        run_backup(cfg, store, keyring, None)
    no_files = replace(cfg, files=replace(cfg.files, path=None))
    with pytest.raises(BackupError, match="nothing to back up"):
        run_backup(no_files, store, keyring, None, include_database=False)


def test_verify_with_nothing_to_verify(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    with pytest.raises(VerificationError):
        run_verification(cfg, store, keyring, pg)


def test_files_only_backup_verifies_without_postgres(
    cfg: Config, store: LocalStorage, keyring: Keyring
) -> None:
    run_backup(cfg, store, keyring, None, include_database=False)
    record = run_verification(cfg, store, keyring, None)
    assert record.passed
    assert not any(c.name.startswith("restore") for c in record.checks)


def test_db_backup_verify_without_pg_configured_fails(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    run_backup(cfg, store, keyring, pg, include_files=False)
    record = run_verification(cfg, store, keyring, None)
    assert failed_names(record) == {"restore: database"}


def test_restore_into_new_database_and_overwrite(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring, tmp_path: Path
) -> None:
    m = run_backup(cfg, store, keyring, pg).manifest
    target = cfg.postgres.database + "_r"
    kept_name = None
    try:
        files_dir = tmp_path / "restored-files"
        result = restore_backup(
            store, keyring, pg, backup_id=None, target_db=target, files_to=files_dir
        )
        assert result.previous_database_kept_as is None
        assert query(pg, target, "SELECT count(*) FROM shop.orders") == [(300,)]
        assert sorted(
            p.relative_to(files_dir).as_posix() for p in files_dir.rglob("*") if p.is_file()
        ) == sorted(m.files)

        with pytest.raises(RestoreError, match="already exists"):
            restore_backup(store, keyring, pg, backup_id=m.backup_id, target_db=target)
        with pytest.raises(RestoreError, match="not empty"):
            restore_backup(
                store, keyring, pg, backup_id=m.backup_id, target_db=None, files_to=files_dir
            )

        with pg.connect(target) as conn:
            conn.execute("DELETE FROM shop.invoices")
            conn.commit()
        result = restore_backup(
            store, keyring, pg, backup_id=m.backup_id, target_db=target, overwrite=True
        )
        kept_name = result.previous_database_kept_as
        assert kept_name and kept_name.startswith(target + "_pre_restore_")
        assert query(pg, target, "SELECT count(*) FROM shop.invoices")[0][0] > 0
        assert query(pg, kept_name, "SELECT count(*) FROM shop.invoices") == [(0,)]
    finally:
        pg.drop_database(target)
        if kept_name:
            pg.drop_database(kept_name)


def test_restore_refuses_corrupt_artifact_and_bad_input(
    cfg: Config, pg: PgTools, store: LocalStorage, keyring: Keyring
) -> None:
    with pytest.raises(RestoreError, match="no complete backups"):
        restore_backup(store, keyring, pg, backup_id=None, target_db="x")
    m = run_backup(cfg, store, keyring, pg, include_files=False).manifest
    with pytest.raises(RestoreError, match="nothing to restore"):
        restore_backup(store, keyring, pg, backup_id=None, target_db=None)
    with pytest.raises(RestoreError, match="no file archive"):
        restore_backup(
            store, keyring, pg, backup_id=None, target_db=None, files_to=Path(cfg.base_dir) / "f"
        )
    with pytest.raises(RestoreError, match="not configured"):
        restore_backup(store, keyring, None, backup_id=None, target_db="x")
    with pytest.raises(PgError, match="invalid database name"):
        restore_backup(store, keyring, pg, backup_id=None, target_db="bad name; drop")
    path = store.root / m.artifact("database").key
    data = bytearray(path.read_bytes())
    data[-1] ^= 0x01
    path.write_bytes(bytes(data))
    with pytest.raises(RestoreError, match="does not match"):
        restore_backup(store, keyring, pg, backup_id=None, target_db=cfg.postgres.database + "_z")
    assert not pg.database_exists(cfg.postgres.database + "_z")


def test_s3_backend_end_to_end(
    cfg: Config, pg: PgTools, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "t",
        "AWS_SECRET_ACCESS_KEY": "t",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="office-backups")
        s3 = S3Storage(bucket="office-backups", prefix="brv", region="us-east-1")
        m = run_backup(cfg, s3, keyring, pg).manifest
        record = run_verification(cfg, s3, keyring, pg)
        assert record.passed
        keys = s3.list_keys()
        assert manifest_key(m.backup_id) in keys
        assert any(k.startswith("verifications/") for k in keys)
        raw = boto3.client("s3", region_name="us-east-1").list_objects_v2(Bucket="office-backups")
        assert all(o["Key"].startswith("brv/") for o in raw["Contents"])


def test_pg_helpers(pg: PgTools) -> None:
    assert parse_major_version("pg_dump (PostgreSQL) 16.4 (Ubuntu 16.4-1)") == 16
    assert parse_major_version("pg_dump (PostgreSQL) 17beta1") == 17
    with pytest.raises(PgError):
        parse_major_version("nothing here")
    for bad in ["", "1abc", "a b", "x" * 64, "a;drop"]:
        with pytest.raises(PgError):
            validate_dbname(bad)
    with pytest.raises(PgError, match="could not connect"), pg.connect("brv_no_such_db"):
        pass
    with pg.connect() as conn:
        pg.check_dump_compatible(conn)
        assert isinstance(conn, psycopg.Connection)


def test_old_pg_dump_is_rejected_before_backup(
    cfg: Config,
    pg: PgTools,
    store: LocalStorage,
    keyring: Keyring,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pg, "tool_version", lambda name="pg_dump": "pg_dump (PostgreSQL) 9.6.24")
    with pytest.raises(BackupError, match="pg_dump 9 cannot dump a PostgreSQL"):
        run_backup(cfg, store, keyring, pg)
    assert store.list_keys() == []


def test_rejects_corrupt_files_before_database_swap(cfg, pg, store, keyring, tmp_path):
    m = run_backup(cfg, store, keyring, pg).manifest
    store.put_bytes(b"broken", m.artifact("files").key)
    with pg.connect() as conn:
        conn.execute("DELETE FROM shop.invoices")
        conn.commit()
    with pytest.raises(RestoreError, match="checksum"):
        restore_backup(
            store,
            keyring,
            pg,
            backup_id=m.backup_id,
            target_db=cfg.postgres.database,
            overwrite=True,
            files_to=tmp_path / "restored",
        )
    assert query(pg, cfg.postgres.database, "SELECT count(*) FROM shop.invoices") == [(0,)]


def test_unsigned_history_cannot_authorize_pruning(cfg, pg, store, keyring):
    m = run_backup(cfg, store, keyring, pg).manifest
    catalog = Catalog(store, keyring)
    rec = run_verification(cfg, store, keyring, pg, save=False)
    store.put_bytes(rec.to_json(), f"verifications/{m.backup_id}/test.json")
    assert not catalog.verifications(m.backup_id)


def test_many_rows_fail_single_result_check(cfg, pg, store, keyring):
    cfg = replace(
        cfg,
        verification=replace(
            cfg.verification,
            sanity_checks=(
                SanityCheck(name="multiple", sql="SELECT 1 UNION ALL SELECT 1", expect_equals=1),
            ),
        ),
    )
    run_backup(cfg, store, keyring, pg)
    assert not run_verification(cfg, store, keyring, pg).passed
