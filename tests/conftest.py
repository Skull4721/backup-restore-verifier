"""Shared fixtures.

Database tests run against a REAL PostgreSQL server. Connection settings come from
environment variables (defaults match the local dev setup in the README):

    BRV_TEST_PG_HOST      localhost
    BRV_TEST_PG_PORT      5432
    BRV_TEST_PG_USER      backup_restore_verifier   (needs CREATEDB)
    BRV_TEST_PG_PASSWORD  (empty)
    BRV_TEST_PG_BIN       /usr/lib/postgresql/16/bin

If the server is unreachable the database tests are skipped, unless BRV_REQUIRE_PG=1
(set in CI) turns that into a hard failure.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import psycopg
import pytest
from psycopg import sql

from brv.config import (
    Config,
    FilesConfig,
    LocalStorageConfig,
    PostgresConfig,
    SanityCheck,
    StorageConfig,
    VerificationConfig,
)
from brv.crypto import Keyring, generate_key, parse_keys
from brv.demo import seed_database, seed_files
from brv.pg import PgTools
from brv.storage import LocalStorage

PG_HOST = os.environ.get("BRV_TEST_PG_HOST", "localhost")
PG_PORT = int(os.environ.get("BRV_TEST_PG_PORT", "5432"))
PG_USER = os.environ.get("BRV_TEST_PG_USER", "backup_restore_verifier")
PG_PASSWORD = os.environ.get("BRV_TEST_PG_PASSWORD") or None
PG_BIN = os.environ.get("BRV_TEST_PG_BIN", "/usr/lib/postgresql/16/bin")


def _pg_available() -> str | None:
    try:
        with psycopg.connect(
            host=PG_HOST,
            port=PG_PORT,
            user=PG_USER,
            password=PG_PASSWORD,
            dbname="postgres",
            connect_timeout=3,
        ):
            pass
    except psycopg.Error as exc:
        return str(exc)
    if not Path(PG_BIN, "pg_dump").exists():
        return f"pg_dump not found in {PG_BIN}"
    return None


_PG_PROBLEM = _pg_available()


@pytest.fixture
def keyring() -> Keyring:
    keys = parse_keys(f"k1:{generate_key()},k2:{generate_key()}")
    return Keyring(keys=keys, active_key_id="k1")


@pytest.fixture
def pg_required() -> None:
    if _PG_PROBLEM:
        if os.environ.get("BRV_REQUIRE_PG") == "1":
            pytest.fail(f"PostgreSQL required but unavailable: {_PG_PROBLEM}")
        pytest.skip(f"PostgreSQL unavailable: {_PG_PROBLEM}")


def admin_connect() -> psycopg.Connection:
    return psycopg.connect(
        host=PG_HOST,
        port=PG_PORT,
        user=PG_USER,
        password=PG_PASSWORD,
        dbname="postgres",
        autocommit=True,
    )


def list_databases(prefix: str) -> list[str]:
    with admin_connect() as conn:
        rows = conn.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE %s", (prefix + "%",)
        ).fetchall()
    return [r[0] for r in rows]


def drop_database(name: str) -> None:
    with admin_connect() as conn:
        conn.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )


@pytest.fixture
def source_db(pg_required: None) -> Iterator[str]:
    """A fresh demo database, dropped after the test."""
    name = f"brv_test_src_{secrets.token_hex(4)}"
    with admin_connect() as conn:
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        yield name
    finally:
        drop_database(name)


@pytest.fixture
def share(tmp_path: Path) -> Path:
    root = tmp_path / "share"
    seed_files(root, count=24)
    return root


@pytest.fixture
def cfg(tmp_path: Path, source_db: str, share: Path) -> Config:
    config = Config(
        postgres=PostgresConfig(
            host=PG_HOST,
            port=PG_PORT,
            user=PG_USER,
            database=source_db,
            password_env=None,
            bin_dir=PG_BIN,
            timeout_seconds=300,
        ),
        files=FilesConfig(path=str(share), exclude=("*.tmp", "~$*")),
        storage=StorageConfig(local=LocalStorageConfig(path=str(tmp_path / "store"))),
        verification=VerificationConfig(
            sample_files=10,
            scratch_prefix=f"brv_verify_t{secrets.token_hex(2)}_",
            sanity_checks=(
                SanityCheck(
                    name="customers", sql="SELECT count(*) FROM shop.customers", expect_min=1
                ),
                SanityCheck(
                    name="orphans",
                    sql="SELECT count(*) FROM shop.invoices i LEFT JOIN shop.orders o "
                    "ON o.id = i.order_id WHERE o.id IS NULL",
                    expect_equals=0,
                ),
            ),
        ),
        base_dir=tmp_path,
    )
    pg = PgTools(config.postgres, PG_PASSWORD)
    seed_database(pg, customers=40, orders=300)
    return config


@pytest.fixture
def pg(cfg: Config) -> PgTools:
    return PgTools(cfg.postgres, PG_PASSWORD)


@pytest.fixture
def store(cfg: Config) -> LocalStorage:
    return LocalStorage(cfg.resolve_path(cfg.storage.local.path))


def with_checks(cfg: Config, *checks: SanityCheck) -> Config:
    return replace(cfg, verification=replace(cfg.verification, sanity_checks=checks))
