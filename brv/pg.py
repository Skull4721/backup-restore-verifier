"""Thin wrapper around pg_dump, pg_restore and the server itself.

Passwords are passed to the client tools through the PGPASSWORD environment variable of
the child process, never on the command line (where `ps` would show them).
"""

from __future__ import annotations

import os
import re
import subprocess  # noqa: S404 - running the PostgreSQL client tools is the point
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import psycopg
from psycopg import sql

from .config import PostgresConfig

SYSTEM_SCHEMAS = ("pg_catalog", "information_schema")
_SAFE_DBNAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_$-]{0,62}$")


class PgError(Exception):
    """Raised when a PostgreSQL operation fails."""


def validate_dbname(name: str) -> str:
    if not _SAFE_DBNAME.fullmatch(name):
        raise PgError(
            f"invalid database name {name!r}: use letters, digits, '_', '-' or '$' "
            "(max 63 characters, not starting with a digit)"
        )
    return name


def parse_major_version(version_text: str) -> int:
    """Extract the major version from 'pg_dump (PostgreSQL) 16.4 (Ubuntu ...)'."""
    match = re.search(r"\b(\d+)(?:\.\d+)?", version_text.split(")", 1)[-1])
    if not match:
        raise PgError(f"could not parse version from {version_text!r}")
    return int(match.group(1))


@dataclass
class PgTools:
    cfg: PostgresConfig
    password: str | None = None

    # ---- client binaries -------------------------------------------------
    def binary(self, name: str) -> Path:
        exe = name + (".exe" if os.name == "nt" else "")
        path = Path(self.cfg.bin_dir) / exe
        if not path.is_file():
            raise PgError(
                f"{exe} not found in {self.cfg.bin_dir}; set postgres.bin_dir to the folder "
                "that holds the PostgreSQL client tools"
            )
        return path

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.password:
            env["PGPASSWORD"] = self.password
        env.setdefault("PGCONNECT_TIMEOUT", "10")
        return env

    def _conn_args(self) -> list[str]:
        return ["-h", self.cfg.host, "-p", str(self.cfg.port), "-U", self.cfg.user]

    def _run(self, args: list[str], what: str) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(  # noqa: S603 - args are built from validated config
                args,
                env=self._env(),
                capture_output=True,
                text=True,
                timeout=self.cfg.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PgError(f"{what} timed out after {self.cfg.timeout_seconds}s") from exc
        except OSError as exc:
            raise PgError(f"{what} could not start: {exc}") from exc
        if result.returncode != 0:
            message = (result.stderr or result.stdout).strip()[-2000:]
            raise PgError(f"{what} failed (exit {result.returncode}): {message}")
        return result

    def tool_version(self, name: str = "pg_dump") -> str:
        return self._run([str(self.binary(name)), "--version"], f"{name} --version").stdout.strip()

    # ---- connections -----------------------------------------------------
    @contextmanager
    def connect(
        self, dbname: str | None = None, autocommit: bool = False
    ) -> Iterator[psycopg.Connection]:
        try:
            conn = psycopg.connect(
                host=self.cfg.host,
                port=self.cfg.port,
                user=self.cfg.user,
                dbname=dbname or self.cfg.database,
                password=self.password,
                autocommit=autocommit,
                connect_timeout=10,
                application_name="brv",
            )
        except psycopg.Error as exc:
            target = dbname or self.cfg.database
            raise PgError(f"could not connect to database {target!r}: {exc}") from exc
        try:
            yield conn
        finally:
            conn.close()

    def server_version(self, conn: psycopg.Connection) -> tuple[int, str]:
        row = conn.execute("SHOW server_version_num").fetchone()
        text = conn.execute("SHOW server_version").fetchone()
        assert row is not None and text is not None
        return int(row[0]) // 10000, str(text[0])

    def check_dump_compatible(self, conn: psycopg.Connection) -> None:
        """pg_dump refuses servers newer than itself; fail early with a clear message."""
        server_major, server_text = self.server_version(conn)
        dump_major = parse_major_version(self.tool_version("pg_dump"))
        if dump_major < server_major:
            raise PgError(
                f"pg_dump {dump_major} cannot dump a PostgreSQL {server_text} server; install "
                f"postgresql-client-{server_major} and point postgres.bin_dir at it"
            )

    # ---- databases -------------------------------------------------------
    def database_exists(self, name: str) -> bool:
        with self.connect(self.cfg.maintenance_db, autocommit=True) as conn:
            row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
            return row is not None

    def create_database(self, name: str) -> None:
        validate_dbname(name)
        with self.connect(self.cfg.maintenance_db, autocommit=True) as conn:
            try:
                conn.execute(
                    sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name))
                )
            except psycopg.Error as exc:
                raise PgError(f"could not create database {name!r}: {exc}") from exc

    def drop_database(self, name: str) -> None:
        validate_dbname(name)
        with self.connect(self.cfg.maintenance_db, autocommit=True) as conn:
            try:
                conn.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
                )
            except psycopg.Error as exc:
                raise PgError(f"could not drop database {name!r}: {exc}") from exc

    def publish_restore(self, staging: str, target: str, previous: str | None) -> None:
        """Publish in one transaction. Active clients cause a clean refusal."""
        for name in (staging, target, previous):
            if name is not None:
                validate_dbname(name)
        pairs = [(staging, target)]
        if previous:
            pairs.insert(0, (target, previous))
        try:
            with self.connect(self.cfg.maintenance_db) as conn:
                for old, new in pairs:
                    conn.execute(
                        sql.SQL("ALTER DATABASE {} RENAME TO {}").format(
                            sql.Identifier(old), sql.Identifier(new)
                        )
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise PgError(f"could not publish staged restore: {exc}") from exc

    @staticmethod
    def row_counts(conn: psycopg.Connection) -> dict[str, int]:
        """Exact row count for every user table, keyed by 'schema.table'."""
        tables = conn.execute(
            """
            SELECT n.nspname, c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg\\_toast%'
              AND n.nspname NOT LIKE 'pg\\_temp\\_%'
              AND NOT EXISTS (
                  SELECT 1 FROM pg_depend d
                  WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
              )
            ORDER BY 1, 2
            """
        ).fetchall()
        counts: dict[str, int] = {}
        for schema, table in tables:
            query = sql.SQL("SELECT count(*) FROM ONLY {}.{}").format(
                sql.Identifier(schema), sql.Identifier(table)
            )
            row = conn.execute(query).fetchone()
            counts[f"{schema}.{table}"] = int(row[0]) if row else 0
        return counts

    def dump(self, out_path: Path, snapshot: str | None = None) -> None:
        args = [
            str(self.binary("pg_dump")),
            *self._conn_args(),
            "--format=custom",
            "--no-password",
            f"--file={out_path}",
            *self.cfg.extra_dump_args,
        ]
        if snapshot:
            args.append(f"--snapshot={snapshot}")
        args.append(self.cfg.database)
        self._run(args, "pg_dump")

    def restore(self, dump_path: Path, target_db: str) -> None:
        validate_dbname(target_db)
        args = [
            str(self.binary("pg_restore")),
            *self._conn_args(),
            "--no-password",
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            f"--dbname={target_db}",
            str(dump_path),
        ]
        self._run(args, "pg_restore")

    @contextmanager
    def snapshot(self) -> Iterator[tuple[psycopg.Connection, str]]:
        """Open a read-only REPEATABLE READ transaction and export its snapshot.

        pg_dump runs with ``--snapshot`` while this transaction is open, so the row counts
        recorded in the manifest come from exactly the same point in time as the dump.
        """
        with self.connect() as conn:
            conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            conn.read_only = True
            row = conn.execute("SELECT pg_export_snapshot()").fetchone()
            assert row is not None
            try:
                yield conn, str(row[0])
            finally:
                conn.rollback()
