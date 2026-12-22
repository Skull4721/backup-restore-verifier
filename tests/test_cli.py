from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from conftest import PG_HOST, PG_PASSWORD, PG_PORT, PG_USER, admin_connect, list_databases
from psycopg import sql
from typer.testing import CliRunner

from brv.cli import (
    EXIT_BACKUP_FAILED,
    EXIT_CONFIG,
    EXIT_RESTORE_FAILED,
    EXIT_VERIFY_FAILED,
    app,
)
from brv.config import Config
from brv.crypto import generate_key

runner = CliRunner()


@pytest.fixture
def config_file(cfg: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BRV_KEYS", f"k1:{generate_key()}")
    monkeypatch.delenv("BRV_ACTIVE_KEY_ID", raising=False)
    monkeypatch.setenv("BRV_HOOK", "https://hooks.example.test/brv")
    if PG_PASSWORD:
        monkeypatch.setenv("BRV_PG_PASSWORD", PG_PASSWORD)
    data = {
        "postgres": {
            "host": PG_HOST,
            "port": PG_PORT,
            "user": PG_USER,
            "database": cfg.postgres.database,
            "password_env": "BRV_PG_PASSWORD",
            "bin_dir": cfg.postgres.bin_dir,
        },
        "files": {"path": cfg.files.path, "exclude": list(cfg.files.exclude)},
        "storage": {"backend": "local", "local": {"path": "store"}},
        "retention": {"daily": 1, "weekly": 0, "monthly": 0},
        "verification": {
            "sample_files": 5,
            "scratch_prefix": cfg.verification.scratch_prefix,
            "sanity_checks": [
                {"name": "customers", "sql": "SELECT count(*) FROM shop.customers", "expect_min": 1}
            ],
        },
        "notifications": {"webhook": {"url_env": "BRV_HOOK"}},
    }
    path = tmp_path / "brv.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Capture webhook alerts instead of sending them."""
    messages: list[dict] = []

    class Response:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(request, timeout):
        messages.append(json.loads(request.data))
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return messages


def brv(config_file: Path, *args: str, input: str | None = None):
    return runner.invoke(app, ["--config", str(config_file), *args], input=input)


def test_full_cli_workflow(config_file: Path, sent: list[dict], tmp_path: Path) -> None:
    result = brv(config_file, "backup", "--verify")
    assert result.exit_code == 0, result.output
    assert "Backup " in result.output and "PASSED" in result.output
    assert sent == []  # success alerts are off by default

    second = brv(config_file, "backup")
    assert second.exit_code == 0, second.output

    listing = brv(config_file, "list", "--json")
    rows = json.loads(listing.output)
    assert [r["state"] for r in rows] == ["pending", "passed"]

    text = brv(config_file, "list")
    assert "BACKUP" in text.output and "passed" in text.output

    verify = brv(config_file, "verify", "--latest")
    assert verify.exit_code == 0, verify.output
    assert "row counts" in verify.output

    dry = brv(config_file, "prune", "--dry-run")
    assert dry.exit_code == 0
    assert "DELETE" in dry.output and "Dry run: 1 backup(s)" in dry.output

    declined = brv(config_file, "prune", input="n\n")
    assert declined.exit_code == 1
    assert len(json.loads(brv(config_file, "list", "--json").output)) == 2

    pruned = brv(config_file, "prune", "--yes")
    assert pruned.exit_code == 0 and "Deleted 1 backup(s)" in pruned.output
    assert len(json.loads(brv(config_file, "list", "--json").output)) == 1
    assert "Nothing to delete" in brv(config_file, "prune").output

    out = tmp_path / "status.html"
    report = brv(config_file, "report", "--out", str(out))
    assert report.exit_code == 0
    assert "Recent restore tests" in out.read_text()
    assert list_databases("brv_verify_t") == []


def test_restore_confirmation_guard(config_file: Path, cfg: Config, tmp_path: Path) -> None:
    assert brv(config_file, "backup", "--skip-files").exit_code == 0
    target = cfg.postgres.database + "_cli"
    try:
        wrong = brv(config_file, "restore", "--to", target, input="something-else\n")
        assert wrong.exit_code == EXIT_RESTORE_FAILED
        assert "nothing was changed" in wrong.output

        ok = brv(config_file, "restore", "--to", target, input=f"{target}\n")
        assert ok.exit_code == 0, ok.output
        assert "Restored backup" in ok.output

        again = brv(config_file, "restore", "--to", target, "--yes")
        assert again.exit_code == EXIT_RESTORE_FAILED
        assert "already exists" in again.output

        live = brv(config_file, "restore", "--to", cfg.postgres.database, "--yes", "--overwrite")
        assert "live source database" in live.output
        assert live.exit_code == 0, live.output
        assert "previous database was renamed" in live.output
    finally:
        with admin_connect() as conn:
            rows = conn.execute(
                "SELECT datname FROM pg_database WHERE datname = %s OR starts_with(datname,%s)",
                (target, cfg.postgres.database + "_pre_restore_"),
            ).fetchall()
            for (name,) in rows:
                if name != cfg.postgres.database:
                    conn.execute(
                        sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name))
                    )


def test_restore_files_only(config_file: Path, tmp_path: Path) -> None:
    assert brv(config_file, "backup", "--skip-database").exit_code == 0
    dest = tmp_path / "out"
    result = brv(config_file, "restore", "--files-to", str(dest), input="restore\n")
    assert result.exit_code == 0, result.output
    assert any(dest.rglob("*.csv"))


def test_verify_failure_exit_code_and_alert(
    config_file: Path, sent: list[dict], tmp_path: Path
) -> None:
    assert brv(config_file, "backup").exit_code == 0
    for path in (tmp_path / "store").rglob("database.dump.enc"):
        data = bytearray(path.read_bytes())
        data[50] ^= 0xFF
        path.write_bytes(bytes(data))
    result = brv(config_file, "verify", "--latest")
    assert result.exit_code == EXIT_VERIFY_FAILED
    assert "FAILED" in result.output
    assert len(sent) == 1
    assert sent[0]["event"] == "verification_failed"
    assert "checksum: database (stored artifact)" in sent[0]["details"]
    listing = json.loads(brv(config_file, "list", "--json").output)
    assert listing[0]["state"] == "failed"


def test_backup_failure_exit_code_and_alert(config_file: Path, sent: list[dict]) -> None:
    data = yaml.safe_load(config_file.read_text())
    data["postgres"]["bin_dir"] = "/nonexistent/bin"
    config_file.write_text(yaml.safe_dump(data))
    result = brv(config_file, "backup")
    assert result.exit_code == EXIT_BACKUP_FAILED
    assert sent and sent[0]["event"] == "backup_failed"


def test_verify_with_no_backups(config_file: Path, sent: list[dict]) -> None:
    result = brv(config_file, "verify", "--latest")
    assert result.exit_code == EXIT_VERIFY_FAILED
    assert "no complete backups" in result.output
    assert sent[0]["title"] == "Backup verification could not run"


def test_usage_and_config_errors(
    config_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert brv(config_file, "verify").exit_code == EXIT_CONFIG
    assert brv(config_file, "verify", "--latest", "--id", "x").exit_code == EXIT_CONFIG
    assert brv(config_file, "restore").exit_code == EXIT_CONFIG
    missing = runner.invoke(app, ["--config", str(tmp_path / "nope.yaml"), "list"])
    assert missing.exit_code == EXIT_CONFIG
    monkeypatch.delenv("BRV_KEYS")
    no_keys = brv(config_file, "list")
    assert no_keys.exit_code == EXIT_CONFIG and "brv keygen" in no_keys.output


def test_list_empty_and_misc(config_file: Path) -> None:
    assert "No backups" in brv(config_file, "list").output
    key = runner.invoke(app, ["keygen", "--key-id", "office2026"])
    assert key.exit_code == 0 and key.output.startswith("office2026:")
    assert runner.invoke(app, ["version"]).output.strip() == "0.1.0"


def test_demo_refuses_existing_shop(config_file: Path, cfg: Config, tmp_path: Path) -> None:
    data = yaml.safe_load(config_file.read_text())
    data["files"]["path"] = str(tmp_path / "fresh-share")
    config_file.write_text(yaml.safe_dump(data))
    result = brv(config_file, "demo-seed", "--customers", "5", "--orders", "20", "--files", "6")
    assert result.exit_code != 0
    assert "existing shop schema" in result.output
    assert not (tmp_path / "fresh-share").exists()
