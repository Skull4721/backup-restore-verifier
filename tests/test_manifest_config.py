from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from brv.config import ConfigError, find_config_path, load_config, load_keyring, pg_password
from brv.crypto import Keyring, generate_key
from brv.manifest import (
    Artifact,
    FileEntry,
    Manifest,
    ManifestError,
    dump_manifest,
    load_manifest,
    new_backup_id,
    parse_backup_id,
)

EXAMPLE = Path(__file__).resolve().parent.parent / "brv.example.yaml"


def sample_manifest(key_id: str = "k1") -> Manifest:
    return Manifest(
        backup_id="20260102T030405Z",
        created_at="2026-01-02T03:04:05+00:00",
        completed_at="2026-01-02T03:04:09+00:00",
        key_id=key_id,
        timings={"total_seconds": 4.25},
        artifacts=[
            Artifact("database", "pg_dump_custom", "backups/x/database.dump.enc", 10, "aa", 8, "bb")
        ],
        row_counts={"public.t": 3},
        files={"a.txt": FileEntry("cc", 1)},
    )


def test_backup_id_round_trip() -> None:
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert new_backup_id(now) == "20260102T030405Z"
    assert parse_backup_id("20260102T030405Z") == now
    assert parse_backup_id("20260102T030405Z-2") == now
    with pytest.raises(ValueError):
        parse_backup_id("not-a-backup")


def test_manifest_sign_and_load(keyring: Keyring) -> None:
    raw = dump_manifest(sample_manifest(), keyring)
    loaded = load_manifest(raw, keyring)
    assert loaded == sample_manifest()
    assert loaded.total_size == 10
    assert loaded.artifact("database") is not None
    assert loaded.artifact("files") is None
    assert loaded.created == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_manifest_signed_with_rotated_key(keyring: Keyring) -> None:
    raw = dump_manifest(sample_manifest("k2"), keyring)
    assert load_manifest(raw, keyring).key_id == "k2"


def test_manifest_tampering_detected(keyring: Keyring) -> None:
    data = json.loads(dump_manifest(sample_manifest(), keyring))
    data["row_counts"]["public.t"] = 4
    with pytest.raises(ManifestError, match="signature does not match"):
        load_manifest(json.dumps(data).encode(), keyring)


def test_manifest_unsigned_or_malformed(keyring: Keyring) -> None:
    data = json.loads(dump_manifest(sample_manifest(), keyring))
    del data["signature"]
    with pytest.raises(ManifestError, match="not signed"):
        load_manifest(json.dumps(data).encode(), keyring)
    assert load_manifest(json.dumps(data).encode(), None).backup_id == "20260102T030405Z"
    with pytest.raises(ManifestError, match="not valid JSON"):
        load_manifest(b"{", keyring)
    with pytest.raises(ManifestError, match="JSON object"):
        load_manifest(b"[]", keyring)
    with pytest.raises(ManifestError, match="unsupported manifest format"):
        load_manifest(b'{"format": "other"}', None)
    with pytest.raises(ManifestError, match="malformed"):
        load_manifest(b'{"format": "brv-manifest/1"}', None)


# ------------------------------------------------------------------ config


def test_example_config_loads() -> None:
    cfg = load_config(EXAMPLE)
    assert cfg.storage.backend == "local"
    assert cfg.retention.yearly == 2
    assert len(cfg.verification.sanity_checks) == 3
    assert cfg.files.exclude[0] == "*.tmp"
    assert cfg.notifications.webhook is not None
    assert cfg.notifications.email is None
    assert cfg.resolve_path("./backup-store") == EXAMPLE.parent / "backup-store"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "brv.yaml"
    path.write_text(text)
    return path


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("bogus: 1", "unknown top-level"),
        ("postgres: {hostname: x}", "unknown setting"),
        ("postgres: [1, 2]", "must be a mapping"),
        ("storage: {backend: ftp}", "must be 'local' or 's3'"),
        ("storage: {backend: s3}", "bucket is required"),
        ("storage: {backend: local, extra: 1}", "unknown setting"),
        ("retention: {daily: -1}", "invalid retention"),
        ("verification: {sanity_checks: {a: 1}}", "must be a list"),
        ("verification: {sanity_checks: [{name: x, sql: SELECT 1}]}", "needs expect_equals"),
        ("verification: {sample_files: -1}", ">= 0"),
        ("notifications: {pager: {}}", "unknown setting"),
        ("- just a list", "YAML mapping"),
        ("postgres: {host: [unclosed", "could not parse"),
    ],
)
def test_config_errors(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, text))


def test_s3_and_email_config(tmp_path: Path) -> None:
    cfg = load_config(
        write(
            tmp_path,
            "storage: {backend: s3, s3: {bucket: b, prefix: p}}\n"
            "notifications: {email: {smtp_host: mail, recipients: [a@example.test]}}\n",
        )
    )
    assert cfg.storage.s3.bucket == "b"
    assert cfg.notifications.email is not None
    assert cfg.notifications.email.recipients == ("a@example.test",)


def test_find_config_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, "{}")
    assert find_config_path(str(path)) == path
    assert find_config_path(None, {"BRV_CONFIG": str(path)}) == path
    monkeypatch.chdir(tmp_path)
    assert find_config_path(None, {}) == Path("brv.yaml")
    with pytest.raises(ConfigError, match="not found"):
        find_config_path(str(tmp_path / "missing.yaml"))
    path.unlink()
    with pytest.raises(ConfigError, match="no config file found"):
        find_config_path(None, {})


def test_keyring_from_env_and_file(tmp_path: Path) -> None:
    k_file, k_env = generate_key(), generate_key()
    (tmp_path / "keys.txt").write_text(f"# old key\nold:{k_file}\n")
    cfg = load_config(write(tmp_path, "encryption: {key_file: keys.txt}"))
    ring = load_keyring(cfg, {"BRV_KEYS": f"new:{k_env}", "BRV_ACTIVE_KEY_ID": "new"})
    assert set(ring.keys) == {"old", "new"}
    assert ring.active_key_id == "new"
    # default active key: first one listed
    assert load_keyring(cfg, {}).active_key_id == "old"


def test_keyring_errors(tmp_path: Path) -> None:
    cfg = load_config(write(tmp_path, "{}"))
    with pytest.raises(ConfigError, match="brv keygen"):
        load_keyring(cfg, {})
    with pytest.raises(ConfigError, match="not valid base64"):
        load_keyring(cfg, {"BRV_KEYS": "a:%%%"})
    with pytest.raises(ConfigError, match="not in the keyring"):
        load_keyring(cfg, {"BRV_KEYS": f"a:{generate_key()}", "BRV_ACTIVE_KEY_ID": "zzz"})
    (tmp_path / "keys.txt").write_text(f"a:{generate_key()}\n")
    cfg2 = load_config(write(tmp_path, "encryption: {key_file: keys.txt}"))
    with pytest.raises(ConfigError, match="differs"):
        load_keyring(cfg2, {"BRV_KEYS": f"a:{generate_key()}"})
    cfg3 = load_config(write(tmp_path, "encryption: {key_file: nope.txt}"))
    with pytest.raises(ConfigError, match="key file not found"):
        load_keyring(cfg3, {})


def test_pg_password_from_env(tmp_path: Path) -> None:
    cfg = load_config(write(tmp_path, "postgres: {password_env: MY_PW}"))
    assert pg_password(cfg, {"MY_PW": "s3cret"}) == "s3cret"
    assert pg_password(cfg, {}) is None
    cfg2 = load_config(write(tmp_path, "postgres: {password_env: null}"))
    assert pg_password(cfg2, {"MY_PW": "x"}) is None
