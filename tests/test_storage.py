"""Contract tests run against both backends: local folder and S3 (moto)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from brv.config import Config, S3StorageConfig, StorageConfig
from brv.storage import (
    LocalStorage,
    ObjectNotFoundError,
    S3Storage,
    Storage,
    StorageError,
    open_storage,
    validate_key,
)
from brv.storage.local import TMP_SUFFIX


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)


@pytest.fixture(params=["local", "s3"])
def storage(request, tmp_path: Path, aws_env: None) -> Iterator[Storage]:
    if request.param == "local":
        yield LocalStorage(tmp_path / "store")
        return
    with mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="brv-test")
        yield S3Storage(bucket="brv-test", prefix="nightly/", region="us-east-1")


def test_put_get_bytes(storage: Storage) -> None:
    storage.put_bytes(b"hello", "backups/a/manifest.json")
    assert storage.get_bytes("backups/a/manifest.json") == b"hello"
    storage.put_bytes(b"replaced", "backups/a/manifest.json")
    assert storage.get_bytes("backups/a/manifest.json") == b"replaced"


def test_put_get_file(storage: Storage, tmp_path: Path) -> None:
    src = tmp_path / "in.bin"
    src.write_bytes(b"\x00\x01" * 100_000)
    storage.put_file(src, "backups/a/database.dump.enc")
    out = tmp_path / "out.bin"
    storage.get_file("backups/a/database.dump.enc", out)
    assert out.read_bytes() == src.read_bytes()


def test_list_exists_delete(storage: Storage) -> None:
    for key in ["backups/b/x", "backups/a/y", "verifications/a/1.json"]:
        storage.put_bytes(b"1", key)
    assert storage.list_keys("backups/") == ["backups/a/y", "backups/b/x"]
    assert storage.list_keys() == ["backups/a/y", "backups/b/x", "verifications/a/1.json"]
    assert storage.exists("backups/a/y")
    assert not storage.exists("backups/a/zz")
    storage.delete("backups/a/y")
    storage.delete("backups/a/y")  # idempotent
    assert storage.list_keys("backups/") == ["backups/b/x"]


def test_missing_objects(storage: Storage, tmp_path: Path) -> None:
    with pytest.raises(ObjectNotFoundError):
        storage.get_bytes("backups/none")
    with pytest.raises(ObjectNotFoundError):
        storage.get_file("backups/none", tmp_path / "x")
    assert not (tmp_path / "x").exists()


@pytest.mark.parametrize("key", ["", "/abs", "a/../b", "a//b", "a/./b", "dir/", "a\\b", ".."])
def test_invalid_keys_rejected(storage: Storage, key: str) -> None:
    with pytest.raises(StorageError):
        storage.put_bytes(b"x", key)
    with pytest.raises(StorageError):
        validate_key(key)


def test_describe(storage: Storage) -> None:
    assert storage.describe().startswith(("local:", "s3://brv-test/nightly/"))


def test_local_atomic_write_leaves_no_partial_on_failure(tmp_path: Path) -> None:
    store = LocalStorage(tmp_path / "s")

    class BoomError(Exception):
        pass

    def writer(fh) -> None:
        fh.write(b"half")
        raise BoomError

    with pytest.raises(BoomError):
        store._atomic_write("backups/a/file", writer)
    assert store.list_keys() == []
    assert not list((tmp_path / "s").rglob(f"*{TMP_SUFFIX}"))


def test_local_ignores_partial_files_and_prunes_empty_dirs(tmp_path: Path) -> None:
    store = LocalStorage(tmp_path / "s")
    store.put_bytes(b"x", "backups/a/file")
    (tmp_path / "s" / "backups" / "a" / f".tmp123{TMP_SUFFIX}").write_bytes(b"junk")
    assert store.list_keys() == ["backups/a/file"]
    (tmp_path / "s" / "backups" / "a" / f".tmp123{TMP_SUFFIX}").unlink()
    store.delete("backups/a/file")
    assert not (tmp_path / "s" / "backups").exists()
    assert (tmp_path / "s").exists()


def test_s3_errors_are_wrapped(aws_env: None, tmp_path: Path) -> None:
    with mock_aws():
        s3 = S3Storage(bucket="does-not-exist", region="us-east-1")
        with pytest.raises(StorageError):
            s3.put_bytes(b"x", "a")
        src = tmp_path / "f"
        src.write_bytes(b"x")
        with pytest.raises(StorageError):
            s3.put_file(src, "a")
        with pytest.raises(StorageError):
            s3.list_keys()
        with pytest.raises(StorageError):
            s3.get_bytes("a")
        with pytest.raises(StorageError):
            s3.get_file("a", tmp_path / "out")


def test_open_storage_factory(tmp_path: Path, aws_env: None) -> None:
    local = open_storage(Config(base_dir=tmp_path))
    assert isinstance(local, LocalStorage)
    assert local.root == tmp_path / "backup-store"
    with mock_aws():
        cfg = Config(storage=StorageConfig(backend="s3", s3=S3StorageConfig(bucket="b")))
        assert isinstance(open_storage(cfg), S3Storage)


def test_local_rejects_linked_directories(tmp_path):
    storage = LocalStorage(tmp_path / "store")
    (storage.root / "link").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(StorageError):
        storage.put_bytes(b"data", "link/out")
    assert not (tmp_path / "out").exists()
