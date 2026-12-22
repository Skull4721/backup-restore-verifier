"""Local folder backend (a NAS share, USB disk, or second drive)."""

from __future__ import annotations

import contextlib
import os
import shutil
import tempfile
from pathlib import Path

from .base import ObjectNotFoundError, Storage, StorageError, validate_key

TMP_SUFFIX = ".brv-partial"


class LocalStorage(Storage):
    name = "local"

    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        path = self.root
        for part in validate_key(key).split("/"):
            path = path / part
            if path.is_symlink() or path.is_junction():
                raise StorageError("linked storage paths are not supported")
        if not path.resolve().is_relative_to(self.root):
            raise StorageError("path outside storage")
        return path

    def _atomic_write(self, key: str, writer) -> None:  # type: ignore[no-untyped-def]
        target = self._path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".", suffix=TMP_SUFFIX, dir=target.parent)
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                writer(fh)
                fh.flush()
                os.fsync(fh.fileno())
            tmp.replace(target)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        # fsync the directory so the rename itself survives a power cut (POSIX only).
        if hasattr(os, "O_DIRECTORY"):
            dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    def put_file(self, local_path: Path, key: str) -> None:
        with Path(local_path).open("rb") as src:
            self._atomic_write(key, lambda dst: shutil.copyfileobj(src, dst, 1024 * 1024))

    def put_bytes(self, data: bytes, key: str) -> None:
        self._atomic_write(key, lambda dst: dst.write(data))

    def get_file(self, key: str, local_path: Path) -> None:
        src = self._path(key)
        if not src.is_file():
            raise ObjectNotFoundError(key)
        try:
            shutil.copyfile(src, local_path)
        except OSError as exc:
            raise StorageError(f"could not read {key}: {exc}") from exc

    def get_bytes(self, key: str) -> bytes:
        src = self._path(key)
        if not src.is_file():
            raise ObjectNotFoundError(key)
        return src.read_bytes()

    def list_keys(self, prefix: str = "") -> list[str]:
        keys = []
        for path in self.root.rglob("*"):
            if not path.is_symlink() and path.is_file() and not path.name.endswith(TMP_SUFFIX):
                key = path.relative_to(self.root).as_posix()
                if key.startswith(prefix):
                    keys.append(key)
        return sorted(keys)

    def delete(self, key: str) -> None:
        path = self._path(key)
        path.unlink(missing_ok=True)
        # Remove now-empty parent folders, but never the root itself.
        parent = path.parent
        while parent != self.root and parent.is_relative_to(self.root):
            with contextlib.suppress(OSError):
                parent.rmdir()
            if parent.exists():
                break
            parent = parent.parent

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def describe(self) -> str:
        return f"local:{self.root}"
