"""File share backup: tar.gz archive with a per-file SHA-256 inventory.

Each file is hashed while it is being written into the archive, so the hash recorded in
the manifest always describes exactly the bytes that are in the archive, even if the file
changes on disk during the backup.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import random
import stat
import tarfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .manifest import FileEntry, sha256_file


class FilesError(Exception):
    """Raised when the file share cannot be archived or restored."""


@dataclass
class ScanResult:
    files: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def is_excluded(rel_path: str, patterns: Iterable[str]) -> bool:
    name = PurePosixPath(rel_path).name
    return any(fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p) for p in patterns)


def scan_directory(root: Path, exclude: Sequence[str] = ()) -> ScanResult:
    """List regular files under ``root`` as sorted POSIX relative paths.

    Symlinks, sockets and other special files are skipped and reported, because
    following symlinks could pull in data from outside the share.
    """
    if not root.is_dir():
        raise FilesError(f"files.path {root} is not a directory")
    result = ScanResult()

    def fail(exc: OSError) -> None:
        raise FilesError("could not read part of the share") from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=fail):
        base = Path(dirpath)
        kept_dirs = []
        for d in sorted(dirnames):
            rel = (base / d).relative_to(root).as_posix()
            if (base / d).is_symlink() or (base / d).is_junction():
                result.skipped.append(rel + "/ (symlink)")
            elif not is_excluded(rel, exclude):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root).as_posix()
            if is_excluded(rel, exclude):
                continue
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                result.files.append(rel)
            else:
                result.skipped.append(rel + " (not a regular file)")
    result.files.sort()
    return result


class _HashingReader:
    """File wrapper that hashes every byte tarfile reads from it."""

    def __init__(self, fh: BinaryIO) -> None:
        self._fh = fh
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        data = self._fh.read(size)
        self.digest.update(data)
        return data


def create_archive(root: Path, rel_paths: Sequence[str], out_path: Path) -> dict[str, FileEntry]:
    """Write a tar.gz of ``rel_paths`` and return the inventory of what went in."""
    inventory: dict[str, FileEntry] = {}
    with tarfile.open(out_path, "w:gz", compresslevel=6, dereference=True) as tar:
        for rel in rel_paths:
            path = root / rel
            try:
                if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
                    raise FilesError(f"source path changed: {rel}")
                before = path.lstat()
                if not stat.S_ISREG(before.st_mode):
                    raise FilesError("source is no longer regular")
                fh = path.open("rb")
            except FileNotFoundError:
                continue  # deleted between scan and archive; not an error for a live share
            with fh:
                if not os.path.samestat(before, os.fstat(fh.fileno())):
                    raise FilesError(f"source file changed: {rel}")
                info = tar.gettarinfo(fileobj=fh, arcname=rel)
                info.uname = info.gname = ""
                info.uid = info.gid = 0
                reader = _HashingReader(fh)
                try:
                    tar.addfile(info, fileobj=reader)  # type: ignore[arg-type]
                except OSError as exc:
                    raise FilesError(f"could not archive {rel}: {exc}") from exc
                after = os.fstat(fh.fileno())
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise FilesError(f"source changed while archiving: {rel}")
                inventory[rel] = FileEntry(sha256=reader.digest.hexdigest(), size=info.size)
    return inventory


def archive_members(archive: Path) -> list[str]:
    with tarfile.open(archive, "r:gz") as tar:
        return sorted(m.name for m in tar.getmembers() if m.isfile())


def extract_archive(archive: Path, dest: Path) -> None:
    """Extract safely: the 'data' filter blocks absolute paths, '..' and device files."""
    if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or any(dest.iterdir()))):
        raise FilesError("restore directory must be empty and unlinked")
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:gz") as tar:
            seen = set()
            for member in tar:
                name = member.name
                if (
                    not member.isfile()
                    or name in seen
                    or ":" in name
                    or "\\" in name
                    or any(part in ("", ".", "..") for part in name.split("/"))
                ):
                    raise FilesError("archive contains a duplicate or unsafe entry")
                seen.add(name)
                tar.extract(member, dest, filter="data")
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise FilesError(f"could not extract file archive: {exc}") from exc


def choose_sample(paths: Sequence[str], n: int, rng: random.Random | None = None) -> list[str]:
    """Pick up to ``n`` files to compare. A fresh random sample each run covers more files
    over time than a fixed one."""
    if n <= 0 or not paths:
        return []
    rng = rng or random.SystemRandom()
    return sorted(rng.sample(list(paths), min(n, len(paths))))


@dataclass
class SampleResult:
    checked: int
    mismatched: list[str]
    missing: list[str]

    @property
    def ok(self) -> bool:
        return not self.mismatched and not self.missing


def compare_sample(
    restored_root: Path, expected: dict[str, FileEntry], sample: Sequence[str]
) -> SampleResult:
    mismatched, missing = [], []
    for rel in sample:
        path = restored_root / rel
        if not path.is_file():
            missing.append(rel)
            continue
        digest, size = sha256_file(path)
        entry = expected[rel]
        if digest != entry.sha256 or size != entry.size:
            mismatched.append(rel)
    return SampleResult(checked=len(sample), mismatched=mismatched, missing=missing)
