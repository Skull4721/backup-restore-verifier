from __future__ import annotations

import io
import os
import random
import tarfile
from pathlib import Path

import pytest

from brv.files import (
    FilesError,
    archive_members,
    choose_sample,
    compare_sample,
    create_archive,
    extract_archive,
    is_excluded,
    scan_directory,
)
from brv.manifest import sha256_file


def make_share(root: Path) -> None:
    (root / "a" / "b").mkdir(parents=True)
    (root / "top.txt").write_text("top")
    (root / "a" / "one.csv").write_text("1,2\n")
    (root / "a" / "b" / "deep.bin").write_bytes(os.urandom(5000))
    (root / "a" / "~$lock.docx").write_text("lock")
    (root / "cache").mkdir()
    (root / "cache" / "x.tmp").write_text("tmp")
    (root / "empty.txt").write_text("")


def test_is_excluded() -> None:
    assert is_excluded("a/~$x.docx", ["~$*"])
    assert is_excluded("cache/x.tmp", ["*.tmp"])
    assert is_excluded("cache", ["cache"])
    assert not is_excluded("a/b.txt", ["*.tmp"])


def test_scan_excludes_and_sorts(tmp_path: Path) -> None:
    make_share(tmp_path)
    result = scan_directory(tmp_path, ["~$*", "cache"])
    assert result.files == ["a/b/deep.bin", "a/one.csv", "empty.txt", "top.txt"]
    assert result.skipped == []


@pytest.mark.skipif(os.name == "nt", reason="symlinks need admin rights on Windows")
def test_scan_skips_symlinks(tmp_path: Path) -> None:
    share = tmp_path / "share"
    make_share(share)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("not part of the share")
    (share / "link-dir").symlink_to(outside)
    (share / "link-file").symlink_to(outside / "secret.txt")
    result = scan_directory(share)
    assert not any("secret" in f or "link" in f for f in result.files)
    assert sorted(result.skipped) == ["link-dir/ (symlink)", "link-file (not a regular file)"]


def test_scan_requires_directory(tmp_path: Path) -> None:
    with pytest.raises(FilesError):
        scan_directory(tmp_path / "missing")


def test_archive_inventory_matches_content(tmp_path: Path) -> None:
    share = tmp_path / "share"
    make_share(share)
    files = scan_directory(share).files + ["vanished.txt"]  # deleted between scan and archive
    archive = tmp_path / "f.tar.gz"
    inventory = create_archive(share, files, archive)
    assert sorted(inventory) == archive_members(archive) == scan_directory(share).files
    for rel, entry in inventory.items():
        assert (entry.sha256, entry.size) == sha256_file(share / rel)

    out = tmp_path / "restored"
    extract_archive(archive, out)
    result = compare_sample(out, inventory, sorted(inventory))
    assert result.ok and result.checked == len(inventory)


def test_compare_sample_detects_changes(tmp_path: Path) -> None:
    share = tmp_path / "share"
    make_share(share)
    inventory = create_archive(share, scan_directory(share).files, tmp_path / "f.tar.gz")
    (share / "top.txt").write_text("changed")
    (share / "a" / "one.csv").unlink()
    result = compare_sample(share, inventory, sorted(inventory))
    assert not result.ok
    assert result.mismatched == ["top.txt"]
    assert result.missing == ["a/one.csv"]


def test_extract_blocks_path_traversal(tmp_path: Path) -> None:
    evil = tmp_path / "evil.tar.gz"
    with tarfile.open(evil, "w:gz") as tar:
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"evil"))
    with pytest.raises(FilesError):
        extract_archive(evil, tmp_path / "out")
    assert not (tmp_path / "escaped.txt").exists()


def test_extract_corrupt_archive(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"not gzip")
    with pytest.raises(FilesError):
        extract_archive(bad, tmp_path / "out")


def test_choose_sample() -> None:
    paths = [f"f{i}" for i in range(50)]
    sample = choose_sample(paths, 10, random.Random(1))
    assert len(sample) == 10 and len(set(sample)) == 10 and sample == sorted(sample)
    assert choose_sample(paths, 500) == sorted(paths)
    assert choose_sample(paths, 0) == []
    assert choose_sample([], 5) == []


def test_archive_rejects_link_member(tmp_path):
    archive = tmp_path / "link.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        member = tarfile.TarInfo("linked")
        member.type = tarfile.SYMTYPE
        member.linkname = "other"
        tar.addfile(member)
    with pytest.raises(FilesError):
        extract_archive(archive, tmp_path / "output")
