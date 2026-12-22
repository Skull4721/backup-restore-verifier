"""Backup manifest: what was backed up, with checksums, sizes, row counts and timings.

The manifest is signed with an HMAC derived from the encryption key, so changing a
checksum or row count in the stored manifest is detected just like changing an artifact.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from .crypto import Keyring, sign, verify_signature

MANIFEST_FORMAT = "brv-manifest/1"
BACKUP_ID_FORMAT = "%Y%m%dT%H%M%SZ"


class ManifestError(Exception):
    """Raised when a manifest is malformed or its signature does not match."""


def new_backup_id(now: datetime) -> str:
    return now.astimezone(UTC).strftime(BACKUP_ID_FORMAT)


def parse_backup_id(backup_id: str) -> datetime:
    """Backup IDs are UTC timestamps, optionally with a '-N' suffix for same-second runs."""
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]+)?", backup_id):
        raise ValueError("invalid backup ID")
    return datetime.strptime(backup_id.split("-")[0], BACKUP_ID_FORMAT).replace(tzinfo=UTC)


def sha256_stream(src: BinaryIO, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while chunk := src.read(chunk_size):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def sha256_file(path: Path) -> tuple[str, int]:
    with Path(path).open("rb") as fh:
        return sha256_stream(fh)


@dataclass
class Artifact:
    name: str
    kind: str
    key: str
    size: int
    sha256: str
    plain_size: int
    plain_sha256: str


@dataclass
class FileEntry:
    sha256: str
    size: int


@dataclass
class Manifest:
    backup_id: str
    created_at: str
    completed_at: str
    key_id: str
    source: dict[str, Any] = field(default_factory=dict)
    tool_versions: dict[str, str] = field(default_factory=dict)
    timings: dict[str, float] = field(default_factory=dict)
    artifacts: list[Artifact] = field(default_factory=list)
    row_counts: dict[str, int] = field(default_factory=dict)
    files: dict[str, FileEntry] = field(default_factory=dict)
    format: str = MANIFEST_FORMAT

    def artifact(self, name: str) -> Artifact | None:
        return next((a for a in self.artifacts if a.name == name), None)

    @property
    def created(self) -> datetime:
        return datetime.fromisoformat(self.created_at)

    @property
    def total_size(self) -> int:
        return sum(a.size for a in self.artifacts)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Manifest:
        if data.get("format") != MANIFEST_FORMAT:
            raise ManifestError(f"unsupported manifest format {data.get('format')!r}")
        try:
            return cls(
                backup_id=data["backup_id"],
                created_at=data["created_at"],
                completed_at=data["completed_at"],
                key_id=data["key_id"],
                source=dict(data.get("source", {})),
                tool_versions=dict(data.get("tool_versions", {})),
                timings={k: float(v) for k, v in data.get("timings", {}).items()},
                artifacts=[Artifact(**a) for a in data.get("artifacts", [])],
                row_counts={k: int(v) for k, v in data.get("row_counts", {}).items()},
                files={k: FileEntry(**v) for k, v in data.get("files", {}).items()},
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ManifestError(f"malformed manifest: {exc}") from exc


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def dump_manifest(manifest: Manifest, keyring: Keyring) -> bytes:
    """Serialise and sign a manifest with the key it names."""
    body = manifest.to_dict()
    signature = sign(_canonical(body), keyring.get(manifest.key_id))
    return json.dumps({**body, "signature": signature}, indent=2, sort_keys=True).encode()


def load_manifest(raw: bytes, keyring: Keyring | None) -> Manifest:
    """Parse a manifest. When a keyring is given, the signature must match."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError("manifest must be a JSON object")
    signature = data.pop("signature", None)
    manifest = Manifest.from_dict(data)
    if keyring is not None:
        if not isinstance(signature, str):
            raise ManifestError("manifest is not signed")
        if not verify_signature(_canonical(data), keyring.get(manifest.key_id), signature):
            raise ManifestError("manifest signature does not match (manifest was modified)")
    return manifest
