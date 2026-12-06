"""What is in the backup store: backup sets, their manifests and verification records.

Layout inside any storage backend::

    backups/<backup_id>/database.dump.enc
    backups/<backup_id>/files.tar.gz.enc
    backups/<backup_id>/manifest.json        <- written last; marks the set complete
    verifications/<backup_id>/<started_at>.json
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from .crypto import Keyring
from .manifest import Manifest, load_manifest, parse_backup_id
from .retention import BackupRecord, VerificationState
from .storage import ObjectNotFoundError, Storage

BACKUPS = "backups/"
VERIFICATIONS = "verifications/"
MANIFEST_NAME = "manifest.json"


def manifest_key(backup_id: str) -> str:
    return f"{BACKUPS}{backup_id}/{MANIFEST_NAME}"


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""
    seconds: float = 0.0


@dataclass
class VerificationRecord:
    backup_id: str
    started_at: str
    finished_at: str
    passed: bool
    checks: list[CheckResult] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    rto_seconds: float | None = None
    rpo_seconds: float | None = None
    scratch_database: str | None = None
    host: str = ""
    brv_version: str = ""

    @property
    def failed_checks(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.passed]

    def to_json(self) -> bytes:
        return json.dumps(asdict(self), indent=2, sort_keys=True).encode()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VerificationRecord:
        checks = [CheckResult(**c) for c in data.pop("checks", [])]
        return cls(checks=checks, **data)


@dataclass
class BackupSummary:
    backup_id: str
    created_at: datetime
    complete: bool
    manifest: Manifest | None = None
    manifest_error: str | None = None
    last_verification: VerificationRecord | None = None
    keys: list[str] = field(default_factory=list)

    @property
    def state(self) -> VerificationState:
        if self.manifest_error:
            return VerificationState.FAILED
        if self.last_verification is None:
            return VerificationState.PENDING
        return (
            VerificationState.PASSED if self.last_verification.passed else VerificationState.FAILED
        )

    def to_record(self) -> BackupRecord:
        return BackupRecord(
            backup_id=self.backup_id,
            created_at=self.created_at,
            state=self.state,
            complete=self.complete,
        )


class Catalog:
    def __init__(self, storage: Storage, keyring: Keyring | None) -> None:
        self.storage = storage
        self.keyring = keyring

    def backup_ids(self) -> dict[str, list[str]]:
        groups: dict[str, list[str]] = {}
        for key in self.storage.list_keys(BACKUPS):
            parts = key.split("/")
            if len(parts) >= 3:
                groups.setdefault(parts[1], []).append(key)
        return groups

    def load_manifest(self, backup_id: str) -> Manifest:
        return load_manifest(self.storage.get_bytes(manifest_key(backup_id)), self.keyring)

    def verifications(self, backup_id: str) -> list[VerificationRecord]:
        records = []
        for key in self.storage.list_keys(f"{VERIFICATIONS}{backup_id}/"):
            try:
                records.append(
                    VerificationRecord.from_dict(json.loads(self.storage.get_bytes(key)))
                )
            except (ValueError, TypeError, ObjectNotFoundError):
                continue
        return sorted(records, key=lambda r: r.started_at)

    def save_verification(self, record: VerificationRecord) -> str:
        stamp = record.started_at.replace(":", "").replace("-", "").replace("+0000", "Z")
        key = f"{VERIFICATIONS}{record.backup_id}/{stamp}.json"
        self.storage.put_bytes(record.to_json(), key)
        return key

    def list_backups(self) -> list[BackupSummary]:
        """All backup sets, newest first."""
        summaries = []
        for backup_id, keys in self.backup_ids().items():
            try:
                created = parse_backup_id(backup_id)
            except ValueError:
                continue  # not ours
            complete = manifest_key(backup_id) in keys
            summary = BackupSummary(backup_id, created, complete, keys=sorted(keys))
            if complete:
                try:
                    summary.manifest = self.load_manifest(backup_id)
                    summary.created_at = summary.manifest.created
                except Exception as exc:  # noqa: BLE001 - any problem marks the set as failed
                    summary.manifest_error = str(exc)
                history = self.verifications(backup_id)
                summary.last_verification = history[-1] if history else None
            summaries.append(summary)
        return sorted(summaries, key=lambda s: (s.created_at, s.backup_id), reverse=True)

    def latest_complete(self) -> BackupSummary | None:
        return next((s for s in self.list_backups() if s.complete), None)

    def delete_backup(self, backup_id: str) -> None:
        """Delete the manifest first, so a half-deleted set is seen as incomplete."""
        keys = self.backup_ids().get(backup_id, [])
        mkey = manifest_key(backup_id)
        if mkey in keys:
            self.storage.delete(mkey)
        for key in keys:
            if key != mkey:
                self.storage.delete(key)
        for key in self.storage.list_keys(f"{VERIFICATIONS}{backup_id}/"):
            self.storage.delete(key)
