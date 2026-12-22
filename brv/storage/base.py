"""Storage backend interface.

Keys are '/'-separated relative paths such as ``backups/20261205T020000Z/manifest.json``.
Every write must be atomic: a reader either sees the complete object or nothing.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class StorageError(Exception):
    """Raised when a storage operation fails."""


class ObjectNotFoundError(StorageError):
    """Raised when a key does not exist."""


def validate_key(key: str) -> str:
    """Reject keys that could escape the storage root or are ambiguous."""
    if not key or ":" in key or "\x00" in key or key.startswith("/") or "\\" in key:
        raise StorageError(f"invalid storage key: {key!r}")
    if any(part in ("", ".", "..") for part in key.split("/")):
        raise StorageError(f"invalid storage key: {key!r}")
    return key


class Storage(ABC):
    """Minimal object-store interface implemented by the local and S3 backends."""

    name: str = "storage"

    @abstractmethod
    def put_file(self, local_path: Path, key: str) -> None:
        """Upload a local file atomically."""

    @abstractmethod
    def get_file(self, key: str, local_path: Path) -> None:
        """Download ``key`` to ``local_path``. Raises ObjectNotFoundError."""

    @abstractmethod
    def put_bytes(self, data: bytes, key: str) -> None:
        """Store a small object atomically."""

    @abstractmethod
    def get_bytes(self, key: str) -> bytes:
        """Read a small object. Raises ObjectNotFoundError."""

    @abstractmethod
    def list_keys(self, prefix: str = "") -> list[str]:
        """Return all keys starting with ``prefix``, sorted."""

    @abstractmethod
    def delete(self, key: str) -> None:
        """Delete ``key``. Deleting a missing key is not an error."""

    @abstractmethod
    def describe(self) -> str:
        """Human-readable location, for logs and reports."""

    def exists(self, key: str) -> bool:
        return key in self.list_keys(key)
