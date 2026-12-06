from __future__ import annotations

from ..config import Config
from .base import ObjectNotFoundError, Storage, StorageError, validate_key
from .local import LocalStorage
from .s3 import S3Storage


def open_storage(cfg: Config) -> Storage:
    if cfg.storage.backend == "s3":
        s3 = cfg.storage.s3
        return S3Storage(
            bucket=s3.bucket, prefix=s3.prefix, region=s3.region, endpoint_url=s3.endpoint_url
        )
    return LocalStorage(cfg.resolve_path(cfg.storage.local.path))


__all__ = [
    "LocalStorage",
    "ObjectNotFoundError",
    "S3Storage",
    "Storage",
    "StorageError",
    "open_storage",
    "validate_key",
]
