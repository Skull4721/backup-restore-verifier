"""S3-compatible backend (AWS S3, Backblaze B2, Wasabi, MinIO, ...).

S3 objects become visible only when a PUT or multipart upload completes, so a crashed
upload never leaves a half-written object behind. boto3's managed transfer aborts the
multipart upload on error. On top of that, the backup writes its manifest last, so a
backup set is only considered complete once every artifact is in place.

Credentials come from the standard AWS sources (environment variables, profile, or
instance role), never from the brv config file.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import ObjectNotFoundError, Storage, StorageError, validate_key


class S3Storage(Storage):
    name = "s3"

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        region: str | None = None,
        endpoint_url: str | None = None,
        client: Any | None = None,
    ) -> None:
        import boto3  # imported lazily so local-only installs start fast

        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self.client = client or boto3.client("s3", region_name=region, endpoint_url=endpoint_url)

    def _key(self, key: str) -> str:
        return self.prefix + validate_key(key)

    @staticmethod
    def _is_missing(exc: Exception) -> bool:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        return code in ("404", "NoSuchKey", "NotFound")

    def put_file(self, local_path: Path, key: str) -> None:
        try:
            self.client.upload_file(str(local_path), self.bucket, self._key(key))
        except Exception as exc:
            raise StorageError(f"upload of {key} failed: {exc}") from exc

    def put_bytes(self, data: bytes, key: str) -> None:
        try:
            self.client.put_object(Bucket=self.bucket, Key=self._key(key), Body=data)
        except Exception as exc:
            raise StorageError(f"upload of {key} failed: {exc}") from exc

    def get_file(self, key: str, local_path: Path) -> None:
        try:
            self.client.download_file(self.bucket, self._key(key), str(local_path))
        except Exception as exc:
            Path(local_path).unlink(missing_ok=True)
            if self._is_missing(exc):
                raise ObjectNotFoundError(key) from exc
            raise StorageError(f"download of {key} failed: {exc}") from exc

    def get_bytes(self, key: str) -> bytes:
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=self._key(key))
        except Exception as exc:
            if self._is_missing(exc):
                raise ObjectNotFoundError(key) from exc
            raise StorageError(f"download of {key} failed: {exc}") from exc
        return response["Body"].read()

    def list_keys(self, prefix: str = "") -> list[str]:
        paginator = self.client.get_paginator("list_objects_v2")
        keys: list[str] = []
        try:
            for page in paginator.paginate(Bucket=self.bucket, Prefix=self.prefix + prefix):
                for obj in page.get("Contents", []):
                    keys.append(obj["Key"][len(self.prefix) :])
        except Exception as exc:
            raise StorageError(f"listing {prefix!r} failed: {exc}") from exc
        return sorted(keys)

    def delete(self, key: str) -> None:
        try:
            self.client.delete_object(Bucket=self.bucket, Key=self._key(key))
        except Exception as exc:
            raise StorageError(f"delete of {key} failed: {exc}") from exc

    def describe(self) -> str:
        return f"s3://{self.bucket}/{self.prefix}"
