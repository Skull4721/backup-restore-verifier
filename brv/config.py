"""Configuration: a YAML file for settings, environment variables for secrets.

Secrets never live in the YAML file. Instead the file names the environment variable
that holds each secret (``password_env: BRV_PG_PASSWORD``), so the config can be
committed or shared safely.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .crypto import KeyConfigError, Keyring, parse_keys
from .retention import RetentionPolicy

DEFAULT_CONFIG_PATHS = ("brv.yaml", "brv.yml")


class ConfigError(Exception):
    """Raised for invalid or missing configuration."""


@dataclass(frozen=True)
class PostgresConfig:
    host: str = "localhost"
    port: int = 5432
    user: str = "postgres"
    database: str = "postgres"
    maintenance_db: str = "postgres"
    password_env: str | None = "BRV_PG_PASSWORD"  # noqa: S105 - env var name
    bin_dir: str = "/usr/lib/postgresql/16/bin"
    timeout_seconds: int = 3600
    extra_dump_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilesConfig:
    path: str | None = None
    exclude: tuple[str, ...] = ()


@dataclass(frozen=True)
class LocalStorageConfig:
    path: str = "./backup-store"


@dataclass(frozen=True)
class S3StorageConfig:
    bucket: str = ""
    prefix: str = ""
    region: str | None = None
    endpoint_url: str | None = None


@dataclass(frozen=True)
class StorageConfig:
    backend: str = "local"
    local: LocalStorageConfig = field(default_factory=LocalStorageConfig)
    s3: S3StorageConfig = field(default_factory=S3StorageConfig)


@dataclass(frozen=True)
class EncryptionConfig:
    keys_env: str = "BRV_KEYS"
    key_file: str | None = None
    active_key_id: str | None = None
    active_key_id_env: str = "BRV_ACTIVE_KEY_ID"


@dataclass(frozen=True)
class SanityCheck:
    """A SQL query that must return a single value meeting the expectation."""

    name: str
    sql: str
    expect_equals: Any = None
    expect_min: float | None = None
    expect_max: float | None = None


@dataclass(frozen=True)
class VerificationConfig:
    sample_files: int = 20
    sanity_checks: tuple[SanityCheck, ...] = ()
    rpo_target_hours: float | None = 26.0
    rto_target_minutes: float | None = None
    scratch_prefix: str = "brv_verify_"


@dataclass(frozen=True)
class WebhookConfig:
    url_env: str = "BRV_WEBHOOK_URL"
    timeout_seconds: int = 10


@dataclass(frozen=True)
class EmailConfig:
    smtp_host: str = "localhost"
    smtp_port: int = 587
    starttls: bool = True
    username: str | None = None
    password_env: str | None = "BRV_SMTP_PASSWORD"  # noqa: S105 - env var name
    sender: str = "brv@localhost"
    recipients: tuple[str, ...] = ()


@dataclass(frozen=True)
class NotificationConfig:
    on_success: bool = False
    webhook: WebhookConfig | None = None
    email: EmailConfig | None = None


@dataclass(frozen=True)
class Config:
    postgres: PostgresConfig = field(default_factory=PostgresConfig)
    files: FilesConfig = field(default_factory=FilesConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    encryption: EncryptionConfig = field(default_factory=EncryptionConfig)
    retention: RetentionPolicy = field(default_factory=RetentionPolicy)
    verification: VerificationConfig = field(default_factory=VerificationConfig)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)
    base_dir: Path = field(default_factory=Path.cwd)

    def resolve_path(self, value: str) -> Path:
        """Resolve a path from the config file relative to the config file's folder."""
        path = Path(value).expanduser()
        return path if path.is_absolute() else (self.base_dir / path)


def _section(raw: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = raw.get(name) or {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"'{name}' must be a mapping")
    return value


def _build(cls: type, data: Mapping[str, Any], where: str) -> Any:
    allowed = set(cls.__dataclass_fields__)
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"unknown setting(s) in {where}: {', '.join(sorted(unknown))}")
    converted = {k: tuple(v) if isinstance(v, list) else v for k, v in data.items()}
    try:
        return cls(**converted)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"invalid {where}: {exc}") from exc


def parse_config(raw: Mapping[str, Any], base_dir: Path) -> Config:
    known = {
        "postgres",
        "files",
        "storage",
        "encryption",
        "retention",
        "verification",
        "notifications",
    }
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"unknown top-level setting(s): {', '.join(sorted(unknown))}")

    storage_raw = dict(_section(raw, "storage"))
    storage = StorageConfig(
        backend=str(storage_raw.pop("backend", "local")),
        local=_build(LocalStorageConfig, storage_raw.pop("local", None) or {}, "storage.local"),
        s3=_build(S3StorageConfig, storage_raw.pop("s3", None) or {}, "storage.s3"),
    )
    if storage_raw:
        raise ConfigError(f"unknown setting(s) in storage: {', '.join(sorted(storage_raw))}")
    if storage.backend not in ("local", "s3"):
        raise ConfigError("storage.backend must be 'local' or 's3'")
    if storage.backend == "s3" and not storage.s3.bucket:
        raise ConfigError("storage.s3.bucket is required when backend is 's3'")

    verification_raw = dict(_section(raw, "verification"))
    checks_raw = verification_raw.pop("sanity_checks", None) or []
    if not isinstance(checks_raw, list):
        raise ConfigError("verification.sanity_checks must be a list")
    checks = tuple(
        _build(SanityCheck, c, f"verification.sanity_checks[{i}]") for i, c in enumerate(checks_raw)
    )
    for check in checks:
        if check.expect_equals is None and check.expect_min is None and check.expect_max is None:
            raise ConfigError(
                f"sanity check {check.name!r} needs expect_equals, expect_min or expect_max"
            )
    verification = _build(
        VerificationConfig, {**verification_raw, "sanity_checks": checks}, "verification"
    )
    import math

    for target in (verification.rpo_target_hours, verification.rto_target_minutes):
        if target is not None and (
            type(target) not in (float, int) or not math.isfinite(target) or target < 0
        ):
            raise ConfigError("recovery targets must be finite nonnegative numbers")
    if type(verification.sample_files) is not int or verification.sample_files < 0:
        raise ConfigError("verification.sample_files must be >= 0")

    notif_raw = dict(_section(raw, "notifications"))
    webhook_raw = notif_raw.pop("webhook", None)
    email_raw = notif_raw.pop("email", None)
    if type(notif_raw.get("on_success", False)) is not bool:
        raise ConfigError("on_success must be boolean")
    notifications = NotificationConfig(
        on_success=bool(notif_raw.pop("on_success", False)),
        webhook=_build(WebhookConfig, webhook_raw, "notifications.webhook")
        if webhook_raw is not None
        else None,
        email=_build(EmailConfig, email_raw, "notifications.email") if email_raw else None,
    )
    if notif_raw:
        raise ConfigError(f"unknown setting(s) in notifications: {', '.join(sorted(notif_raw))}")

    retention = _build(RetentionPolicy, _section(raw, "retention"), "retention")

    return Config(
        postgres=_build(PostgresConfig, _section(raw, "postgres"), "postgres"),
        files=_build(FilesConfig, _section(raw, "files"), "files"),
        storage=storage,
        encryption=_build(EncryptionConfig, _section(raw, "encryption"), "encryption"),
        retention=retention,
        verification=verification,
        notifications=notifications,
        base_dir=base_dir,
    )


def find_config_path(explicit: str | None = None, env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if explicit:
        path = Path(explicit)
    elif env.get("BRV_CONFIG"):
        path = Path(env["BRV_CONFIG"])
    else:
        for candidate in DEFAULT_CONFIG_PATHS:
            if Path(candidate).exists():
                path = Path(candidate)
                break
        else:
            raise ConfigError(
                "no config file found: pass --config, set BRV_CONFIG, or create brv.yaml "
                "(see brv.example.yaml)"
            )
    if not path.exists():
        raise ConfigError(f"config file not found: {path}")
    return path


def load_config(path: Path) -> Config:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"could not parse {path}") from exc
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{path} must contain a YAML mapping")
    return parse_config(raw, base_dir=path.resolve().parent)


def load_keyring(cfg: Config, env: Mapping[str, str] | None = None) -> Keyring:
    """Build the keyring from the env var and/or key file named in the config."""
    env = os.environ if env is None else env
    enc = cfg.encryption
    keys: dict[str, bytes] = {}
    try:
        if enc.key_file:
            key_path = cfg.resolve_path(enc.key_file)
            if not key_path.exists():
                raise ConfigError(f"key file not found: {key_path}")
            keys.update(parse_keys(key_path.read_text(encoding="utf-8")))
        env_value = env.get(enc.keys_env, "")
        if env_value:
            for key_id, key in parse_keys(env_value).items():
                if key_id in keys and keys[key_id] != key:
                    raise ConfigError(f"key {key_id!r} differs between key file and environment")
                keys[key_id] = key
        if not keys:
            raise ConfigError(
                f"no encryption keys: set {enc.keys_env} or encryption.key_file "
                "(generate one with 'brv keygen')"
            )
        active = env.get(enc.active_key_id_env) or enc.active_key_id or next(iter(keys))
        return Keyring(keys=keys, active_key_id=active)
    except KeyConfigError as exc:
        raise ConfigError(str(exc)) from exc


def pg_password(cfg: Config, env: Mapping[str, str] | None = None) -> str | None:
    env = os.environ if env is None else env
    if cfg.postgres.password_env:
        return env.get(cfg.postgres.password_env) or None
    return None
