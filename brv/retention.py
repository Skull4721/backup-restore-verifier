"""Grandfather-father-son (GFS) retention as a pure function.

``plan_retention`` takes a list of backups and a policy and returns a keep/delete decision
with human-readable reasons for every backup. It does no I/O, so every rule is covered by
plain unit tests.

Rules, in order of precedence:

1. A backup whose verification has not completed (``PENDING``) is always kept.
2. An incomplete backup (no manifest) is kept while it may still be in progress, then
   deleted after ``incomplete_grace_hours``.
3. Only backups that passed verification fill the daily/weekly/monthly/yearly slots.
   Each slot keeps the newest good backup in that period. Periods with no backups do
   not use up a slot, so a two-week outage does not wipe out older daily backups.
4. A failed backup is deleted once a newer good backup exists; until then it is kept
   for investigation.
5. Safety net: the newest good backup is always kept, whatever the policy says.

Days, ISO weeks, months and years are taken from the backup timestamp in UTC. Weeks are
ISO weeks, so 2024-12-30 belongs to week 2025-W01: the year boundary is handled by the
calendar rather than by special cases.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum


class VerificationState(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    PENDING = "pending"


@dataclass(frozen=True)
class RetentionPolicy:
    daily: int = 7
    weekly: int = 4
    monthly: int = 12
    yearly: int = 0
    incomplete_grace_hours: float = 24.0

    def __post_init__(self) -> None:
        for name in ("daily", "weekly", "monthly", "yearly"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"retention.{name} must be a whole number >= 0")
        if (
            type(self.incomplete_grace_hours) not in (float, int)
            or not math.isfinite(self.incomplete_grace_hours)
            or self.incomplete_grace_hours < 0
        ):
            raise ValueError("retention.incomplete_grace_hours must be >= 0")


@dataclass(frozen=True)
class BackupRecord:
    backup_id: str
    created_at: datetime
    state: VerificationState
    complete: bool = True


@dataclass(frozen=True)
class Decision:
    backup_id: str
    created_at: datetime
    keep: bool
    reasons: tuple[str, ...]


def _utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        raise ValueError("backup timestamps must be timezone-aware")
    return ts.astimezone(UTC)


_PERIODS: tuple[tuple[str, Callable[[datetime], Hashable], Callable[[datetime], str]], ...] = (
    ("daily", lambda t: t.date(), lambda t: t.strftime("%Y-%m-%d")),
    (
        "weekly",
        lambda t: t.isocalendar()[:2],
        lambda t: "{}-W{:02d}".format(*t.isocalendar()[:2]),
    ),
    ("monthly", lambda t: (t.year, t.month), lambda t: t.strftime("%Y-%m")),
    ("yearly", lambda t: t.year, lambda t: str(t.year)),
)


def plan_retention(
    backups: Iterable[BackupRecord], policy: RetentionPolicy, now: datetime
) -> list[Decision]:
    """Decide which backups to keep. Returns decisions sorted newest first."""
    now = _utc(now)
    ordered = sorted(backups, key=lambda b: (_utc(b.created_at), b.backup_id), reverse=True)
    ids = [b.backup_id for b in ordered]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate backup ids")

    reasons: dict[str, list[str]] = {b.backup_id: [] for b in ordered}
    keep: dict[str, bool] = {b.backup_id: False for b in ordered}
    good = [b for b in ordered if b.complete and b.state is VerificationState.PASSED]

    for period, bucket_of, label_of in _PERIODS:
        limit = getattr(policy, period)
        seen: set[Hashable] = set()
        for backup in good:
            if len(seen) >= limit:
                break
            ts = _utc(backup.created_at)
            bucket = bucket_of(ts)
            if bucket in seen:
                continue
            seen.add(bucket)
            keep[backup.backup_id] = True
            reasons[backup.backup_id].append(f"{period} {label_of(ts)}")

    if good and not keep[good[0].backup_id]:
        keep[good[0].backup_id] = True
        reasons[good[0].backup_id].append("newest good backup (always kept)")

    newest_good_ts = _utc(good[0].created_at) if good else None
    grace = timedelta(hours=policy.incomplete_grace_hours)

    for backup in ordered:
        bid = backup.backup_id
        ts = _utc(backup.created_at)
        if not backup.complete:
            if now - ts < grace:
                keep[bid] = True
                reasons[bid].append("incomplete, may still be running")
            else:
                reasons[bid].append(
                    f"incomplete backup older than {policy.incomplete_grace_hours:g}h"
                )
        elif backup.state is VerificationState.PENDING:
            keep[bid] = True
            reasons[bid].append("verification not completed")
        elif backup.state is VerificationState.FAILED:
            if newest_good_ts is not None and newest_good_ts > ts:
                reasons[bid].append("verification failed and a newer good backup exists")
            else:
                keep[bid] = True
                reasons[bid].append("verification failed; kept until a newer good backup exists")
        elif not keep[bid]:
            reasons[bid].append("outside retention policy")

    return [
        Decision(
            backup_id=b.backup_id,
            created_at=b.created_at,
            keep=keep[b.backup_id],
            reasons=tuple(reasons[b.backup_id]),
        )
        for b in ordered
    ]


def deletions(decisions: Iterable[Decision]) -> list[str]:
    return [d.backup_id for d in decisions if not d.keep]
