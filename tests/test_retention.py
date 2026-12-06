from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

from brv.retention import (
    BackupRecord,
    RetentionPolicy,
    VerificationState,
    deletions,
    plan_retention,
)

P = VerificationState.PASSED
F = VerificationState.FAILED
W = VerificationState.PENDING


def at(day: str, hour: int = 2) -> datetime:
    return datetime.fromisoformat(day).replace(hour=hour, tzinfo=UTC)


def rec(ts: datetime, state: VerificationState = P, complete: bool = True) -> BackupRecord:
    return BackupRecord(ts.strftime("%Y%m%dT%H%M%SZ"), ts, state, complete)


def daily_series(start: str, days: int, state: VerificationState = P) -> list[BackupRecord]:
    first = at(start)
    return [rec(first + timedelta(days=i), state) for i in range(days)]


def kept(decisions) -> set[str]:
    return {d.backup_id for d in decisions if d.keep}


def kept_days(decisions) -> list[date]:
    return sorted(d.created_at.date() for d in decisions if d.keep)


def test_empty_input() -> None:
    assert plan_retention([], RetentionPolicy(), at("2026-01-01")) == []


def test_daily_only_keeps_newest_n_days() -> None:
    backups = daily_series("2026-03-01", 20)
    plan = plan_retention(backups, RetentionPolicy(daily=7, weekly=0, monthly=0), at("2026-03-21"))
    assert kept_days(plan) == [date(2026, 3, d) for d in range(14, 21)]
    assert len(deletions(plan)) == 13


def test_newest_backup_of_each_day_wins() -> None:
    backups = [rec(at("2026-03-01", 1)), rec(at("2026-03-01", 13)), rec(at("2026-03-01", 23))]
    plan = plan_retention(backups, RetentionPolicy(daily=1, weekly=0, monthly=0), at("2026-03-02"))
    assert kept(plan) == {"20260301T230000Z"}


def test_output_sorted_newest_first_with_reasons() -> None:
    backups = daily_series("2026-03-01", 3)
    plan = plan_retention(
        list(reversed(backups)), RetentionPolicy(daily=2, weekly=0, monthly=0), at("2026-03-05")
    )
    assert [d.backup_id for d in plan] == sorted((b.backup_id for b in backups), reverse=True)
    assert plan[0].reasons == ("daily 2026-03-03",)
    assert plan[-1].reasons == ("outside retention policy",)


def test_full_gfs_over_a_year() -> None:
    backups = daily_series("2025-01-01", 365)
    policy = RetentionPolicy(daily=7, weekly=4, monthly=6, yearly=0)
    plan = plan_retention(backups, policy, at("2026-01-01"))
    days = kept_days(plan)
    # 7 dailies (Dec 25-31), weekly = Sundays of the 4 newest ISO weeks, month-ends of 6 months
    assert days[-7:] == [date(2025, 12, d) for d in range(25, 32)]
    for month_end in [
        date(2025, 7, 31),
        date(2025, 8, 31),
        date(2025, 9, 30),
        date(2025, 10, 31),
        date(2025, 11, 30),
    ]:
        assert month_end in days
    for sunday in [date(2025, 12, 14), date(2025, 12, 21)]:
        assert sunday in days
    # 7 daily + weekly W52(Dec 28) and W01-2026(Dec 31) already counted + 2 more Sundays
    # + 5 extra month-ends
    assert len(days) == 7 + 2 + 5


def test_iso_week_crosses_year_boundary() -> None:
    # 2024-12-30 and 2024-12-31 are in ISO week 2025-W01 together with 2025-01-01..05.
    backups = daily_series("2024-12-27", 10)  # Dec 27 .. Jan 5
    plan = plan_retention(backups, RetentionPolicy(daily=0, weekly=2, monthly=0), at("2025-01-06"))
    by_id = {d.backup_id: d for d in plan}
    assert kept_days(plan) == [date(2024, 12, 29), date(2025, 1, 5)]
    assert by_id["20250105T020000Z"].reasons == ("weekly 2025-W01",)
    assert by_id["20241229T020000Z"].reasons == ("weekly 2024-W52",)


def test_monthly_and_yearly_across_new_year() -> None:
    backups = daily_series("2024-11-15", 70)  # into late January 2025
    plan = plan_retention(
        backups, RetentionPolicy(daily=0, weekly=0, monthly=3, yearly=2), at("2025-02-01")
    )
    reasons = {d.created_at.date(): d.reasons for d in plan if d.keep}
    assert reasons[date(2024, 12, 31)] == ("monthly 2024-12", "yearly 2024")
    assert reasons[date(2024, 11, 30)] == ("monthly 2024-11",)
    assert reasons[max(reasons)] == ("monthly 2025-01", "yearly 2025")


def test_gaps_do_not_consume_daily_slots() -> None:
    # Backups stopped for two weeks; the 7 daily slots go to the last 7 days that HAVE backups.
    backups = daily_series("2026-05-01", 10) + daily_series("2026-05-25", 2)
    plan = plan_retention(backups, RetentionPolicy(daily=7, weekly=0, monthly=0), at("2026-05-27"))
    assert kept_days(plan) == [
        date(2026, 5, 6),
        date(2026, 5, 7),
        date(2026, 5, 8),
        date(2026, 5, 9),
        date(2026, 5, 10),
        date(2026, 5, 25),
        date(2026, 5, 26),
    ]


def test_pending_backups_are_never_deleted() -> None:
    backups = daily_series("2026-01-01", 30) + [rec(at("2025-06-01"), W)]
    plan = plan_retention(backups, RetentionPolicy(daily=3, weekly=0, monthly=0), at("2026-02-01"))
    old = next(d for d in plan if d.backup_id.startswith("20250601"))
    assert old.keep and old.reasons == ("verification not completed",)


def test_pending_backups_do_not_fill_slots() -> None:
    backups = [rec(at("2026-01-10"), W), rec(at("2026-01-09"), P), rec(at("2026-01-08"), P)]
    plan = plan_retention(backups, RetentionPolicy(daily=1, weekly=0, monthly=0), at("2026-01-11"))
    assert kept(plan) == {"20260110T020000Z", "20260109T020000Z"}


def test_failed_backups_deleted_only_when_newer_good_exists() -> None:
    backups = [rec(at("2026-01-10"), F), rec(at("2026-01-09"), P), rec(at("2026-01-08"), F)]
    plan = plan_retention(backups, RetentionPolicy(daily=5, weekly=0, monthly=0), at("2026-01-11"))
    by_id = {d.backup_id: d for d in plan}
    assert by_id["20260110T020000Z"].keep  # newest; nothing good is newer
    assert "kept until a newer good backup" in by_id["20260110T020000Z"].reasons[0]
    assert not by_id["20260108T020000Z"].keep
    assert by_id["20260109T020000Z"].keep


def test_failed_backups_never_fill_slots() -> None:
    backups = [rec(at("2026-01-10"), P), rec(at("2026-01-10", 3), F)]
    plan = plan_retention(backups, RetentionPolicy(daily=1, weekly=0, monthly=0), at("2026-01-11"))
    assert {d.backup_id: d.keep for d in plan} == {
        "20260110T030000Z": True,  # failed but no newer good backup
        "20260110T020000Z": True,  # the good one fills the daily slot
    }


def test_zero_policy_still_keeps_newest_good_backup() -> None:
    backups = daily_series("2026-01-01", 5)
    plan = plan_retention(
        backups, RetentionPolicy(daily=0, weekly=0, monthly=0, yearly=0), at("2026-02-01")
    )
    assert kept(plan) == {"20260105T020000Z"}
    assert plan[0].reasons == ("newest good backup (always kept)",)


def test_only_good_backup_survives_even_if_very_old() -> None:
    backups = [rec(at("2020-01-01"), P)] + daily_series("2026-01-01", 5, F)
    plan = plan_retention(backups, RetentionPolicy(daily=0, weekly=0, monthly=0), at("2026-02-01"))
    assert "20200101T020000Z" in kept(plan)
    # failed backups newer than the only good one are kept for investigation
    assert len(kept(plan)) == 6


def test_no_good_backups_deletes_nothing_good() -> None:
    backups = daily_series("2026-01-01", 3, F)
    plan = plan_retention(backups, RetentionPolicy(), at("2026-02-01"))
    assert deletions(plan) == []


def test_incomplete_backups_grace_period() -> None:
    now = at("2026-01-10", 12)
    running = rec(now - timedelta(hours=1), complete=False, state=W)
    stale = rec(now - timedelta(hours=30), complete=False, state=W)
    plan = plan_retention([running, stale], RetentionPolicy(), now)
    by_id = {d.backup_id: d for d in plan}
    assert by_id[running.backup_id].keep
    assert not by_id[stale.backup_id].keep
    assert "incomplete backup older than 24h" in by_id[stale.backup_id].reasons


def test_non_utc_timestamps_are_normalised() -> None:
    from datetime import timezone

    est = timezone(timedelta(hours=-5))
    # 22:00 on Jan 1 in UTC-5 is Jan 2 in UTC
    b = BackupRecord("x", datetime(2026, 1, 1, 22, tzinfo=est), P)
    plan = plan_retention([b], RetentionPolicy(daily=1, weekly=0, monthly=0), at("2026-01-03"))
    assert plan[0].reasons == ("daily 2026-01-02",)


def test_naive_timestamps_rejected() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        plan_retention(
            [BackupRecord("x", datetime(2026, 1, 1), P)], RetentionPolicy(), at("2026-01-02")
        )


def test_duplicate_ids_rejected() -> None:
    b = rec(at("2026-01-01"))
    with pytest.raises(ValueError, match="duplicate"):
        plan_retention([b, b], RetentionPolicy(), at("2026-01-02"))


@pytest.mark.parametrize(
    "kwargs", [{"daily": -1}, {"weekly": 1.5}, {"monthly": True}, {"incomplete_grace_hours": -1}]
)
def test_policy_validation(kwargs) -> None:
    with pytest.raises(ValueError):
        RetentionPolicy(**kwargs)


def test_leap_day_and_month_lengths() -> None:
    backups = daily_series("2024-02-27", 5)  # Feb 27, 28, 29, Mar 1, Mar 2
    plan = plan_retention(backups, RetentionPolicy(daily=0, weekly=0, monthly=2), at("2024-03-03"))
    assert kept_days(plan) == [date(2024, 2, 29), date(2024, 3, 2)]
