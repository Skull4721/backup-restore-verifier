from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import MagicMock

import pytest

from brv.catalog import BackupSummary, CheckResult, VerificationRecord
from brv.config import Config, EmailConfig, NotificationConfig, SanityCheck, WebhookConfig
from brv.manifest import Artifact, Manifest
from brv.notify import Alert, EmailNotifier, WebhookNotifier, build_notifiers, dispatch
from brv.report import human_bytes, render_report
from brv.retention import Decision
from brv.verify import compare_row_counts, evaluate_sanity, format_duration, scratch_db_name

# ------------------------------------------------------------------ pure verify helpers


def test_compare_row_counts() -> None:
    assert compare_row_counts({"a": 1}, {"a": 1}) == []
    problems = compare_row_counts({"a": 1, "b": 2, "c": 3}, {"a": 1, "b": 5, "d": 0})
    assert problems == [
        "b: expected 2 rows, got 5",
        "c: missing after restore (expected 3 rows)",
        "d: not in manifest (0 rows)",
    ]


@pytest.mark.parametrize(
    ("check", "value", "ok"),
    [
        (SanityCheck("n", "q", expect_equals=0), 0, True),
        (SanityCheck("n", "q", expect_equals=0), 1, False),
        (SanityCheck("n", "q", expect_equals=10), Decimal("10.0"), True),
        (SanityCheck("n", "q", expect_equals="ok"), "ok", True),
        (SanityCheck("n", "q", expect_equals="ok"), "bad", False),
        (SanityCheck("n", "q", expect_min=1), 1, True),
        (SanityCheck("n", "q", expect_min=1), 0, False),
        (SanityCheck("n", "q", expect_max=5), 6.5, False),
        (SanityCheck("n", "q", expect_min=1, expect_max=5), 3, True),
        (SanityCheck("n", "q", expect_min=1), None, False),
        (SanityCheck("n", "q", expect_min=1), True, False),
        (SanityCheck("n", "q", expect_min=1), "7", False),
    ],
)
def test_evaluate_sanity(check: SanityCheck, value, ok: bool) -> None:
    assert evaluate_sanity(check, value)[0] is ok


def test_scratch_db_name() -> None:
    name = scratch_db_name("brv_verify_", "20260102T030405Z-2", token="abcd1234")
    assert name == "brv_verify_20260102t030405z2_abcd1234"
    assert len(scratch_db_name("p" * 60, "20260102T030405Z")) == 63
    assert scratch_db_name("x_", "id") != scratch_db_name("x_", "id")


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (None, "-"),
        (0.25, "0.2s"),
        (59.9, "59.9s"),
        (61, "1m 01s"),
        (3725, "1h 02m"),
        (3 * 86400 + 7200, "3d 2h"),
    ],
)
def test_format_duration(seconds, text: str) -> None:
    assert format_duration(seconds) == text


def test_human_bytes() -> None:
    assert human_bytes(10) == "10 B"
    assert human_bytes(2048) == "2.0 KB"
    assert human_bytes(5 * 1024**3) == "5.0 GB"
    assert human_bytes(3 * 1024**5) == "3072.0 TB"


# ------------------------------------------------------------------ notifiers

ALERT = Alert("verification_failed", "Restore test FAILED", "1/2 checks", details={"x": "boom"})


def test_alert_text() -> None:
    assert ALERT.as_text() == "Restore test FAILED\n\n1/2 checks\n\n- x: boom"


def test_webhook_posts_json(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data)
        captured["timeout"] = timeout
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    WebhookNotifier("https://hooks.example.test/abc", timeout=3).send(ALERT)
    assert captured["url"] == "https://hooks.example.test/abc"
    assert captured["timeout"] == 3
    assert captured["body"]["event"] == "verification_failed"
    assert captured["body"]["ok"] is False
    assert "Restore test FAILED" in captured["body"]["text"]


def test_webhook_rejects_non_http() -> None:
    with pytest.raises(ValueError):
        WebhookNotifier("file:///etc/passwd")


def test_email_notifier(monkeypatch: pytest.MonkeyPatch) -> None:
    smtp = MagicMock()
    smtp_cls = MagicMock(return_value=smtp)
    smtp.__enter__.return_value = smtp
    monkeypatch.setattr("smtplib.SMTP", smtp_cls)
    cfg = EmailConfig(
        smtp_host="mail.test",
        smtp_port=2525,
        username="u",
        sender="brv@test",
        recipients=("it@test", "boss@test"),
    )
    EmailNotifier(cfg, "pw").send(ALERT)
    smtp_cls.assert_called_once_with("mail.test", 2525, timeout=30)
    smtp.starttls.assert_called_once()
    smtp.login.assert_called_once_with("u", "pw")
    msg = smtp.send_message.call_args.args[0]
    assert msg["Subject"] == "[brv] Restore test FAILED"
    assert msg["To"] == "it@test, boss@test"
    with pytest.raises(ValueError, match="recipients"):
        EmailNotifier(EmailConfig(), None)


def test_dispatch_collects_errors_and_respects_on_success() -> None:
    good, bad = MagicMock(), MagicMock()
    good.name, bad.name = "good", "bad"
    bad.send.side_effect = RuntimeError("down")
    errors = dispatch(ALERT, [bad, good])
    assert errors == ["bad notification failed: RuntimeError"]
    good.send.assert_called_once_with(ALERT)

    ok_alert = Alert("verification_passed", "ok", "fine", ok=True)
    good.reset_mock()
    assert dispatch(ok_alert, [good]) == []
    good.send.assert_not_called()
    dispatch(ok_alert, [good], on_success=True)
    good.send.assert_called_once()


def test_build_notifiers() -> None:
    cfg = Config(
        notifications=NotificationConfig(
            webhook=WebhookConfig(url_env="HOOK"),
            email=EmailConfig(recipients=("a@test",), password_env="PW"),
        )
    )
    notifiers = build_notifiers(cfg, {"HOOK": "https://h.test/x", "PW": "p"})
    assert [n.name for n in notifiers] == ["webhook", "email"]
    assert [n.name for n in build_notifiers(cfg, {})] == ["email"]
    assert build_notifiers(Config(), {}) == []


# ------------------------------------------------------------------ report


def test_render_report_escapes_and_summarises() -> None:
    now = datetime(2026, 3, 2, 12, tzinfo=UTC)
    manifest = Manifest(
        backup_id="20260302T020000Z",
        created_at=(now - timedelta(hours=10)).isoformat(),
        completed_at=now.isoformat(),
        key_id="k1",
        artifacts=[Artifact("database", "pg_dump_custom", "k", 2048, "a", 1, "b")],
        row_counts={"shop.t": 12},
    )
    record = VerificationRecord(
        backup_id="20260302T020000Z",
        started_at=now.isoformat(),
        finished_at=now.isoformat(),
        passed=False,
        checks=[
            CheckResult("row counts", False, "<script>alert(1)</script>", 0.5),
            CheckResult("decrypt", True, "ok"),
        ],
        rto_seconds=42.0,
        rpo_seconds=36000.0,
    )
    good = BackupSummary(
        "20260302T020000Z", manifest.created, True, manifest, last_verification=record
    )
    incomplete = BackupSummary("20260301T020000Z", now - timedelta(days=1), False)
    html = render_report(
        [good, incomplete],
        [record],
        [Decision("20260301T020000Z", incomplete.created_at, False, ("stale",))],
        storage="local:/x",
        now=now,
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "Failed" in html and "Incomplete" in html
    assert "delete on next prune" in html
    assert "10h 00m old" in html
    assert "1/2 checks passed" in html


def test_render_report_empty() -> None:
    html = render_report([], [], [], storage="local:/x", now=datetime(2026, 1, 1, tzinfo=UTC))
    assert "Nothing yet." in html and "never" in html
