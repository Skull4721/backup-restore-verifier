"""Static HTML status report of recent backups and verifications.

The page is a single self-contained file (inline CSS, no JavaScript, no external assets)
so it can be emailed, dropped on a file share, or served by any web server.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from html import escape

from . import __version__
from .catalog import BackupSummary, VerificationRecord
from .retention import Decision, VerificationState
from .verify import format_duration


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"  # pragma: no cover


_STATE_LABEL = {
    VerificationState.PASSED: ("pass", "Verified"),
    VerificationState.FAILED: ("fail", "Failed"),
    VerificationState.PENDING: ("pending", "Not verified"),
}

CSS = """
:root { --bg:#f6f7f9; --card:#fff; --ink:#1d2433; --muted:#5d6678; --line:#e3e6ec;
        --pass:#137a3f; --pass-bg:#e5f5eb; --fail:#b42318; --fail-bg:#fdecea;
        --pend:#8a5a00; --pend-bg:#fff4dc; }
* { box-sizing:border-box; }
body { margin:0; font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
       background:var(--bg); color:var(--ink); }
header { background:#1d2433; color:#fff; padding:20px 32px; }
header h1 { margin:0; font-size:20px; font-weight:600; }
header p { margin:4px 0 0; color:#c4cad6; font-size:13px; }
main { max-width:1180px; margin:0 auto; padding:24px 32px 48px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:16px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px; }
.card .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
.card .value { font-size:24px; font-weight:600; margin-top:4px; }
.card .sub { overflow-wrap:anywhere; color:var(--muted); font-size:13px; }
.card.bad { border-color:#f1b5ae; background:var(--fail-bg); }
.card.good { border-color:#b5e0c4; }
h2 { font-size:16px; margin:32px 0 12px; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line);
        border-radius:10px; overflow:hidden; font-size:14px; }
th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line);
         vertical-align:top; }
th { background:#eef0f4; font-weight:600; font-size:12px; color:var(--muted);
     text-transform:uppercase; letter-spacing:.03em; }
tr:last-child td { border-bottom:none; }
td.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
td.nowrap { white-space:nowrap; }
code { overflow-wrap:anywhere; font:13px ui-monospace,SFMono-Regular,Consolas,monospace; }
.badge { display:inline-block; padding:1px 9px; border-radius:999px; font-size:12px;
         font-weight:600; }
.badge.pass { color:var(--pass); background:var(--pass-bg); }
.badge.fail { color:var(--fail); background:var(--fail-bg); }
.badge.pending { color:var(--pend); background:var(--pend-bg); }
.muted { color:var(--muted); }
details { margin-top:4px; }
summary { cursor:pointer; color:var(--muted); font-size:13px; }
ul.checks { list-style:none; margin:6px 0 0; padding:0; }
ul.checks li { padding:2px 0; font-size:13px; }
ul.checks .ok { color:var(--pass); font-weight:600; }
ul.checks .no { color:var(--fail); font-weight:600; }
footer { color:var(--muted); font-size:12px; margin-top:32px; }
"""


def _badge(state: VerificationState) -> str:
    cls, label = _STATE_LABEL[state]
    return f'<span class="badge {cls}">{label}</span>'


def _ts(value: str | datetime) -> str:
    dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _checks_html(record: VerificationRecord) -> str:
    items = []
    for c in record.checks:
        mark = '<span class="ok">PASS</span>' if c.passed else '<span class="no">FAIL</span>'
        timing = f' <span class="muted">({c.seconds:.2f}s)</span>' if c.seconds else ""
        items.append(
            f"<li>{mark} {escape(c.name)}{timing}"
            f' <span class="muted">{escape(c.detail)}</span></li>'
        )
    return f'<ul class="checks">{"".join(items)}</ul>'


def render_report(
    backups: Sequence[BackupSummary],
    verifications: Sequence[VerificationRecord],
    decisions: Sequence[Decision],
    *,
    storage: str,
    now: datetime,
    rpo_target_hours: float | None = 26.0,
) -> str:
    complete = [b for b in backups if b.complete]
    latest = complete[0] if complete else None
    last_ver = max(verifications, key=lambda r: r.started_at, default=None)
    keep = {d.backup_id: d for d in decisions}

    cards = []
    if latest is not None:
        age = (now - latest.created_at).total_seconds()
        cards.append(
            (
                "Newest backup",
                format_duration(age) + " old",
                _ts(latest.created_at),
                rpo_target_hours is not None and age > rpo_target_hours * 3600,
            )
        )
    else:
        cards.append(("Newest backup", "none", "no complete backups", True))
    if last_ver is not None:
        cards.append(
            (
                "Last restore test",
                "Passed" if last_ver.passed else "Failed",
                f"{last_ver.backup_id} at {_ts(last_ver.started_at)}",
                not last_ver.passed,
            )
        )
        last_good = max(
            (r for r in verifications if r.passed and r.rto_seconds is not None),
            key=lambda r: r.started_at,
            default=None,
        )
        cards.append(
            (
                "Measured restore time",
                format_duration(last_good.rto_seconds) if last_good else "-",
                f"last successful restore test ({last_good.backup_id})"
                if last_good
                else "no successful restore test yet",
                last_good is None,
            )
        )
    else:
        cards.append(("Last restore test", "never", "no signed results yet", True))
    total = sum(b.manifest.total_size for b in complete if b.manifest)
    cards.append(("Stored backups", str(len(complete)), human_bytes(total) + " encrypted", False))

    card_html = "".join(
        f'<div class="card {"bad" if bad else "good"}"><div class="label">{escape(label)}</div>'
        f'<div class="value">{escape(value)}</div><div class="sub">{escape(sub)}</div></div>'
        for label, value, sub, bad in cards
    )

    rows = []
    for b in backups:
        m = b.manifest
        decision = keep.get(b.backup_id)
        retention = "keep" if decision is None or decision.keep else "delete on next prune"
        reason = ", ".join(decision.reasons) if decision else ""
        status = _badge(b.state) if b.complete else '<span class="badge pending">Incomplete</span>'
        if b.manifest_error:
            status += f'<div class="muted">{escape(b.manifest_error)}</div>'
        rows.append(
            "<tr>"
            f"<td><code>{escape(b.backup_id)}</code></td>"
            f'<td class="nowrap">{_ts(b.created_at)}</td>'
            f'<td class="num">{human_bytes(m.total_size) if m else "-"}</td>'
            f'<td class="num">{len(m.row_counts) if m else "-"}</td>'
            f'<td class="num">{f"{sum(m.row_counts.values()):,}" if m else "-"}</td>'
            f'<td class="num">{len(m.files) if m else "-"}</td>'
            f"<td>{status}</td>"
            f'<td class="num">'
            f"{format_duration(b.last_verification.rto_seconds) if b.last_verification else '-'}"
            "</td>"
            f'<td>{escape(retention)}<div class="muted">{escape(reason)}</div></td>'
            "</tr>"
        )

    ver_rows = []
    for r in sorted(verifications, key=lambda r: r.started_at, reverse=True)[:15]:
        state = VerificationState.PASSED if r.passed else VerificationState.FAILED
        failed = len(r.failed_checks)
        ver_rows.append(
            "<tr>"
            f'<td class="nowrap">{_ts(r.started_at)}</td>'
            f"<td><code>{escape(r.backup_id)}</code></td>"
            f"<td>{_badge(state)}</td>"
            f'<td class="num">{format_duration(r.rto_seconds)}</td>'
            f'<td class="num">{format_duration(r.rpo_seconds)}</td>'
            f"<td>{len(r.checks) - failed}/{len(r.checks)} checks passed"
            f"<details><summary>show checks</summary>{_checks_html(r)}</details></td>"
            "</tr>"
        )

    empty = '<tr><td colspan="9" class="muted">Nothing yet.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Backup status</title>
<style>{CSS}</style>
</head>
<body>
<header>
  <h1>Backup &amp; restore verification status</h1>
  <p>Store: {escape(storage)} &middot; generated {_ts(now)}</p>
</header>
<main>
  <section class="cards">{card_html}</section>
  <h2>Backups</h2>
  <table>
    <thead><tr><th>Backup</th><th>Created</th><th>Size</th><th>Tables</th><th>Rows</th>
    <th>Files</th><th>Status</th><th>Restore time</th><th>Retention</th></tr></thead>
    <tbody>{"".join(rows) or empty}</tbody>
  </table>
  <h2>Recent restore tests</h2>
  <table>
    <thead><tr><th>Started</th><th>Backup</th><th>Result</th><th>RTO estimate</th>
    <th>RPO (backup age)</th><th>Checks</th></tr></thead>
    <tbody>{"".join(ver_rows) or empty}</tbody>
  </table>
  <footer>backup-restore-verifier {escape(__version__)}. A backup you haven't restored is
  just a hope.</footer>
</main>
</body>
</html>
"""
