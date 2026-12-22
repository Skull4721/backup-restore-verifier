"""Alerting: webhook (Slack/Teams/Mattermost/ntfy-compatible JSON) and email notifiers.

A failing notifier never hides the original failure: errors are collected and logged,
and the CLI still exits non-zero, so cron/Task Scheduler sees the failure either way.
"""

from __future__ import annotations

import json
import logging
import os
import smtplib
import ssl
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import urlparse

from .config import Config, EmailConfig

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Alert:
    event: str  # backup_failed | verification_failed | verification_passed | ...
    title: str
    summary: str
    ok: bool = False
    details: Mapping[str, str] = field(default_factory=dict)

    def as_text(self) -> str:
        lines = [self.title, "", self.summary]
        if self.details:
            lines.append("")
            lines.extend(f"- {k}: {v}" for k, v in self.details.items())
        return "\n".join(lines)


class Notifier(Protocol):
    name: str

    def send(self, alert: Alert) -> None: ...


class WebhookNotifier:
    name = "webhook"

    def __init__(self, url: str, timeout: int = 10) -> None:
        if (
            urlparse(url).scheme != "https"
            or not urlparse(url).hostname
            or urlparse(url).username is not None
        ):
            raise ValueError("webhook requires an HTTPS URL without embedded credentials")
        self.url = url
        self.timeout = timeout

    def payload(self, alert: Alert) -> bytes:
        return json.dumps(
            {
                "text": alert.as_text(),  # understood by Slack, Mattermost, Teams workflows
                "event": alert.event,
                "ok": alert.ok,
                "title": alert.title,
                "summary": alert.summary,
                "details": dict(alert.details),
            }
        ).encode()

    def send(self, alert: Alert) -> None:
        request = urllib.request.Request(  # noqa: S310 - scheme validated in __init__
            self.url,
            data=self.payload(alert),
            headers={"Content-Type": "application/json", "User-Agent": "brv-notifier"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
            if response.status >= 300:
                raise RuntimeError(f"webhook returned HTTP {response.status}")


class EmailNotifier:
    name = "email"

    def __init__(self, cfg: EmailConfig, password: str | None) -> None:
        if not cfg.recipients:
            raise ValueError("notifications.email.recipients is empty")
        self.cfg = cfg
        self.password = password

    def message(self, alert: Alert) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = f"[brv] {alert.title}"
        msg["From"] = self.cfg.sender
        msg["To"] = ", ".join(self.cfg.recipients)
        msg.set_content(alert.as_text())
        return msg

    def send(self, alert: Alert) -> None:
        if self.cfg.username and self.cfg.starttls is not True:
            raise ValueError("SMTP authentication requires TLS")
        with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port, timeout=30) as smtp:
            if self.cfg.starttls:
                smtp.starttls(context=ssl.create_default_context())
            if self.cfg.username:
                smtp.login(self.cfg.username, self.password or "")
            smtp.send_message(self.message(alert))


def build_notifiers(cfg: Config, env: Mapping[str, str] | None = None) -> list[Notifier]:
    env = os.environ if env is None else env
    notifiers: list[Notifier] = []
    n = cfg.notifications
    if n.webhook is not None:
        url = env.get(n.webhook.url_env)
        if url:
            notifiers.append(WebhookNotifier(url, n.webhook.timeout_seconds))
        else:
            log.warning("webhook configured but %s is not set", n.webhook.url_env)
    if n.email is not None:
        password = env.get(n.email.password_env) if n.email.password_env else None
        notifiers.append(EmailNotifier(n.email, password))
    return notifiers


def dispatch(alert: Alert, notifiers: Sequence[Notifier], on_success: bool = False) -> list[str]:
    """Send ``alert`` to every notifier. Returns error messages instead of raising."""
    if alert.ok and not on_success:
        return []
    errors = []
    for notifier in notifiers:
        try:
            notifier.send(alert)
        except Exception as exc:  # noqa: BLE001 - one broken channel must not stop the others
            message = f"{notifier.name} notification failed: {type(exc).__name__}"
            log.error(message)
            errors.append(message)
    return errors
