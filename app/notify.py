"""Alerts: ntfy, generic webhook, SMTP. Never includes secret values — only counts and titles."""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

import httpx

from .config import Settings

log = logging.getLogger("exposurewatch.notify")


def send(s: Settings, title: str, body: str, priority: str = "default") -> list[str]:
    sent = []
    if s.ntfy_url:
        try:
            httpx.post(s.ntfy_url, content=body.encode(), timeout=15,
                       headers={"Title": title, "Priority": priority, "Tags": "shield"})
            sent.append("ntfy")
        except httpx.HTTPError as e:
            log.warning("ntfy failed: %s", e)
    if s.webhook_url:
        try:
            httpx.post(s.webhook_url, json={"title": title, "text": body, "priority": priority}, timeout=15)
            sent.append("webhook")
        except httpx.HTTPError as e:
            log.warning("webhook failed: %s", e)
    if s.smtp_host and s.alert_to and s.smtp_from:
        try:
            msg = EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = title, s.smtp_from, s.alert_to
            msg.set_content(body)
            with smtplib.SMTP(s.smtp_host, int(s.smtp_port), timeout=20) as smtp:
                smtp.starttls()
                if s.smtp_user:
                    smtp.login(s.smtp_user, s.smtp_password or "")
                smtp.send_message(msg)
            sent.append("email")
        except (smtplib.SMTPException, OSError) as e:
            log.warning("smtp failed: %s", e)
    return sent
