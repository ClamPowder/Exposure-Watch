"""Scanner framework shared by all checks."""
from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import Settings


@dataclass
class Finding:
    kind: str
    group_key: str
    title: str
    severity: str
    value: str | None = None
    mask: dict | None = None
    source: str | None = None
    source_year: int | None = None
    url: str | None = None
    in_circulation: bool = False
    secret: bool = False                 # value is a credential (respect store_secrets)
    identifier: str | None = None        # which of your emails/usernames this came from (None = whole identity)
    details: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self, identity_id: int, check_id: str) -> str:
        key = "|".join([str(identity_id), check_id, self.kind, (self.source or "").lower(),
                        (self.details.get("fp") or self.value or self.url or self.title).strip().lower()])
        return hashlib.sha256(key.encode()).hexdigest()


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    status: str = "ok"          # ok | partial | error | skipped
    message: str = ""
    sources_run: list[str] = field(default_factory=list)
    balance: int | None = None   # remaining credits, for metered sources
    suggestions: list[dict] = field(default_factory=list)  # new identifiers found next to known ones
    subset: bool = False         # only some identifiers were searched -> never auto-resolve

    def note(self, msg: str, partial: bool = False):
        self.message = (self.message + " " + msg).strip()
        if partial and self.status == "ok":
            self.status = "partial"


class Scanner:
    id: str = ""
    name: str = ""
    description: str = ""

    def __init__(self, settings: Settings, brokers: list[dict] | None = None):
        self.s = settings
        self.brokers = brokers or []

    def client(self) -> httpx.Client:
        return httpx.Client(timeout=30, headers={"User-Agent": self.s.user_agent}, follow_redirects=True)

    def run(self, identity: dict) -> ScanResult:  # pragma: no cover - interface
        raise NotImplementedError


def scoped(identity: dict) -> tuple[list[str], list[str]]:
    """Emails and usernames to search, honouring a one-identifier pivot scan (identity['_only'])."""
    only = {x.lower() for x in identity.get("_only", [])}
    pick = lambda xs: [x for x in xs if not only or x.lower() in only]
    return pick(identity["emails"]), pick(identity["usernames"])


# ---------- masking helpers (spec consumed by the UI) ----------

def mask_password(p: str) -> dict:
    return {"head": max(1, min(4, len(p) // 3))}


def mask_username(u: str) -> dict:
    return {"head": 2, "tail": 1} if len(u) > 4 else {"head": 1}


def mask_date(d: str) -> dict:
    m = re.search(r"(19|20)\d\d", d)
    return {"keep": list(range(m.start(), m.start() + 3))} if m else {"head": 0}


def mask_email(e: str) -> dict:
    return {"head": 1, "keep": list(range(e.find("@"), len(e)))} if "@" in e else {"head": 2}


def mask_phone(p: str) -> dict:
    return {"tail": 2}


# ---------- shared lookups ----------

_pwned_cache: dict[str, int] = {}


def pwned_password_count(password: str, client: httpx.Client) -> int | None:
    """Free k-anonymity Pwned Passwords lookup. Only the first 5 SHA-1 hex chars leave the box."""
    return pwned_sha1_count(hashlib.sha1(password.encode("utf-8", "ignore"), usedforsecurity=False).hexdigest(), client)  # the API is keyed on SHA-1


def pwned_sha1_count(sha1: str, client: httpx.Client) -> int | None:
    sha1 = (sha1 or "").strip().upper()
    if len(sha1) != 40:
        return None
    if sha1 in _pwned_cache:
        return _pwned_cache[sha1]
    try:
        r = client.get(f"https://api.pwnedpasswords.com/range/{sha1[:5]}", headers={"Add-Padding": "true"})
        r.raise_for_status()
    except httpx.HTTPError:
        return None
    count = 0
    for line in r.text.splitlines():
        suffix, _, n = line.partition(":")
        if suffix.strip() == sha1[5:]:
            count = int(n.strip() or 0)
            break
    _pwned_cache[sha1] = count
    return count


def as_list(v) -> list:
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def tool_cmd(module: str) -> list[str] | None:
    """Command that runs holehe/ignorant from this Python with their self-update disabled.

    Both tools call check_update() on every run, which pip-installs the newest release from PyPI and exits.
    That silently loses the scan and replaces pinned code at runtime, so it's switched off here.
    """
    import importlib.util
    import sys
    if importlib.util.find_spec(module) is None:
        return None
    code = (f"import sys, {module}.core as c; c.check_update = lambda *a, **k: None; "
            f"sys.argv = [{module!r}] + sys.argv[1:]; c.main()")
    return [sys.executable, "-c", code]


def safe_arg(value: str) -> bool:
    """An identifier that's safe to hand to a command-line tool as a positional argument."""
    return bool(value) and not value.startswith("-") and not any(ord(ch) < 32 for ch in value)


CANCEL = threading.Event()   # set by Engine.stop(); scanners bail out at their next wait


class Cancelled(Exception):
    pass


def check_cancel():
    if CANCEL.is_set():
        raise Cancelled()


def polite_sleep(seconds: float):
    if seconds > 0 and CANCEL.wait(seconds):
        raise Cancelled()


def year_of(s: str | None) -> int | None:
    if not s:
        return None
    m = re.search(r"(19|20)\d\d", s)
    return int(m.group()) if m else None
