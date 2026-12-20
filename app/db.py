"""SQLite storage."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    location TEXT,
    emails TEXT NOT NULL DEFAULT '[]',      -- JSON list
    usernames TEXT NOT NULL DEFAULT '[]',   -- JSON list
    phones TEXT NOT NULL DEFAULT '[]',      -- JSON list
    domains TEXT NOT NULL DEFAULT '[]',     -- JSON list of domains you own
    names TEXT NOT NULL DEFAULT '[]',       -- JSON list of full names to search (legal name, variants)
    ssids TEXT NOT NULL DEFAULT '[]',       -- JSON list: home Wi-Fi 'SSID' or 'SSID | router MAC'
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running', -- running | ok | partial | error | skipped
    findings INTEGER NOT NULL DEFAULT 0,
    new_findings INTEGER NOT NULL DEFAULT 0,
    message TEXT
);
CREATE INDEX IF NOT EXISTS ix_scans_identity_check ON scans(identity_id, check_id, started_at);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL UNIQUE,
    check_id TEXT NOT NULL,
    kind TEXT NOT NULL,          -- password | username | ip | dob | address | phone | breach | stealer | account | broker | mention | email_config
    group_key TEXT NOT NULL,     -- findings group (see remediation.GROUPS)
    title TEXT NOT NULL,
    value TEXT,                  -- the exposed value (secret values only if store_secrets)
    mask TEXT,                   -- JSON mask spec for the UI
    source TEXT,                 -- breach name / broker / site
    source_year INTEGER,
    url TEXT,
    severity TEXT NOT NULL,      -- critical | high | medium | low | info
    status TEXT NOT NULL DEFAULT 'open',  -- open | fixed | accepted
    in_circulation INTEGER NOT NULL DEFAULT 0,
    details TEXT,                -- JSON
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,            -- auto | user
    identifier TEXT              -- email/username that produced it (NULL = identity-wide)
);
CREATE INDEX IF NOT EXISTS ix_findings_identity ON findings(identity_id, status);
CREATE TABLE IF NOT EXISTS removals (
    id INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    broker_id TEXT NOT NULL,
    listing_url TEXT,
    status TEXT NOT NULL DEFAULT 'found', -- found | sent | in_review | removed | relisted | not_listed
    found_at TEXT,
    sent_at TEXT,
    removed_at TEXT,
    next_check TEXT,
    notes TEXT,
    UNIQUE(identity_id, broker_id)
);
CREATE TABLE IF NOT EXISTS deletions (
    id INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    site_key TEXT NOT NULL,        -- dataset site id, or the account's host when the site isn't in the dataset
    identifier TEXT NOT NULL DEFAULT '',  -- email / phone / username the account is under
    finding_id INTEGER REFERENCES findings(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'found', -- found | requested | deleted | reappeared | kept | not_mine
    method TEXT,                   -- self_service | email | legal
    found_at TEXT,
    requested_at TEXT,
    deleted_at TEXT,
    grace_until TEXT,              -- a sighting before this date is the deletion grace period, not a reappearance
    next_check TEXT,               -- requested: response deadline; deleted: re-check date
    notes TEXT,
    UNIQUE(identity_id, site_key, identifier)
);
CREATE TABLE IF NOT EXISTS score_history (
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    score INTEGER NOT NULL,
    open_findings INTEGER NOT NULL,
    fixed_findings INTEGER NOT NULL,
    PRIMARY KEY (identity_id, day)
);
CREATE TABLE IF NOT EXISTS suggestions (
    id INTEGER PRIMARY KEY,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,          -- email | username
    value TEXT NOT NULL,
    value_key TEXT NOT NULL,     -- lower-cased for de-duplication
    sources TEXT NOT NULL DEFAULT '[]',
    seen_with TEXT,              -- the identifier it was found next to
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | accepted | dismissed
    first_seen TEXT NOT NULL,
    UNIQUE(identity_id, kind, value_key)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    identity_id INTEGER,
    kind TEXT NOT NULL,          -- new_finding | fixed | reopened | removal | scan_error
    message TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


class DB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        new = not self.path.exists()
        if os.name != "nt":
            os.umask(0o077)   # everything this process writes (db, WAL, caches) is owner-only
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)
        for extra in (f"{self.path}-wal", f"{self.path}-shm"):
            try:
                os.chmod(extra, 0o600)
            except OSError:
                pass
        self._migrate()
        if new or (self.path.stat().st_mode & 0o077):
            try:
                os.chmod(self.path, 0o600)  # it holds leaked credentials
            except OSError:
                pass

    def _migrate(self):
        icols = {r[1] for r in self.conn.execute("PRAGMA table_info(identities)")}
        for col in ("domains", "names", "ssids"):
            if col not in icols:
                self.conn.execute(f"ALTER TABLE identities ADD COLUMN {col} TEXT NOT NULL DEFAULT '[]'")
                self.conn.commit()
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(findings)")}
        if "identifier" not in cols:
            self.conn.execute("ALTER TABLE findings ADD COLUMN identifier TEXT")
            # breach/stealer/account findings carry the identifier as their value
            self.conn.execute("UPDATE findings SET identifier=value WHERE kind IN "
                              "('breach','paste','stealer','account','email_reputation')")
            self.conn.commit()
        self.conn.execute("CREATE INDEX IF NOT EXISTS ix_findings_identifier ON findings(identity_id, identifier)")

    @contextmanager
    def tx(self):
        with self._lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def q(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple = ()) -> dict | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def event(self, kind: str, message: str, identity_id: int | None = None):
        with self.tx() as c:
            c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                      (now(), identity_id, kind, message))


def identity_row(row: dict) -> dict:
    out = dict(row)
    for k in ("emails", "usernames", "phones", "domains", "names", "ssids"):
        out[k] = json.loads(out.get(k) or "[]")
    return out
