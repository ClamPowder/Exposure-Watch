"""Scan orchestration: run checks, upsert findings, auto-resolve, sync removals, score, alert."""
from __future__ import annotations

import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

from . import deletions as dl
from . import notify
from .config import Settings, load_brokers
from .db import DB, identity_row, now, today
from .remediation import SEVERITY_ORDER, score
from .scanners import SCANNERS, SCANNER_BY_ID
from .scanners.base import CANCEL, Cancelled, Finding, ScanResult

log = logging.getLogger("exposurewatch.engine")

RECHECK_AFTER_SENT = 30    # days
RECHECK_AFTER_REMOVED = 90


def days_from_now(d: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=d)).date().isoformat()


class Engine:
    def __init__(self, settings: Settings, db: DB):
        self.s = settings
        self.db = db
        self.brokers = load_brokers()
        self.broker_by_id = {b["id"]: b for b in self.brokers}
        self.catalog = dl.Catalog.load()
        self._run_lock = threading.Lock()
        self.state = {"running": False, "identity_id": None, "check": None, "started_at": None, "last_error": None, "queued": 0}
        self._queue: list[tuple] = []
        self._qlock = threading.Lock()

    # ------------------------------------------------------------------ scanning
    def run_identity(self, identity_id: int, check_ids: list[str] | None = None, manual: bool = False,
                     only: list[str] | None = None) -> dict:
        ident = self.db.one("SELECT * FROM identities WHERE id=?", (identity_id,))
        if not ident:
            raise ValueError("identity not found")
        identity = identity_row(ident)
        if only:
            identity["_only"] = only
        new_findings: list[dict] = []
        summary = {}
        for cls in SCANNERS:
            if check_ids and cls.id not in check_ids:
                continue
            self.state.update(check=cls.id)
            wait = self._throttled(identity_id, cls.id, explicit=manual)
            if wait:
                summary[cls.id] = {"status": "throttled", "message": wait}
                log.info("%s skipped for identity %s: %s", cls.id, identity_id, wait)
                continue
            scanner = cls(self.s, self.brokers)
            started = now()
            with self.db.tx() as c:
                scan_id = c.execute("INSERT INTO scans(identity_id, check_id, started_at) VALUES (?,?,?)",
                                    (identity_id, cls.id, started)).lastrowid
            if CANCEL.is_set():
                with self.db.tx() as c:
                    c.execute("UPDATE scans SET finished_at=?, status='skipped', message='Stopped' WHERE id=?", (now(), scan_id))
                break
            try:
                result = scanner.run(identity)
            except Cancelled:
                with self.db.tx() as c:
                    c.execute("UPDATE scans SET finished_at=?, status='skipped', message='Stopped' WHERE id=?", (now(), scan_id))
                break
            except Exception as e:  # a broken source must never take the others down
                log.exception("scanner %s crashed", cls.id)
                result = ScanResult(status="error", message=f"{type(e).__name__}: {e}")
                self.db.event("scan_error", f"{cls.name} failed: {e}", identity_id)
            if only and cls.id != "email_lookup":
                result.subset = True
            new, total = self._ingest(identity_id, cls.id, result)
            self._store_suggestions(identity_id, result)
            new_findings += new
            with self.db.tx() as c:
                c.execute("UPDATE scans SET finished_at=?, status=?, findings=?, new_findings=?, message=? WHERE id=?",
                          (now(), result.status, total, len(new), result.message.strip() or None, scan_id))
            summary[cls.id] = {"status": result.status, "findings": total, "new": len(new), "message": result.message}
            if cls.id == "name_online" and result.status in ("ok", "partial"):
                self._sync_removals(identity_id, result)
        self.sync_deletions(identity_id)
        self.snapshot_score(identity_id)
        if new_findings:
            self._alert(identity, new_findings)
        return summary

    def _throttled(self, identity_id: int, check_id: str, explicit: bool) -> str | None:
        """Credit-metered checks run at most every N days on the schedule; a manual run of that check always goes."""
        days = {"email_lookup": int(self.s.dehashed_interval_days), "username_search": int(self.s.username_interval_days),
                "domain_exposure": int(self.s.domain_interval_days),
                "leak_search": int(self.s.intelx_interval_days),
                "wifi_location": int(self.s.wigle_interval_days)}.get(check_id)
        if explicit or not days:
            return None
        last = self.db.one("SELECT MAX(started_at) t FROM scans WHERE identity_id=? AND check_id=? AND status='ok'",
                           (identity_id, check_id))["t"]
        if last and datetime.fromisoformat(last) > datetime.now(timezone.utc) - timedelta(days=days):
            return f"Runs every {days} days"
        return None

    def _ingest(self, identity_id: int, check_id: str, result: ScanResult) -> tuple[list[dict], int]:
        if result.status in ("skipped", "error"):
            return [], 0
        new, seen = [], set()
        ts = now()
        with self.db.tx() as c:
            for f in result.findings:
                fp = f.fingerprint(identity_id, check_id)
                if fp in seen:
                    continue
                seen.add(fp)
                value = f.value if (not f.secret or self.s.store_secrets) else None
                identifier = f.identifier or (f.value if f.kind in ("breach", "paste", "stealer", "account", "email_reputation") else None)
                if f.kind == "leak_file":
                    identifier = f.identifier   # domain-wide IntelX hits stay identity-wide
                existing = c.execute("SELECT id, status, resolved_by FROM findings WHERE fingerprint=?", (fp,)).fetchone()
                if existing is None:
                    c.execute("""INSERT INTO findings(identity_id, fingerprint, check_id, kind, group_key, title, value, mask,
                                 source, source_year, url, severity, status, in_circulation, details, first_seen, last_seen, identifier)
                                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'open', ?,?,?,?,?)""",
                              (identity_id, fp, check_id, f.kind, f.group_key, f.title, value,
                               json.dumps(f.mask) if f.mask else None, f.source, f.source_year, f.url, f.severity,
                               int(f.in_circulation), json.dumps(f.details), ts, ts, identifier))
                    new.append({"severity": f.severity, "title": f.title, "source": f.source, "kind": f.kind})
                else:
                    reopen = existing["status"] == "fixed" and existing["resolved_by"] == "auto"
                    c.execute("""UPDATE findings SET last_seen=?, severity=?, in_circulation=?, details=?, url=COALESCE(?, url),
                                 identifier=COALESCE(identifier, ?),
                                 status=CASE WHEN ? THEN 'open' ELSE status END,
                                 resolved_at=CASE WHEN ? THEN NULL ELSE resolved_at END,
                                 resolved_by=CASE WHEN ? THEN NULL ELSE resolved_by END
                                 WHERE id=?""",
                              (ts, f.severity, int(f.in_circulation), json.dumps(f.details), f.url, identifier,
                               reopen, reopen, reopen, existing["id"]))
                    if reopen:
                        c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                                  (ts, identity_id, "reopened", f"Reappeared: {f.title} ({f.source})"))
                        new.append({"severity": f.severity, "title": f.title + " (reappeared)", "source": f.source, "kind": f.kind})
            for n in new:
                c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                          (ts, identity_id, "new_finding", f"{n['severity'].title()}: {n['title']} — {n['source'] or ''}"))
            # Auto-resolve only when every source answered for every identifier: absence then means "gone".
            if result.status == "ok" and not result.subset:
                open_rows = c.execute("SELECT id, fingerprint, title FROM findings WHERE identity_id=? AND check_id=? AND status='open'",
                                      (identity_id, check_id)).fetchall()
                for row in open_rows:
                    if row["fingerprint"] not in seen:
                        c.execute("UPDATE findings SET status='fixed', resolved_at=?, resolved_by='auto' WHERE id=?", (ts, row["id"]))
                        c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                                  (ts, identity_id, "fixed", f"No longer found: {row['title']}"))
        return new, len(seen)

    # ------------------------------------------------------------------ clearing / splitting
    def clear_results(self, identity_id: int, identifier: str | None = None) -> dict:
        """Delete findings (and for a full clear: scans, history, removals, suggestions, events). Identifiers stay."""
        with self.db.tx() as c:
            if identifier:
                key = identifier.lower()
                n = c.execute("DELETE FROM findings WHERE identity_id=? AND lower(identifier)=?", (identity_id, key)).rowcount
                c.execute("DELETE FROM suggestions WHERE identity_id=? AND lower(seen_with)=?", (identity_id, key))
                c.execute("DELETE FROM deletions WHERE identity_id=? AND lower(identifier)=?", (identity_id, key))
                c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                          (now(), identity_id, "cleared", f"Cleared {n} results for {identifier}"))
            else:
                n = c.execute("DELETE FROM findings WHERE identity_id=?", (identity_id,)).rowcount
                for t in ("scans", "score_history", "removals", "deletions", "suggestions", "events"):
                    c.execute(f"DELETE FROM {t} WHERE identity_id=?", (identity_id,))
        self.snapshot_score(identity_id)
        return {"deleted": n}

    def split_identifier(self, identity_id: int, identifier: str, name: str | None = None) -> int:
        """Move one email/username, with its findings, into a new identity — no re-scan needed."""
        ident = identity_row(self.db.one("SELECT * FROM identities WHERE id=?", (identity_id,)))
        key = identifier.lower()
        field_name = next((f for f in ("emails", "usernames", "phones") if any(x.lower() == key for x in ident[f])), "usernames")
        remaining = [x for x in ident[field_name] if x.lower() != key]
        if len(remaining) == len(ident[field_name]):
            raise ValueError("identifier not on this identity")
        with self.db.tx() as c:
            c.execute(f"UPDATE identities SET {field_name}=? WHERE id=?", (json.dumps(remaining), identity_id))
            new_id = c.execute("INSERT INTO identities(name, location, emails, usernames, phones, created_at) VALUES (?,?,?,?,?,?)",
                               (name or ident["name"], ident["location"],
                                json.dumps([identifier] if field_name == "emails" else []),
                                json.dumps([identifier] if field_name == "usernames" else []),
                                json.dumps([identifier] if field_name == "phones" else []), now())).lastrowid
            rows = c.execute("SELECT * FROM findings WHERE identity_id=? AND lower(identifier)=?", (identity_id, key)).fetchall()
            for r in rows:
                f = Finding(kind=r["kind"], group_key=r["group_key"], title=r["title"], severity=r["severity"],
                            value=r["value"], source=r["source"], url=r["url"])
                fp = f.fingerprint(new_id, r["check_id"])
                c.execute("UPDATE OR IGNORE findings SET identity_id=?, fingerprint=? WHERE id=?", (new_id, fp, r["id"]))
            c.execute("DELETE FROM findings WHERE identity_id=? AND lower(identifier)=?", (identity_id, key))  # dupes left behind
            c.execute("UPDATE suggestions SET identity_id=? WHERE identity_id=? AND lower(seen_with)=?", (new_id, identity_id, key))
            c.execute("UPDATE OR IGNORE deletions SET identity_id=? WHERE identity_id=? AND lower(identifier)=?", (new_id, identity_id, key))
            for iid, msg in ((identity_id, f"Moved {identifier} to its own identity"), (new_id, f"Split from identity #{identity_id}")):
                c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)", (now(), iid, "identifier", msg))
        self.snapshot_score(identity_id)
        self.snapshot_score(new_id)
        return new_id

    # ------------------------------------------------------------------ pivoting
    def _store_suggestions(self, identity_id: int, result: ScanResult):
        if not result.suggestions:
            return
        ident = identity_row(self.db.one("SELECT * FROM identities WHERE id=?", (identity_id,)))
        known = {x.lower() for x in ident["emails"] + ident["usernames"]}
        with self.db.tx() as c:
            for s in result.suggestions:
                key = s["value"].lower()
                if key in known:
                    continue
                row = c.execute("SELECT id, sources FROM suggestions WHERE identity_id=? AND kind=? AND value_key=?",
                                (identity_id, s["kind"], key)).fetchone()
                if row is None:
                    c.execute("INSERT INTO suggestions(identity_id, kind, value, value_key, sources, seen_with, first_seen) "
                              "VALUES (?,?,?,?,?,?,?)", (identity_id, s["kind"], s["value"], key, json.dumps([s["source"]]),
                                                         s["seen_with"], now()))
                else:
                    srcs = json.loads(row["sources"])
                    if s["source"] not in srcs:
                        srcs.append(s["source"])
                        c.execute("UPDATE suggestions SET sources=? WHERE id=?", (json.dumps(srcs), row["id"]))

    def accept_suggestion(self, suggestion_id: int) -> dict:
        s = self.db.one("SELECT * FROM suggestions WHERE id=?", (suggestion_id,))
        if not s:
            raise ValueError("suggestion not found")
        from .scanners.base import safe_arg
        if not safe_arg(s["value"]) or len(s["value"]) > 254:
            raise ValueError("this value can't be used as an identifier")
        ident = identity_row(self.db.one("SELECT * FROM identities WHERE id=?", (s["identity_id"],)))
        field_name = "emails" if s["kind"] == "email" else "usernames"
        if s["value"].lower() not in [x.lower() for x in ident[field_name]]:
            ident[field_name].append(s["value"])
        with self.db.tx() as c:
            c.execute(f"UPDATE identities SET {field_name}=? WHERE id=?", (json.dumps(ident[field_name]), s["identity_id"]))
            c.execute("UPDATE suggestions SET status='accepted' WHERE id=?", (suggestion_id,))
            c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                      (now(), s["identity_id"], "identifier", f"Added {s['kind']} {s['value']} from breach data"))
        return s
    def _sync_removals(self, identity_id: int, result: ScanResult):
        ts = now()
        seen = {f.details.get("broker_id"): f for f in result.findings if f.kind == "broker"}
        with self.db.tx() as c:
            for bid, f in seen.items():
                row = c.execute("SELECT * FROM removals WHERE identity_id=? AND broker_id=?", (identity_id, bid)).fetchone()
                if row is None:
                    c.execute("INSERT INTO removals(identity_id, broker_id, listing_url, status, found_at) VALUES (?,?,?, 'found', ?)",
                              (identity_id, bid, f.url, ts))
                elif row["status"] in ("removed", "not_listed"):
                    c.execute("UPDATE removals SET status='relisted', listing_url=?, next_check=NULL WHERE id=?", (f.url, row["id"]))
                    c.execute("UPDATE findings SET status='open', resolved_at=NULL, resolved_by=NULL "
                              "WHERE identity_id=? AND kind='broker' AND json_extract(details,'$.broker_id')=?", (identity_id, bid))
                    c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                              (ts, identity_id, "removal", f"Relisted on {f.source}"))
                elif not row["listing_url"]:
                    c.execute("UPDATE removals SET listing_url=? WHERE id=?", (f.url, row["id"]))
            if result.status == "ok":
                pending = c.execute("SELECT * FROM removals WHERE identity_id=? AND status IN ('sent','in_review')",
                                    (identity_id,)).fetchall()
                for row in pending:
                    if row["broker_id"] not in seen:
                        c.execute("UPDATE removals SET status='removed', removed_at=?, next_check=?, "
                                  "notes=COALESCE(notes,'') || ? WHERE id=?",
                                  (ts, days_from_now(RECHECK_AFTER_REMOVED), "\n[auto] Not found in search on " + today(), row["id"]))
                        name = self.broker_by_id.get(row["broker_id"], {}).get("name", row["broker_id"])
                        c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                                  (ts, identity_id, "removal", f"Removed from {name} (no longer found)"))

    def set_removal_status(self, removal_id: int, status: str, notes: str | None = None, listing_url: str | None = None):
        row = self.db.one("SELECT * FROM removals WHERE id=?", (removal_id,))
        if not row:
            raise ValueError("removal not found")
        ts = now()
        fields = {"status": status}
        if status == "sent":
            fields.update(sent_at=ts, next_check=days_from_now(RECHECK_AFTER_SENT))
        elif status == "removed":
            fields.update(removed_at=ts, next_check=days_from_now(RECHECK_AFTER_REMOVED))
        if notes is not None:
            fields["notes"] = notes
        if listing_url is not None:
            fields["listing_url"] = listing_url
        sets = ", ".join(f"{k}=?" for k in fields)
        with self.db.tx() as c:
            c.execute(f"UPDATE removals SET {sets} WHERE id=?", (*fields.values(), removal_id))
            if status in ("removed", "not_listed"):
                c.execute("UPDATE findings SET status='fixed', resolved_at=?, resolved_by='user' "
                          "WHERE identity_id=? AND kind='broker' AND status='open' AND json_extract(details,'$.broker_id')=?",
                          (ts, row["identity_id"], row["broker_id"]))
            name = self.broker_by_id.get(row["broker_id"], {}).get("name", row["broker_id"])
            c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                      (ts, row["identity_id"], "removal", f"{name}: marked {status.replace('_', ' ')}"))
        self.snapshot_score(row["identity_id"])

    # ------------------------------------------------------------------ account deletions
    def sync_deletions(self, identity_id: int) -> None:
        """Reconcile the deletions tracker with account findings.

        New open account → 'found'. A 'requested' account that a complete scan no longer finds (the finding was
        auto-resolved) → 'deleted'. A 'deleted' account seen again after its grace period → 'reappeared'.
        """
        ts, day = now(), today()
        rows = self.db.q("SELECT * FROM findings WHERE identity_id=? AND kind='account' ORDER BY last_seen", (identity_id,))
        with self.db.tx() as c:
            for f in rows:
                site = self.catalog.for_finding(f)
                key = dl.site_key(f, site)
                if not key:
                    continue
                ident = (f["identifier"] or f["value"] or "")
                d = c.execute("SELECT * FROM deletions WHERE identity_id=? AND site_key=? AND lower(identifier)=lower(?)",
                              (identity_id, key, ident)).fetchone()
                name = site["name"] if site else (f["source"] or key)
                if d is None:
                    if f["status"] == "open":
                        c.execute("INSERT OR IGNORE INTO deletions(identity_id, site_key, identifier, finding_id, status, found_at) "
                                  "VALUES (?,?,?,?, 'found', ?)", (identity_id, key, ident, f["id"], f["first_seen"]))
                    continue
                if d["finding_id"] != f["id"] and f["status"] == "open":
                    c.execute("UPDATE deletions SET finding_id=? WHERE id=?", (f["id"], d["id"]))
                if d["status"] == "requested" and f["status"] == "fixed" and f["resolved_by"] == "auto":
                    c.execute("UPDATE deletions SET status='deleted', deleted_at=?, grace_until=?, next_check=?, "
                              "notes=COALESCE(notes,'') || ? WHERE id=?",
                              (f["resolved_at"] or ts, None, days_from_now(RECHECK_AFTER_REMOVED),
                               f"\n[auto] No longer found on {day}", d["id"]))
                    c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                              (ts, identity_id, "deletion", f"Account deleted: {name} (no longer found)"))
                elif d["status"] == "deleted" and (
                        f["status"] == "open"   # auto-resolved finding that a scan reopened
                        or (f["last_seen"] > (d["deleted_at"] or "") and f["last_seen"][:10] > (d["grace_until"] or ""))):
                    c.execute("UPDATE deletions SET status='reappeared', next_check=NULL WHERE id=?", (d["id"],))
                    c.execute("UPDATE findings SET status='open', resolved_at=NULL, resolved_by=NULL WHERE id=?", (f["id"],))
                    c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                              (ts, identity_id, "deletion", f"Account reappeared: {name}"))

    def set_deletion_status(self, deletion_id: int, status: str, notes: str | None = None, method: str | None = None,
                            deadline_days: int | None = None):
        d = self.db.one("SELECT * FROM deletions WHERE id=?", (deletion_id,))
        if not d:
            raise ValueError("deletion not found")
        if status not in dl.STATUSES:
            raise ValueError("bad status")
        ts = now()
        fields: dict = {"status": status}
        if status == "requested":
            fields.update(requested_at=ts, next_check=days_from_now(deadline_days or 30), deleted_at=None)
        elif status == "deleted":
            fields.update(deleted_at=ts, grace_until=days_from_now(dl.GRACE_DAYS), next_check=days_from_now(dl.RECHECK_AFTER_DELETED))
        elif status in ("found", "kept", "not_mine"):
            fields.update(next_check=None)
        if notes is not None:
            fields["notes"] = notes
        if method is not None:
            fields["method"] = method
        finding_status = {"deleted": ("fixed", "user"), "kept": ("accepted", "user"), "not_mine": ("accepted", "user"),
                          "found": ("open", None), "reappeared": ("open", None)}.get(status)
        sets = ", ".join(f"{k}=?" for k in fields)
        with self.db.tx() as c:
            c.execute(f"UPDATE deletions SET {sets} WHERE id=?", (*fields.values(), deletion_id))
            if finding_status and d["finding_id"]:
                st, by = finding_status
                c.execute("UPDATE findings SET status=?, resolved_at=?, resolved_by=? WHERE id=?",
                          (st, ts if by else None, by, d["finding_id"]))
            site = self.catalog.by_id.get(d["site_key"])
            label = {"not_mine": "marked not mine", "kept": "kept"}.get(status, f"marked {status}")
            c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                      (ts, d["identity_id"], "deletion", f"{site['name'] if site else d['site_key']}: {label}"))
        self.snapshot_score(d["identity_id"])

    # ------------------------------------------------------------------ scoring / alerts
    def snapshot_score(self, identity_id: int) -> int:
        open_f = self.db.q("SELECT severity FROM findings WHERE identity_id=? AND status='open'", (identity_id,))
        fixed = self.db.one("SELECT COUNT(*) n FROM findings WHERE identity_id=? AND status IN ('fixed','accepted')", (identity_id,))["n"]
        sc = score(open_f)
        with self.db.tx() as c:
            c.execute("INSERT INTO score_history(identity_id, day, score, open_findings, fixed_findings) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(identity_id, day) DO UPDATE SET score=excluded.score, open_findings=excluded.open_findings, "
                      "fixed_findings=excluded.fixed_findings", (identity_id, today(), sc, len(open_f), fixed))
        return sc

    def _alert(self, identity: dict, new: list[dict]):
        new.sort(key=lambda n: SEVERITY_ORDER.index(n["severity"]))
        worst = new[0]["severity"]
        lines = [f"• {n['severity'].upper()}: {n['title']}" + (f" ({n['source']})" if n.get("source") else "") for n in new[:12]]
        if len(new) > 12:
            lines.append(f"…and {len(new) - 12} more")
        notify.send(self.s, f"Exposure Watch: {len(new)} new finding{'s' * (len(new) != 1)} for {identity['name']}",
                    "\n".join(lines), priority="high" if worst in ("critical", "high") else "default")

    # ------------------------------------------------------------------ background
    def enqueue(self, identity_ids: list[int], check_ids: list[str] | None = None, manual: bool = False,
                only: list[str] | None = None) -> str:
        """Start now if idle, otherwise queue behind the running scan. Returns 'started' | 'queued' | 'duplicate'."""
        job = (tuple(identity_ids), tuple(check_ids or ()), manual, tuple(only or ()))
        with self._qlock:
            if self.run_async(identity_ids, check_ids, manual, only):
                return "started"
            if job in self._queue:
                return "duplicate"
            self._queue.append(job)
            self.state["queued"] = len(self._queue)
            return "queued"

    def _next_job(self) -> tuple | None:
        with self._qlock:
            job = self._queue.pop(0) if self._queue and not CANCEL.is_set() else None
            if CANCEL.is_set():
                self._queue.clear()
            self.state["queued"] = len(self._queue)
            return job

    def run_async(self, identity_ids: list[int], check_ids: list[str] | None = None, manual: bool = False,
                  only: list[str] | None = None) -> bool:
        if not self._run_lock.acquire(blocking=False):
            return False

        CANCEL.clear()

        def work():
            try:
                self.state.update(running=True, started_at=now(), last_error=None)
                for iid in identity_ids:
                    if CANCEL.is_set():
                        break
                    self.state.update(identity_id=iid)
                    self.run_identity(iid, check_ids, manual, only)
            except Exception as e:
                log.exception("scan run failed")
                self.state["last_error"] = str(e)
            finally:
                self.state.update(running=False, check=None, identity_id=None)
                self._run_lock.release()
                nxt = self._next_job()
                if nxt:
                    ids, checks, man, only_ = nxt
                    if not self.run_async(list(ids), list(checks) or None, man, list(only_) or None):
                        with self._qlock:          # something else started first: keep our place in line
                            self._queue.insert(0, nxt)
                            self.state["queued"] = len(self._queue)

        threading.Thread(target=work, daemon=True, name="scan").start()
        return True

    def stop(self, wait: float = 20) -> bool:
        """Ask a running scan to stop; returns True once nothing is running."""
        if not self.state["running"]:
            return True
        CANCEL.set()
        t0 = time.time()
        while self.state["running"] and time.time() - t0 < wait:
            time.sleep(0.2)
        return not self.state["running"]

    def scheduler_loop(self, stop: threading.Event):
        while not stop.wait(5 if not hasattr(self, "_sched_started") else 900):
            self._sched_started = True
            try:
                due = []
                for ident in self.db.q("SELECT id FROM identities"):
                    last = self.db.one("SELECT MAX(started_at) t FROM scans WHERE identity_id=?", (ident["id"],))["t"]
                    if not last or datetime.fromisoformat(last) < datetime.now(timezone.utc) - timedelta(hours=int(self.s.scan_interval_hours)):
                        due.append(ident["id"])
                if due:
                    log.info("scheduled scan for identities %s", due)
                    self.run_async(due)
            except Exception:
                log.exception("scheduler tick failed")


def wait_for_idle(engine: Engine, timeout: float = 600):
    t0 = time.time()
    while engine.state["running"] and time.time() - t0 < timeout:
        time.sleep(0.2)
