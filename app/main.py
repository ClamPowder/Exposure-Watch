"""Exposure Watch — self-hosted personal exposure monitoring."""
from __future__ import annotations

import base64
import json
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .config import load_settings
from .db import DB, identity_row, now
from .engine import Engine
from .remediation import FIX_WITHIN, GROUPS, SEVERITY_ORDER, score
from .removals import draft_request
from . import deletions as dl
from .scanners import SCANNER_BY_ID, SCANNERS
from .scanners.base import mask_email
from .scanners.phone import phone_key
from . import passwords

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# httpx logs every request URL at INFO. Some APIs (Shodan) take the key in the query string, and others carry your
# email or phone in the path, so keep those lines out of the console and `docker logs`.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)
STATIC = Path(__file__).resolve().parent.parent / "static"

settings = load_settings()
db = DB(settings.db_path)
engine = Engine(settings, db)
_stop = threading.Event()


def seed_identities():
    if db.one("SELECT COUNT(*) n FROM identities")["n"]:
        return
    for i in settings.identities:
        with db.tx() as c:
            c.execute("INSERT INTO identities(name, location, emails, usernames, phones, created_at) VALUES (?,?,?,?,?,?)",
                      (i["name"], i.get("location"), json.dumps(i.get("emails", [])),
                       json.dumps(i.get("usernames", [])), json.dumps(i.get("phones", [])), now()))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from .config import CONFIG_PATH
    log = logging.getLogger("exposurewatch")
    log.info("config.yaml: %s (%s)", CONFIG_PATH, "found" if CONFIG_PATH.exists() else "NOT FOUND")
    log.info(".env: %s", "found" if (CONFIG_PATH.parent / ".env").exists() else "not found")
    log.info("API keys loaded: HIBP=%s DeHashed=%s Brave=%s EmailRep=%s",
             *("yes" if k else "no" for k in (settings.hibp_api_key, settings.dehashed_api_key,
                                              settings.brave_api_key, settings.emailrep_api_key)))
    seed_identities()
    for ident in db.q("SELECT id FROM identities"):   # accounts found before the Deletions tab existed
        engine.sync_deletions(ident["id"])
    t = threading.Thread(target=engine.scheduler_loop, args=(_stop,), daemon=True, name="scheduler")
    t.start()
    yield
    _stop.set()


app = FastAPI(title="Exposure Watch", lifespan=lifespan, docs_url=None, redoc_url=None)


# ------------------------------------------------------------------ auth
LOCAL_NAMES = {"localhost", "127.0.0.1", "[::1]"}
PLACEHOLDER_PASSWORDS = {"change-me-to-something-long", "change-me", "changeme", "password", "admin"}
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
_failures: dict[str, deque] = defaultdict(deque)   # client ip -> recent failed logins
MAX_FAILURES, FAILURE_WINDOW = 10, 300


def host_name(request: Request) -> str:
    host = request.headers.get("host", "").strip().lower()
    if host.startswith("["):
        return host.split("]")[0] + "]"
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def host_allowed(request: Request) -> bool:
    """Blocks DNS rebinding: a web page whose domain re-resolves to 127.0.0.1 still sends its own Host header."""
    name = host_name(request)
    if name in LOCAL_NAMES:
        return True
    # Any other name means something is forwarding to us (a reverse proxy, Tailscale serve/funnel, a LAN
    # binding). A local proxy makes every request look like it comes from 127.0.0.1, which would skip the
    # password check, so non-local names always need APP_PASSWORD.
    if not settings.app_password:
        return False
    # With a password the browser won't send your credentials to a rebound origin, so any host is fine
    # unless you've listed the ones you use.
    return name in settings.allowed_hosts or not settings.allowed_hosts


def cross_site_write(request: Request) -> bool:
    """Blocks CSRF: a write must be a same-origin JSON request, which another site can't send without CORS."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return False
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return True
    origin = request.headers.get("origin")
    if origin and origin.split("://", 1)[-1].lower() != request.headers.get("host", "").lower():
        return True
    return not request.headers.get("content-type", "").lower().startswith("application/json")


@app.middleware("http")
async def auth(request: Request, call_next):
    if settings.app_password and settings.app_password.strip().lower() in PLACEHOLDER_PASSWORDS:
        return JSONResponse({"detail": "APP_PASSWORD is still the example value. Set your own in .env and restart."},
                            status_code=503)
    if not host_allowed(request):
        return JSONResponse({"detail": f"Host '{host_name(request)}' isn't allowed. Open the app via localhost, "
                                       "or set APP_PASSWORD (and list this name in ALLOWED_HOSTS)."}, status_code=421)
    ip = request.client.host if request.client else ""
    if settings.app_password:
        fails = _failures[ip]
        while fails and fails[0] < time.monotonic() - FAILURE_WINDOW:
            fails.popleft()
        if len(fails) >= MAX_FAILURES:
            return JSONResponse({"detail": "Too many failed sign-ins. Try again in a few minutes."}, status_code=429)
        header = request.headers.get("authorization", "")
        ok = False
        if header.lower().startswith("basic "):
            try:
                user, _, pw = base64.b64decode(header[6:]).decode().partition(":")
                ok = secrets.compare_digest(user.encode(), settings.app_user.encode()) & \
                    secrets.compare_digest(pw.encode(), settings.app_password.encode())
            except Exception:
                ok = False
        if not ok:
            if header:
                fails.append(time.monotonic())
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Exposure Watch"'})
        fails.clear()
    elif ip not in ("127.0.0.1", "::1", "testclient"):
        return JSONResponse({"detail": "Set APP_PASSWORD to allow non-localhost access."}, status_code=403)
    if cross_site_write(request):
        return JSONResponse({"detail": "Cross-site request blocked."}, status_code=403)
    resp = await call_next(request)
    resp.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                         "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                         "Content-Security-Policy": CSP, "Cross-Origin-Opener-Policy": "same-origin",
                         "Cross-Origin-Resource-Policy": "same-origin"})
    return resp


# ------------------------------------------------------------------ helpers
def get_identity(identity_id: int) -> dict:
    row = db.one("SELECT * FROM identities WHERE id=?", (identity_id,))
    if not row:
        raise HTTPException(404, "identity not found")
    return identity_row(row)


def public_finding(f: dict, reveal: bool = False) -> dict:
    out = {k: f[k] for k in ("id", "identity_id", "check_id", "kind", "group_key", "title", "source", "source_year",
                             "url", "severity", "status", "first_seen", "last_seen", "resolved_at", "resolved_by")}
    out["in_circulation"] = bool(f["in_circulation"])
    out["details"] = json.loads(f["details"] or "{}")
    mask = json.loads(f["mask"]) if f["mask"] else None
    out["mask"] = mask
    out["has_value"] = f["value"] is not None
    # Masked values never leave the server in full unless explicitly revealed.
    hide = bool(mask and f["value"]) and not reveal
    out["value"] = apply_mask(f["value"], mask) if hide else f["value"]
    out["masked"] = hide
    out["revealable"] = bool(mask and f["value"])
    return out


def apply_mask(text: str, spec: dict) -> str:
    chars, n = list(text), len(text)
    keep = set(spec.get("keep") or [])
    head, tail = spec.get("head", 0), spec.get("tail", 0)
    is_date = any(ch in "/-." for ch in text) and sum(ch.isdigit() for ch in text) >= 6
    out, run = [], 0
    for i, ch in enumerate(chars):
        visible = i < head or i >= n - tail or i in keep or (is_date and ch in "/-.")
        if visible:
            out.append(ch)
            run = 0
            continue
        if run < 7:
            out.append("•")
        elif run == 7:
            out.append("…")
        run += 1
    return "".join(out)


# ------------------------------------------------------------------ identities
class IdentityIn(BaseModel):
    name: str = Field(min_length=1)
    location: str | None = None
    emails: list[str] = []
    usernames: list[str] = []
    phones: list[str] = Field(default=[], max_length=50)
    domains: list[str] = Field(default=[], max_length=50)
    names: list[str] = []
    ssids: list[str] = []


@app.get("/api/identities")
def list_identities():
    out = []
    for r in db.q("SELECT * FROM identities ORDER BY id"):
        i = identity_row(r)
        open_f = db.q("SELECT severity FROM findings WHERE identity_id=? AND status='open'", (i["id"],))
        i["score"], i["open_findings"] = score(open_f), len(open_f)
        i["deletions_todo"] = db.one("SELECT COUNT(*) n FROM deletions WHERE identity_id=? AND status IN ('found','reappeared')",
                                     (i["id"],))["n"]
        out.append(i)
    return out


def assert_identifiers_free(body: "IdentityIn", exclude_id: int | None = None):
    """An email/username can belong to only one identity — otherwise scans and results overlap."""
    wanted = {x.lower(): x for x in clean(body.emails) + clean(body.usernames)}
    wanted.update({"tel:" + phone_key(p): p for p in clean(body.phones) if phone_key(p)})
    for row in db.q("SELECT * FROM identities"):
        if row["id"] == exclude_id:
            continue
        other = identity_row(row)
        theirs = {x.lower() for x in other["emails"] + other["usernames"]} | {"tel:" + phone_key(p) for p in other["phones"]}
        clash = [wanted[k] for k in wanted if k in theirs]
        if clash:
            raise HTTPException(409, f"{', '.join(clash)} already belongs to “{other['name']}”. "
                                     f"Use Move to own identity on that identity instead.")


@app.post("/api/identities")
def create_identity(body: IdentityIn):
    assert_identifiers_free(body)
    with db.tx() as c:
        iid = c.execute("INSERT INTO identities(name, location, emails, usernames, phones, domains, names, ssids, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        (body.name, body.location, json.dumps(clean(body.emails)), json.dumps(clean(body.usernames)),
                         json.dumps(clean(body.phones)), json.dumps(clean_domains(body.domains)), json.dumps(clean(body.names)),
                         json.dumps(clean(body.ssids)), now())).lastrowid
    return get_identity(iid)


@app.put("/api/identities/{identity_id}")
def update_identity(identity_id: int, body: IdentityIn):
    get_identity(identity_id)
    assert_identifiers_free(body, exclude_id=identity_id)
    with db.tx() as c:
        c.execute("UPDATE identities SET name=?, location=?, emails=?, usernames=?, phones=?, domains=?, names=?, ssids=? WHERE id=?",
                  (body.name, body.location, json.dumps(clean(body.emails)), json.dumps(clean(body.usernames)),
                   json.dumps(clean(body.phones)), json.dumps(clean_domains(body.domains)), json.dumps(clean(body.names)),
                   json.dumps(clean(body.ssids)), identity_id))
    return get_identity(identity_id)


@app.delete("/api/identities/{identity_id}")
def delete_identity(identity_id: int):
    get_identity(identity_id)
    with db.tx() as c:
        c.execute("DELETE FROM identities WHERE id=?", (identity_id,))
    return {"ok": True}


class ClearIn(BaseModel):
    identifier: str | None = None     # omit to clear everything for the identity
    rescan: bool = False              # start a fresh full scan straight after


@app.post("/api/identities/{identity_id}/clear")
def clear_identity(identity_id: int, body: ClearIn):
    get_identity(identity_id)
    if engine.state["running"] and not engine.stop():
        raise HTTPException(409, "Couldn't stop the running scan — try again in a few seconds.")
    out = engine.clear_results(identity_id, body.identifier)
    out["scan_started"] = engine.enqueue([identity_id], manual=True,
                                         only=[body.identifier] if body.identifier else None) != "duplicate" if body.rescan else False
    return out


class SplitIn(BaseModel):
    identifier: str
    name: str | None = None


@app.post("/api/identities/{identity_id}/split")
def split_identity(identity_id: int, body: SplitIn):
    get_identity(identity_id)
    if engine.state["running"] and not engine.stop():
        raise HTTPException(409, "Couldn't stop the running scan — try again in a few seconds.")
    try:
        return {"id": engine.split_identifier(identity_id, body.identifier, body.name)}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/identities/{identity_id}/counts")
def identifier_counts(identity_id: int):
    ident = get_identity(identity_id)
    rows = db.q("SELECT lower(identifier) k, COUNT(*) n FROM findings WHERE identity_id=? GROUP BY lower(identifier)", (identity_id,))
    by = {r["k"]: r["n"] for r in rows}
    return {"identifiers": {x: by.get(x.lower(), 0) for x in ident["emails"] + ident["usernames"] + ident["phones"]},
            "identity_wide": by.get(None, 0)}


def clean_domains(items: list[str]) -> list[str]:
    out = []
    for d in items:
        d = d.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].removeprefix("www.").strip(".")
        if d and "." in d and d not in out:
            out.append(d)
    return out


def clean(items: list[str]) -> list[str]:
    seen = []
    for x in items:
        x = x.strip()
        if not x:
            continue
        if not valid_identifier(x):
            raise HTTPException(400, f"{x[:60]!r} isn't a valid entry (no leading '-', control characters or over 254 characters).")
        if x.lower() not in [s.lower() for s in seen]:
            seen.append(x)
    return seen


def valid_identifier(x: str) -> bool:
    """Identifiers are passed to command-line tools and URL templates; refuse anything that could act as an option."""
    return 0 < len(x) <= 254 and not x.startswith("-") and not any(ord(ch) < 32 or ord(ch) == 127 for ch in x)


# ------------------------------------------------------------------ overview
@app.get("/api/overview/{identity_id}")
def overview(identity_id: int, days: int = 30):
    ident = get_identity(identity_id)
    findings = db.q("SELECT * FROM findings WHERE identity_id=?", (identity_id,))
    open_f = [f for f in findings if f["status"] == "open"]
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    by_sev = {s: sum(1 for f in open_f if f["severity"] == s) for s in SEVERITY_ORDER}
    groups = {}
    for f in open_f:
        g = groups.setdefault(f["group_key"], {"key": f["group_key"], "count": 0, "highest": "info",
                                                "title": GROUPS.get(f["group_key"], {}).get("title", f["group_key"])})
        g["count"] += 1
        if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(g["highest"]):
            g["highest"] = f["severity"]
    group_list = sorted(groups.values(), key=lambda g: (SEVERITY_ORDER.index(g["highest"]), -g["count"]))
    for g in group_list:
        g["fix_within"] = FIX_WITHIN[g["highest"]]
    history = db.q("SELECT day, score, open_findings, fixed_findings FROM score_history WHERE identity_id=? AND day>=? ORDER BY day",
                   (identity_id, since[:10]))
    events = db.q("SELECT * FROM events WHERE identity_id=? ORDER BY id DESC LIMIT 25", (identity_id,))
    removals = db.q("SELECT status, COUNT(*) n FROM removals WHERE identity_id=? GROUP BY status", (identity_id,))
    engine.sync_deletions(identity_id)
    dels = db.q("SELECT status, COUNT(*) n FROM deletions WHERE identity_id=? GROUP BY status", (identity_id,))
    return {
        "identity": ident,
        "score": score(open_f),
        "open": len(open_f),
        "fixed_in_period": sum(1 for f in findings if f["status"] in ("fixed", "accepted") and (f["resolved_at"] or "") >= since),
        "new_in_period": sum(1 for f in findings if f["first_seen"] >= since),
        "by_severity": by_sev,
        "groups": group_list,
        "history": history,
        "events": events,
        "removals": {r["status"]: r["n"] for r in removals},
        "deletions": {r["status"]: r["n"] for r in dels},
        "scans": scan_status(identity_id),
        "engine": engine.state,
    }


def scan_status(identity_id: int) -> list[dict]:
    out = []
    for cls in SCANNERS:
        last = db.one("SELECT * FROM scans WHERE identity_id=? AND check_id=? ORDER BY id DESC LIMIT 1", (identity_id, cls.id))
        runs = db.one("SELECT COUNT(*) n FROM scans WHERE identity_id=? AND check_id=?", (identity_id, cls.id))["n"]
        open_n = db.one("SELECT COUNT(*) n FROM findings WHERE identity_id=? AND check_id=? AND status='open'", (identity_id, cls.id))["n"]
        days = {"email_lookup": (settings.dehashed_interval_days, " (credits)"),
                "username_search": (settings.username_interval_days, ""), "domain_exposure": (settings.domain_interval_days, ""),
                "leak_search": (settings.intelx_interval_days, " (credits)")}
        mode = f"Every {days[cls.id][0]}d{days[cls.id][1]}" if cls.id in days else f"Every {settings.scan_interval_hours}h"
        out.append({"id": cls.id, "name": cls.name, "description": cls.description, "runs": runs, "open_findings": open_n,
                    "last": last, "mode": mode})
    return out


# ------------------------------------------------------------------ findings
@app.get("/api/findings/{identity_id}")
def findings(identity_id: int, status: str = "open", group: str | None = None, check: str | None = None, reveal: bool = False):
    get_identity(identity_id)
    sql, args = "SELECT * FROM findings WHERE identity_id=?", [identity_id]
    if status != "all":
        sql += " AND status=?"
        args.append(status)
    if group:
        sql += " AND group_key=?"
        args.append(group)
    if check:
        sql += " AND check_id=?"
        args.append(check)
    rows = [public_finding(f, reveal) for f in db.q(sql, tuple(args))]
    # values from per-record sources (DeHashed) carry no date; borrow the year from the breach of the same name
    years = {r["source"].lower(): r["source_year"] for r in
             db.q("SELECT source, MAX(source_year) source_year FROM findings WHERE identity_id=? AND source_year IS NOT NULL "
                  "AND source IS NOT NULL GROUP BY source", (identity_id,))}
    for r in rows:
        if not r["source_year"] and r["source"]:
            r["source_year"] = years.get(r["source"].lower())
    rows.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), not f["in_circulation"], f["group_key"], f["title"]))
    return rows


@app.get("/api/identities/{identity_id}/password-patterns")
def password_patterns(identity_id: int, reveal: bool = False):
    """Groups this identity's leaked passwords into base patterns (computed locally, never sent anywhere)."""
    ident = get_identity(identity_id)
    rows = db.q("SELECT value, title, source, source_year, in_circulation, status FROM findings "
                "WHERE identity_id=? AND kind='password'", (identity_id,))
    years = {r["source"].lower(): r["source_year"] for r in
             db.q("SELECT source, MAX(source_year) source_year FROM findings WHERE identity_id=? AND source_year IS NOT NULL "
                  "AND source IS NOT NULL GROUP BY source", (identity_id,))}
    for r in rows:
        if not r["source_year"] and r["source"]:
            r["source_year"] = years.get(r["source"].lower())
    tokens = [w for n in ident["names"] + [ident["name"]] for w in n.split()]
    tokens += ident["usernames"] + [e.split("@")[0] for e in ident["emails"]]
    out = passwords.analyze(rows, tokens, reveal=reveal)
    out["stored"] = any(r["value"] for r in rows) or not rows
    out["store_secrets"] = settings.store_secrets
    return out


@app.get("/api/findings/{identity_id}/{finding_id}/reveal")
def reveal(identity_id: int, finding_id: int):
    f = db.one("SELECT value FROM findings WHERE id=? AND identity_id=?", (finding_id, identity_id))
    if not f:
        raise HTTPException(404)
    return {"value": f["value"]}


class StatusIn(BaseModel):
    status: str


@app.post("/api/findings/{identity_id}/{finding_id}/status")
def set_finding_status(identity_id: int, finding_id: int, body: StatusIn):
    if body.status not in ("open", "fixed", "accepted"):
        raise HTTPException(400, "status must be open, fixed or accepted")
    f = db.one("SELECT * FROM findings WHERE id=? AND identity_id=?", (finding_id, identity_id))
    if not f:
        raise HTTPException(404)
    resolved = body.status != "open"
    with db.tx() as c:
        c.execute("UPDATE findings SET status=?, resolved_at=?, resolved_by=? WHERE id=?",
                  (body.status, now() if resolved else None, "user" if resolved else None, finding_id))
        c.execute("INSERT INTO events(at, identity_id, kind, message) VALUES (?,?,?,?)",
                  (now(), identity_id, "fixed" if resolved else "reopened", f"Marked {body.status}: {f['title']}"))
    engine.snapshot_score(identity_id)
    return {"ok": True}


@app.get("/api/groups")
def groups():
    return {"groups": GROUPS, "fix_within": FIX_WITHIN, "severity_order": SEVERITY_ORDER}


# ------------------------------------------------------------------ scans
class ScanIn(BaseModel):
    identity_id: int | None = None
    checks: list[str] | None = None


@app.post("/api/scan")
def start_scan(body: ScanIn):
    ids = [body.identity_id] if body.identity_id else [r["id"] for r in db.q("SELECT id FROM identities")]
    if not ids:
        raise HTTPException(400, "Add an identity first.")
    if body.checks and any(c not in SCANNER_BY_ID for c in body.checks):
        raise HTTPException(400, "unknown check")
    outcome = engine.enqueue(ids, body.checks, manual=True)
    return {"started": outcome == "started", "queued": outcome in ("queued", "duplicate")}


@app.post("/api/scan/stop")
def stop_scan():
    return {"stopped": engine.stop()}


@app.get("/api/scan/state")
def scan_state():
    return engine.state


@app.get("/api/scans/{identity_id}/history")
def scan_history(identity_id: int, limit: int = 100):
    return db.q("SELECT * FROM scans WHERE identity_id=? ORDER BY id DESC LIMIT ?", (identity_id, limit))


# ------------------------------------------------------------------ suggested identifiers (pivoting)
@app.get("/api/suggestions/{identity_id}")
def suggestions(identity_id: int, status: str = "pending"):
    get_identity(identity_id)
    rows = db.q("SELECT * FROM suggestions WHERE identity_id=? AND (?='all' OR status=?) ORDER BY first_seen DESC, value",
                (identity_id, status, status))
    for r in rows:
        r["sources"] = json.loads(r["sources"])
    return rows


class SuggestionAction(BaseModel):
    action: str          # accept | dismiss
    scan: bool = True


@app.post("/api/suggestions/{identity_id}/{suggestion_id}")
def act_on_suggestion(identity_id: int, suggestion_id: int, body: SuggestionAction):
    s = db.one("SELECT * FROM suggestions WHERE id=? AND identity_id=?", (suggestion_id, identity_id))
    if not s:
        raise HTTPException(404)
    if body.action == "dismiss":
        with db.tx() as c:
            c.execute("UPDATE suggestions SET status='dismissed' WHERE id=?", (suggestion_id,))
        return {"ok": True}
    if body.action != "accept":
        raise HTTPException(400, "action must be accept or dismiss")
    try:
        engine.accept_suggestion(suggestion_id)
    except ValueError as e:
        raise HTTPException(400, str(e))
    started = False
    if body.scan:  # search just the new identifier — 1 DeHashed credit, no false auto-fixes
        started = engine.enqueue([identity_id], ["breach_check", "darkweb_scan", "email_lookup"] if s["kind"] == "email"
                                   else ["darkweb_scan", "email_lookup"], manual=True, only=[s["value"]]) != "duplicate"
    return {"ok": True, "scan_started": started}


# ------------------------------------------------------------------ removals
@app.get("/api/brokers")
def brokers():
    return engine.brokers


@app.get("/api/removals/{identity_id}")
def removals(identity_id: int):
    get_identity(identity_id)
    rows = db.q("SELECT * FROM removals WHERE identity_id=? ORDER BY CASE status WHEN 'relisted' THEN 0 WHEN 'found' THEN 1 "
                "WHEN 'sent' THEN 2 WHEN 'in_review' THEN 3 WHEN 'removed' THEN 4 ELSE 5 END, broker_id", (identity_id,))
    today_s = datetime.now(timezone.utc).date().isoformat()
    for r in rows:
        b = engine.broker_by_id.get(r["broker_id"], {"name": r["broker_id"]})
        r["broker"] = b
        r["due"] = bool(r["next_check"] and r["next_check"] <= today_s)
    return rows


class RemovalAdd(BaseModel):
    broker_id: str
    listing_url: str | None = None


@app.post("/api/removals/{identity_id}")
def add_removal(identity_id: int, body: RemovalAdd):
    get_identity(identity_id)
    if body.broker_id not in engine.broker_by_id:
        raise HTTPException(400, "unknown broker")
    with db.tx() as c:
        c.execute("INSERT OR IGNORE INTO removals(identity_id, broker_id, listing_url, status, found_at) VALUES (?,?,?,'found',?)",
                  (identity_id, body.broker_id, body.listing_url, now()))
    return {"ok": True}


class RemovalUpdate(BaseModel):
    status: str
    notes: str | None = None
    listing_url: str | None = None


@app.post("/api/removals/{identity_id}/{removal_id}")
def update_removal(identity_id: int, removal_id: int, body: RemovalUpdate):
    if body.status not in ("found", "sent", "in_review", "removed", "relisted", "not_listed"):
        raise HTTPException(400, "bad status")
    if not db.one("SELECT 1 FROM removals WHERE id=? AND identity_id=?", (removal_id, identity_id)):
        raise HTTPException(404)
    engine.set_removal_status(removal_id, body.status, body.notes, body.listing_url)
    return {"ok": True}


@app.get("/api/removals/{identity_id}/{removal_id}/draft")
def removal_draft(identity_id: int, removal_id: int):
    r = db.one("SELECT * FROM removals WHERE id=? AND identity_id=?", (removal_id, identity_id))
    if not r:
        raise HTTPException(404)
    return draft_request(engine.broker_by_id.get(r["broker_id"], {"name": r["broker_id"], "domain": ""}),
                         get_identity(identity_id), r["listing_url"])


# ------------------------------------------------------------------ account deletions
DELETION_ORDER = {"reappeared": 0, "found": 1, "requested": 2, "deleted": 3, "kept": 4, "not_mine": 5}


def site_public(site: dict | None) -> dict | None:
    if not site:
        return None
    keep = ("id", "name", "url", "difficulty", "notes", "email", "privacy_email", "link", "domains")
    out = {k: site[k] for k in keep if k in site}
    out["domains"] = out.get("domains", [])[:3]
    out["difficulty_text"] = dl.DIFFICULTY_TEXT.get(site.get("difficulty"))
    return out


@app.get("/api/deletions/meta")
def deletions_meta():
    m = engine.catalog.meta
    return {"sites": len(engine.catalog.sites), "upstream": m.get("upstream"), "generic_steps": dl.GENERIC_STEPS,
            "laws": {k: v["name"] for k, v in dl.LAWS.items()}}


@app.get("/api/deletions/{identity_id}")
def deletions(identity_id: int, reveal: bool = False):
    ident = get_identity(identity_id)
    engine.sync_deletions(identity_id)
    rows = db.q("SELECT * FROM deletions WHERE identity_id=?", (identity_id,))
    fids = [r["finding_id"] for r in rows if r["finding_id"]]
    fmap = {f["id"]: f for f in db.q(f"SELECT * FROM findings WHERE id IN ({','.join('?' * len(fids))})", tuple(fids))} if fids else {}
    today_s = datetime.now(timezone.utc).date().isoformat()
    for r in rows:
        f = fmap.get(r["finding_id"])
        site = engine.catalog.by_id.get(r["site_key"]) or (engine.catalog.for_finding(f) if f else None)
        r["site"] = site_public(site)
        r["finding"] = public_finding(f, reveal) if f else None
        r["display_name"] = site["name"] if site else ((f or {}).get("source") or r["site_key"])
        r["account_url"] = (f or {}).get("url")
        r["account_host"] = dl.host_of(r["account_url"]) or dl.host_of((f or {}).get("source"))
        r["via"] = ((r["finding"] or {}).get("details") or {}).get("via")
        r["username_only"] = bool(f and f["check_id"] == "username_search")
        r["gone"] = bool(f and r["status"] in ("found", "reappeared") and f["status"] == "fixed" and f["resolved_by"] == "auto")
        r["due"] = bool(r["next_check"] and r["next_check"] <= today_s and r["status"] in ("requested", "deleted"))
        # the identifier is the user's own email/phone: masked like the finding unless revealed
        if r["finding"] and r["finding"]["masked"]:
            r["identifier"] = r["finding"]["value"]
        elif not r["finding"] and not reveal and "@" in r["identifier"]:
            r["identifier"] = apply_mask(r["identifier"], mask_email(r["identifier"]))
    rows.sort(key=lambda r: (DELETION_ORDER.get(r["status"], 9), not r["due"],
                             {"easy": 0, "medium": 1, "limited": 2, "hard": 3, "impossible": 4}.get((r["site"] or {}).get("difficulty"), 5),
                             r["display_name"].lower()))
    return {"rows": rows, "laws_default": dl.laws_for(ident.get("location"))}


class DeletionUpdate(BaseModel):
    status: str
    notes: str | None = None
    method: str | None = None
    deadline_days: int | None = Field(None, ge=1, le=120)


@app.post("/api/deletions/{identity_id}/{deletion_id}")
def update_deletion(identity_id: int, deletion_id: int, body: DeletionUpdate):
    if body.status not in dl.STATUSES:
        raise HTTPException(400, "bad status")
    if body.method is not None and body.method not in ("self_service", "email", "legal"):
        raise HTTPException(400, "bad method")
    if not db.one("SELECT 1 FROM deletions WHERE id=? AND identity_id=?", (deletion_id, identity_id)):
        raise HTTPException(404)
    engine.set_deletion_status(deletion_id, body.status, body.notes, body.method, body.deadline_days)
    return {"ok": True}


@app.get("/api/deletions/{identity_id}/{deletion_id}/draft")
def deletion_draft(identity_id: int, deletion_id: int, kind: str = "auto", laws: str | None = None):
    d = db.one("SELECT * FROM deletions WHERE id=? AND identity_id=?", (deletion_id, identity_id))
    if not d:
        raise HTTPException(404)
    if kind not in ("auto", "account", "legal"):
        raise HTTPException(400, "bad kind")
    f = db.one("SELECT * FROM findings WHERE id=?", (d["finding_id"],)) if d["finding_id"] else None
    site = engine.catalog.by_id.get(d["site_key"])
    law_list = None if laws is None else [x for x in laws.split(",") if x in dl.LAWS]
    out = dl.draft(site, get_identity(identity_id), d, f, law_list, kind)
    out["has_account_email"] = bool(site and site.get("email"))
    return out


# ------------------------------------------------------------------ footprint graph
@app.get("/api/footprint/{identity_id}")
def footprint(identity_id: int, include_fixed: bool = False):
    """Graph of the identity's exposure. Each node lists the finding ids it represents (fids), its worst
    severity, and whether all of its findings are resolved — the UI clusters, filters and explains from that."""
    ident = get_identity(identity_id)
    nodes: dict[str, dict] = {"me": {"id": "me", "label": ident["name"], "type": "identity", "severity": None, "fids": []}}
    edges: dict[tuple, None] = {}
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}

    def node(nid, label, typ, sev=None):
        n = nodes.get(nid)
        if n is None:
            n = nodes[nid] = {"id": nid, "label": label, "type": typ, "severity": None, "fids": []}
        if sev and (n["severity"] is None or rank[sev] < rank[n["severity"]]):
            n["severity"] = sev
        return nid

    def attach(nid, f):
        nodes[nid]["fids"].append(f["id"])
        node(nid, None, None, f["severity"])

    def link(a, b):
        edges[(a, b)] = None

    for e in ident["emails"]:
        link("me", node(f"email:{e.lower()}", apply_mask(e, {"head": 1, "keep": list(range(e.find('@'), len(e)))}), "email"))
    for u in ident["usernames"]:
        link("me", node(f"user:{u.lower()}", u, "username"))
    for p in ident["phones"]:
        link("me", node(f"phone:{phone_key(p)}", apply_mask(p, {"head": 5, "tail": 2}), "phone_id"))
    statuses = ("open", "fixed", "accepted") if include_fixed else ("open",)
    rows = db.q(f"SELECT * FROM findings WHERE identity_id=? AND status IN ({','.join('?' * len(statuses))})",
                (identity_id, *statuses))
    status_of = {r["id"]: r["status"] for r in rows}
    primary = f"email:{ident['emails'][0].lower()}" if ident["emails"] else "me"

    def identifier_anchor(value: str | None) -> str | None:
        v = (value or "").lower()
        if any(v == e.lower() for e in ident["emails"]):
            return f"email:{v}"
        if any(v == u.lower() for u in ident["usernames"]):
            return f"user:{v}"
        if v and any(v == p.lower() for p in ident["phones"]):
            return f"phone:{phone_key(v)}"
        return None

    source_anchor: dict[str, str] = {}
    for f in rows:
        if f["kind"] in ("breach", "paste", "stealer", "leak_file") and f["source"]:
            source_anchor.setdefault(f["source"].lower(), identifier_anchor(f["value"]) or primary)

    for f in rows:
        pf = public_finding(f)
        kind = f["kind"]
        if kind in ("broker", "mention"):
            typ = "broker" if kind == "broker" else "web"
            nid = node(f"{typ}:{(f['source'] or f['title']).lower()}", f["source"] or f["title"], typ)
            link("me", nid)
        elif kind in ("open_port", "vuln", "ip_reputation"):
            d = json.loads(f["details"] or "{}")
            scope = d.get("scope", "home")
            if scope == "home":
                anchor = node("net:home", "Home network", "network")
                link("me", anchor)
            else:
                host = scope.split(":", 1)[-1]
                anchor = node(f"host:{host}", host, "host")
                apex = ".".join(host.split(".")[-2:])
                link("me", node(f"domain:{apex}", apex, "domain"))
                link(f"domain:{apex}", anchor)
            label = (f"{d.get('service') or ''} :{d.get('port')}" if kind == "open_port"
                     else d.get("cve") or f["title"])
            nid = node(f"svc:{f['id']}", label.strip(), "service" if kind == "open_port" else "vuln")
            link(anchor, nid)
        elif kind == "subdomain":
            d = json.loads(f["details"] or "{}")
            dom = node(f"domain:{d.get('domain')}", d.get("domain") or "", "domain")
            link("me", dom)
            nid = node(f"host:{f['value']}", f["value"], "host")
            link(dom, nid)
            if d.get("points_home"):
                link("me", node("net:home", "Home network", "network"))
                link(nid, "net:home")
        elif kind == "wifi_location":
            anchor = node("net:wifi", "Home Wi-Fi", "network")
            link("me", anchor)
            nid = node(f"wifi:{f['id']}", f"{f['title']}: {pf['value'] or ''}", "wifi_location")
            link(anchor, nid)
        elif kind in ("email_config", "email_reputation"):
            dom = (f["source"] or "").lower()
            anchor = next((f"email:{e.lower()}" for e in ident["emails"]
                           if e.lower().endswith("@" + dom) or e.lower() == (f["value"] or "").lower()), primary)
            nid = node(f"cfg:{f['id']}", f["title"], "email_config")
            link(anchor, nid)
        elif kind in ("breach", "paste", "stealer", "account", "leak_file"):
            typ = "breach" if kind in ("paste", "leak_file") else kind
            anchor = identifier_anchor(f["value"]) or primary
            nid = node(f"{typ}:{(f['source'] or f['title']).lower()}", f["source"] or f["title"], typ)
            link(anchor, nid)
        else:  # leaked values hang off the breach they came from
            src_key = (f["source"] or "unknown").lower()
            src = next((k for k in (f"breach:{src_key}", f"stealer:{src_key}") if k in nodes), None) \
                or node(f"breach:{src_key}", f["source"] or "Unknown", "breach")
            link(source_anchor.get(src_key) or identifier_anchor(f.get("identifier")) or primary, src)
            nid = node(f"val:{f['id']}", f"{f['title']}: {pf['value'] or ''}", kind)
            link(src, nid)
        attach(nid, f)
    for n in nodes.values():
        n["resolved"] = bool(n["fids"]) and all(status_of.get(i) != "open" for i in n["fids"])
    return {"nodes": list(nodes.values()), "edges": [{"from": a, "to": b} for a, b in edges]}


# ------------------------------------------------------------------ report + settings
@app.get("/api/report/{identity_id}")
def report(identity_id: int, days: int = 30):
    ov = overview(identity_id, days)
    ov["findings"] = findings(identity_id, status="open", reveal=False)
    ov["removals_list"] = removals(identity_id)
    ov["deletions_list"] = deletions(identity_id)["rows"]
    ov["period"] = {"from": (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat(),
                    "to": datetime.now(timezone.utc).date().isoformat()}
    ov["generated"] = now()
    ov["groups_meta"] = GROUPS
    return ov


@app.get("/api/settings")
def get_settings():
    return {
        "sources": {
            "hibp": bool(settings.hibp_api_key), "dehashed": bool(settings.dehashed_api_key),
            "brave": bool(settings.brave_api_key), "emailrep": bool(settings.emailrep_api_key),
            "shodan": bool(settings.shodan_api_key), "intelx": bool(settings.intelx_api_key),
            "leakcheck_pro": bool(settings.leakcheck_api_key), "breachdirectory": bool(settings.breachdirectory_api_key), "internetdb": True, "whatsmyname": True,
            "maigret": bool(__import__("shutil").which("maigret")) or __import__("importlib.util").util.find_spec("maigret") is not None,
            "hudsonrock": True, "leakcheck": True, "pwnedpasswords": True,
            "holehe": __import__("shutil").which("holehe") is not None,
            "ignorant": __import__("shutil").which("ignorant") is not None,
            "wigle": bool(settings.wigle_api_key),
        },
        "alerts": {"ntfy": bool(settings.ntfy_url), "webhook": bool(settings.webhook_url), "email": bool(settings.smtp_host)},
        "scan_interval_hours": settings.scan_interval_hours,
        "store_secrets": settings.store_secrets,
        "mask_values": settings.mask_values,
        "auth": bool(settings.app_password),
    }


@app.post("/api/exposure/{identity_id}/rescan")
def shodan_rescan(identity_id: int):
    """Ask Shodan to re-scan your own home IP(s) now (1 scan credit per IP)."""
    get_identity(identity_id)
    if not settings.shodan_api_key:
        raise HTTPException(400, "Needs SHODAN_API_KEY.")
    import httpx
    from .scanners.base import ScanResult
    from .scanners.exposure import detect_public_ips
    with httpx.Client(timeout=20) as c:
        ips = list(settings.home_ips or []) or detect_public_ips(c, ScanResult())
        if not ips:
            raise HTTPException(502, "Couldn't determine your public IP.")
        r = c.post("https://api.shodan.io/shodan/scan", params={"key": settings.shodan_api_key}, data={"ips": ",".join(ips)})
    try:
        data = r.json()
    except ValueError:
        data = {}
    if r.status_code != 200:
        raise HTTPException(r.status_code, data.get("error") or "Shodan refused the scan request.")
    db.event("scan", f"Requested Shodan rescan of {', '.join(ips)} ({data.get('credits_left', '?')} scan credits left)", identity_id)
    return {"ips": ips, "credits_left": data.get("credits_left"), "id": data.get("id")}


@app.post("/api/alerts/test")
def test_alert():
    from . import notify
    sent = notify.send(settings, "Exposure Watch test", "Alerts are working.")
    return {"sent": sent}


# ------------------------------------------------------------------ static
@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
