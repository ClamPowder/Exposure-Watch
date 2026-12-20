"""Offline tests: every external API is mocked with httpx.MockTransport."""
import base64
import hashlib
import importlib
import json
import os

import httpx
import pytest

from app.config import Settings
from app.db import DB
from app.engine import Engine
from app.scanners.accounts import parse_holehe
from app.scanners.base import Finding, ScanResult
from app.scanners.breach import BreachCheck
from app.scanners.email_lookup import EmailLookup
from app.scanners.stealer import DarkwebScan

IDENT = {"id": 1, "name": "Sample Person", "location": "Springfield, Ontario",
         "emails": ["sample@example.com"], "usernames": ["sampleuser"], "phones": []}


def mock_client(handler):
    def client(self):
        return httpx.Client(transport=httpx.MockTransport(handler))
    return client


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "t.db", hibp_api_key="k", dehashed_api_key="d", brave_api_key="b")


@pytest.fixture
def engine(settings):
    db = DB(settings.db_path)
    with db.tx() as c:
        c.execute("INSERT INTO identities(id,name,location,emails,usernames,phones,created_at) VALUES (1,?,?,?,?,'[]','x')",
                  (IDENT["name"], IDENT["location"], json.dumps(IDENT["emails"]), json.dumps(IDENT["usernames"])))
    return Engine(settings, db)


def test_breach_check(monkeypatch, settings):
    monkeypatch.setattr("app.scanners.breach.polite_sleep", lambda s: None)

    def handler(req):
        if "breachedaccount" in req.url.path:
            assert req.headers["hibp-api-key"] == "k"
            return httpx.Response(200, json=[{"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04",
                                              "DataClasses": ["Email addresses", "Passwords"]}])
        if "pasteaccount" in req.url.path:
            return httpx.Response(404)
        if "leakcheck" in req.url.host:
            return httpx.Response(200, json={"success": True, "found": 1, "fields": ["username"],
                                             "sources": [{"name": "Example.com", "date": "2019-05"}]})
        raise AssertionError(req.url)

    monkeypatch.setattr(BreachCheck, "client", mock_client(handler))
    res = BreachCheck(settings).run(IDENT)
    assert res.status == "ok"
    assert {(f.source, f.severity, f.source_year) for f in res.findings} == {("Adobe", "high", 2013), ("Example.com", "medium", 2019)}


def test_breach_partial_without_key(monkeypatch, settings):
    settings.hibp_api_key = None
    monkeypatch.setattr(BreachCheck, "client", mock_client(lambda r: httpx.Response(200, json={"success": False, "error": "Not found"})))
    res = BreachCheck(settings).run(IDENT)
    assert res.status == "partial" and not res.findings


def test_darkweb_scan(monkeypatch, settings):
    def handler(req):
        if req.url.params.get("email"):
            return httpx.Response(200, json={"stealers": [{"computer_name": "DESKTOP-1", "date_compromised": "2023-03-14T00:00:00",
                                                            "stealer_family": "RedLine", "operating_system": "Windows 10"}]})
        return httpx.Response(200, json={"stealers": []})
    monkeypatch.setattr(DarkwebScan, "client", mock_client(handler))
    res = DarkwebScan(settings).run(IDENT)
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity == "critical" and f.in_circulation and f.source_year == 2023 and "DESKTOP-1" in f.title


def test_email_lookup_marks_circulating_passwords(monkeypatch, settings):
    leaked = "Maple2014!"
    sha = hashlib.sha1(leaked.encode()).hexdigest().upper()

    def handler(req):
        if req.url.host == "api.dehashed.com":
            assert req.headers["Dehashed-Api-Key"] == "d"
            return httpx.Response(200, json={"entries": [{"database_name": "Forum", "password": [leaked, "unique-xyz-123"],
                                                          "username": ["sampleuser"], "ip_address": ["203.0.113.5"], "dob": "01/02/1985"}]})
        if req.url.host == "api.pwnedpasswords.com":
            prefix = req.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, text=f"{sha[5:]}:312\nABC:1" if prefix == sha[:5] else "ABC:1")
        raise AssertionError(req.url)

    monkeypatch.setattr(EmailLookup, "client", mock_client(handler))
    res = EmailLookup(settings).run(IDENT)
    pws = {f.value: f for f in res.findings if f.kind == "password"}
    assert pws[leaked].in_circulation and pws[leaked].severity == "critical" and pws[leaked].details["pwned_count"] == 312
    assert not pws["unique-xyz-123"].in_circulation and pws["unique-xyz-123"].severity == "high"
    assert {f.kind for f in res.findings} >= {"username", "ip", "dob"}


def test_holehe_parse():
    out = "[+] Email used, [-] Email not used\n[+] spotify.com\n[-] twitter.com\n[x] instagram.com\n[+] adobe.com\n"
    assert parse_holehe(out) == ["spotify.com", "adobe.com"]


def F(value, sev="high"):
    return Finding(kind="password", group_key="password", title="Password", severity=sev, value=value, source="Forum", secret=True)


def test_lifecycle_autofix_reopen_and_user_fixed(engine):
    db = engine.db
    new, _ = engine._ingest(1, "email_lookup", ScanResult(findings=[F("a"), F("b")]))
    assert len(new) == 2
    # b disappears in a complete scan -> auto-fixed
    engine._ingest(1, "email_lookup", ScanResult(findings=[F("a")]))
    st = {r["value"]: (r["status"], r["resolved_by"]) for r in db.q("SELECT value,status,resolved_by FROM findings")}
    assert st == {"a": ("open", None), "b": ("fixed", "auto")}
    # partial scan never auto-fixes
    engine._ingest(1, "email_lookup", ScanResult(findings=[], status="partial"))
    assert db.one("SELECT status FROM findings WHERE value='a'")["status"] == "open"
    # b reappears -> reopened and reported as new
    new, _ = engine._ingest(1, "email_lookup", ScanResult(findings=[F("a"), F("b")]))
    assert [n["title"] for n in new] == ["Password (reappeared)"]
    # user marks a fixed (password changed) -> stays fixed even though it's still in breach data
    with db.tx() as c:
        c.execute("UPDATE findings SET status='fixed', resolved_by='user' WHERE value='a'")
    engine._ingest(1, "email_lookup", ScanResult(findings=[F("a"), F("b")]))
    assert db.one("SELECT status FROM findings WHERE value='a'")["status"] == "fixed"


def test_store_secrets_off(engine):
    engine.s.store_secrets = False
    engine._ingest(1, "email_lookup", ScanResult(findings=[F("hunter2")]))
    assert engine.db.one("SELECT value FROM findings")["value"] is None


def broker(bid, url):
    return Finding(kind="broker", group_key="broker", title=f"Listed on {bid}", severity="medium", value="Sample Person",
                   source=bid, url=url, details={"broker_id": bid})


def test_removal_flow(engine):
    db = engine.db
    res = ScanResult(findings=[broker("spokeo", "https://spokeo.com/x")])
    engine._ingest(1, "name_online", res)
    engine._sync_removals(1, res)
    r = db.one("SELECT * FROM removals")
    assert r["status"] == "found" and r["listing_url"] == "https://spokeo.com/x"
    engine.set_removal_status(r["id"], "sent")
    assert db.one("SELECT next_check FROM removals")["next_check"]
    # complete scan no longer sees it -> removed
    engine._sync_removals(1, ScanResult(findings=[]))
    assert db.one("SELECT status FROM removals")["status"] == "removed"
    # it comes back -> relisted, finding reopened
    engine._ingest(1, "name_online", res)
    engine._sync_removals(1, res)
    assert db.one("SELECT status FROM removals")["status"] == "relisted"
    assert db.one("SELECT status FROM findings WHERE kind='broker'")["status"] == "open"


def test_score_monotonic():
    from app.remediation import score
    assert score([]) == 100
    assert score([{"severity": "critical"}]) < score([{"severity": "high"}]) < score([{"severity": "low"}]) <= 100
    assert score([{"severity": "critical"}] * 50) == 0


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("EW_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("APP_PASSWORD", "s3cret")
    monkeypatch.setenv("EW_CONFIG", str(tmp_path / "none.yaml"))
    import app.main as m
    importlib.reload(m)
    from fastapi.testclient import TestClient
    return TestClient(m.app), m


def test_api_auth_masking_and_reveal(client):
    c, m = client
    assert c.get("/api/identities").status_code == 401
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    ident = c.post("/api/identities", json={"name": "Sample Person", "emails": ["s@example.com", " s@example.com "]}, headers=auth).json()
    assert ident["emails"] == ["s@example.com"]
    m.engine._ingest(ident["id"], "email_lookup", ScanResult(findings=[
        Finding(kind="password", group_key="password", title="Password", severity="critical", value="Maple2014!",
                mask={"head": 3}, source="Forum", secret=True)]))
    fs = c.get(f"/api/findings/{ident['id']}", headers=auth).json()
    assert fs[0]["value"].startswith("Map•") and "Maple2014!" not in json.dumps(fs)
    assert c.get(f"/api/findings/{ident['id']}/{fs[0]['id']}/reveal", headers=auth).json()["value"] == "Maple2014!"
    assert c.get(f"/api/overview/{ident['id']}", headers=auth).json()["open"] == 1


def test_apply_mask():
    from app.main import apply_mask
    assert apply_mask("01/02/1985", {"keep": [6, 7, 8]}) == "••/••/198•"
    assert apply_mask("sampleuser", {"head": 2, "tail": 1}) == "sa•••••••r"


def test_dehashed_no_subscription_message(monkeypatch, settings):
    monkeypatch.setattr(EmailLookup, "client", mock_client(lambda r: httpx.Response(
        401, json={"error": "You need a search subscription and API credits to use the API, please purchase a search subscription."})))
    res = EmailLookup(settings).run(IDENT)
    assert res.status == "partial" and "search subscription" in res.message and not res.findings


def test_dehashed_balance_reported(monkeypatch, settings):
    def handler(req):
        if req.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text="ABC:1")
        return httpx.Response(200, json={"balance": 498, "entries": []})
    monkeypatch.setattr(EmailLookup, "client", mock_client(handler))
    res = EmailLookup(settings).run(IDENT)
    assert res.status == "ok" and "498 DeHashed credits left" in res.message


def test_dehashed_weekly_throttle(engine):
    assert engine._throttled(1, "email_lookup", explicit=False) is None
    with engine.db.tx() as c:
        c.execute("INSERT INTO scans(identity_id, check_id, started_at, status) VALUES (1,'email_lookup',?, 'ok')",
                  (__import__("app.db", fromlist=["now"]).now(),))
    assert "every 7 days" in engine._throttled(1, "email_lookup", explicit=False)
    assert engine._throttled(1, "email_lookup", explicit=True) is None      # any manual scan always goes
    assert engine._throttled(1, "breach_check", explicit=False) is None     # free checks unaffected


def test_failed_dehashed_run_does_not_start_clock(engine):
    with engine.db.tx() as c:
        c.execute("INSERT INTO scans(identity_id, check_id, started_at, status) VALUES (1,'email_lookup',?, 'partial')",
                  (__import__("app.db", fromlist=["now"]).now(),))
    assert engine._throttled(1, "email_lookup", explicit=False) is None


def test_manual_run_all_includes_dehashed(engine, monkeypatch):
    calls = []
    monkeypatch.setattr(EmailLookup, "run", lambda self, ident: calls.append(1) or ScanResult())
    with engine.db.tx() as c:
        c.execute("INSERT INTO scans(identity_id, check_id, started_at, status) VALUES (1,'email_lookup',?, 'ok')",
                  (__import__("app.db", fromlist=["now"]).now(),))
    engine.run_identity(1, ["email_lookup"], manual=False)
    assert calls == []                      # scheduled: throttled
    engine.run_identity(1, ["email_lookup"], manual=True)
    assert calls == [1]                     # user-started: runs


def test_reveal_param_unmasks_but_report_stays_masked(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    ident = c.post("/api/identities", json={"name": "Sample Person"}, headers=auth).json()
    m.engine._ingest(ident["id"], "email_lookup", ScanResult(findings=[
        Finding(kind="password", group_key="password", title="Password", severity="critical", value="Maple2014!",
                mask={"head": 3}, source="Forum", secret=True)]))
    full = c.get(f"/api/findings/{ident['id']}?reveal=1", headers=auth).json()[0]
    assert full["value"] == "Maple2014!" and not full["masked"] and full["revealable"]
    rep = c.get(f"/api/report/{ident['id']}", headers=auth).json()
    assert "Maple2014!" not in json.dumps(rep)


def test_pivot_collects_new_identifiers(monkeypatch, settings):
    def handler(req):
        if req.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text="ABC:1")
        return httpx.Response(200, json={"balance": 10, "entries": [
            {"database_name": "Jefit.com", "email": ["sample@example.com"], "username": ["oldhandle", "old@legacy.net"]},
            {"database_name": "Imgur", "username": ["sampleuser"]}]})
    monkeypatch.setattr(EmailLookup, "client", mock_client(handler))
    res = EmailLookup(settings).run(IDENT)
    got = {(s["kind"], s["value"]) for s in res.suggestions}
    assert got == {("username", "oldhandle"), ("email", "old@legacy.net")}      # known identifiers excluded


def test_subset_scan_never_autofixes(engine):
    engine._ingest(1, "email_lookup", ScanResult(findings=[F("a"), F("b")]))
    engine._ingest(1, "email_lookup", ScanResult(findings=[F("c")], subset=True))
    st = {r["value"]: r["status"] for r in engine.db.q("SELECT value,status FROM findings")}
    assert st == {"a": "open", "b": "open", "c": "open"}


def test_accept_suggestion_adds_identifier_and_scans_only_it(engine, monkeypatch):
    engine._store_suggestions(1, ScanResult(suggestions=[
        {"kind": "username", "value": "oldhandle", "source": "Jefit.com", "seen_with": "sample@example.com"},
        {"kind": "username", "value": "SampleUser", "source": "X", "seen_with": "x"}]))   # already known -> ignored
    rows = engine.db.q("SELECT * FROM suggestions")
    assert [r["value"] for r in rows] == ["oldhandle"]
    engine.accept_suggestion(rows[0]["id"])
    ident = json.loads(engine.db.one("SELECT usernames FROM identities WHERE id=1")["usernames"])
    assert ident == ["sampleuser", "oldhandle"]
    seen = []
    monkeypatch.setattr(EmailLookup, "run", lambda self, i: seen.append(i.get("_only")) or ScanResult(subset=True))
    engine.run_identity(1, ["email_lookup"], manual=True, only=["oldhandle"])
    assert seen == [["oldhandle"]]


def test_identifier_tagging_clear_and_split(engine):
    db = engine.db
    with db.tx() as c:
        c.execute("UPDATE identities SET emails=? WHERE id=1", (json.dumps(["a@example.com", "b@example.com"]),))
    pw = lambda v, who: Finding(kind="password", group_key="password", title="Password", severity="high", value=v,
                                source="Forum", secret=True, identifier=who)
    br = lambda who: Finding(kind="breach", group_key="breach", title="X breach", severity="high", value=who, source="X")
    engine._ingest(1, "email_lookup", ScanResult(findings=[pw("p1", "a@example.com"), pw("p2", "b@example.com")]))
    engine._ingest(1, "breach_check", ScanResult(findings=[br("a@example.com"), br("b@example.com")]))
    tags = sorted((r["value"], r["identifier"]) for r in db.q("SELECT value, identifier FROM findings"))
    assert ("a@example.com", "a@example.com") in tags and ("p2", "b@example.com") in tags

    # clear one identifier only
    assert engine.clear_results(1, "A@example.com")["deleted"] == 2
    assert {r["identifier"] for r in db.q("SELECT identifier FROM findings")} == {"b@example.com"}

    # split b into its own identity; findings move, keep working (no duplicate on rescan)
    new_id = engine.split_identifier(1, "b@example.com", "Work")
    assert json.loads(db.one("SELECT emails FROM identities WHERE id=1")["emails"]) == ["a@example.com"]
    assert db.one("SELECT COUNT(*) n FROM findings WHERE identity_id=?", (new_id,))["n"] == 2
    new, _ = engine._ingest(new_id, "email_lookup", ScanResult(findings=[pw("p2", "b@example.com")], subset=True))
    assert new == []                                   # recognised as the same finding after the move

    # clear everything
    engine.clear_results(new_id)
    assert db.one("SELECT COUNT(*) n FROM findings WHERE identity_id=?", (new_id,))["n"] == 0
    assert db.one("SELECT COUNT(*) n FROM scans WHERE identity_id=?", (new_id,))["n"] == 0


def test_migration_adds_identifier_column(tmp_path):
    import sqlite3
    p = tmp_path / "old.db"
    con = sqlite3.connect(p)
    con.executescript("""CREATE TABLE findings (id INTEGER PRIMARY KEY, identity_id INTEGER, fingerprint TEXT UNIQUE, check_id TEXT,
      kind TEXT, group_key TEXT, title TEXT, value TEXT, mask TEXT, source TEXT, source_year INTEGER, url TEXT, severity TEXT,
      status TEXT, in_circulation INTEGER, details TEXT, first_seen TEXT, last_seen TEXT, resolved_at TEXT, resolved_by TEXT);
      INSERT INTO findings(identity_id,fingerprint,kind,value) VALUES (1,'x','breach','a@example.com');""")
    con.commit(); con.close()
    db = DB(p)
    assert db.one("SELECT identifier FROM findings")["identifier"] == "a@example.com"


# ------------------------------------------------------------------ exposure / usernames
from app.scanners.exposure import DomainExposure, InternetExposure
from app.scanners.usernames import UsernameSearch, parse_maigret

SHODAN_HOST = {"ports": [443, 3389, 32400], "org": "Rogers", "last_update": "2026-11-20",
               "data": [{"port": 3389, "transport": "tcp", "product": "Remote Desktop Protocol"},
                        {"port": 32400, "transport": "tcp", "product": "Plex Media Server", "http": {"title": "Plex"},
                         "vulns": {"CVE-2099-0001": {"cvss": 9.8, "verified": False, "summary": "bad"}}},
                        {"port": 443, "transport": "tcp"}]}


def exposure_handler(ip="203.0.113.7", host=SHODAN_HOST):
    def h(req):
        if "ipify" in req.url.host:
            return httpx.Response(200, json={"ip": ip}) if "api6" not in req.url.host else httpx.Response(500)
        if req.url.path.startswith("/shodan/host/"):
            assert req.url.params["key"] == "sk"
            return httpx.Response(200, json=host)
        raise AssertionError(req.url)
    return h


def test_internet_exposure_severity_and_stable_fingerprint(monkeypatch, engine):
    engine.s.shodan_api_key = "sk"
    monkeypatch.setattr(InternetExposure, "client", mock_client(exposure_handler()))
    res = InternetExposure(engine.s).run(IDENT)
    sev = {(f.kind, f.details.get("cve") or f.details.get("port")): f.severity for f in res.findings}
    assert sev[("open_port", 3389)] == "high" and sev[("open_port", 32400)] == "medium" and sev[("open_port", 443)] == "medium"
    assert sev[("vuln", "CVE-2099-0001")] == "critical"
    engine._ingest(1, "internet_exposure", res)
    plex = engine.db.one("SELECT id FROM findings WHERE value LIKE '%:32400'")["id"]
    with engine.db.tx() as c:                                   # user accepts Plex
        c.execute("UPDATE findings SET status='accepted', resolved_by='user' WHERE id=?", (plex,))
    # ISP rotates the IP: same services must map to the same findings (no new alerts, Plex stays accepted)
    monkeypatch.setattr(InternetExposure, "client", mock_client(exposure_handler(ip="198.51.100.99")))
    new, _ = engine._ingest(1, "internet_exposure", InternetExposure(engine.s).run(IDENT))
    assert new == []
    assert engine.db.one("SELECT status FROM findings WHERE id=?", (plex,))["status"] == "accepted"


def test_internet_exposure_unknown_ip_is_partial(monkeypatch, settings):
    settings.shodan_api_key = "sk"
    def h(req):
        if "ipify" in req.url.host:
            return httpx.Response(200, json={"ip": "203.0.113.8"}) if "api6" not in req.url.host else httpx.Response(500)
        return httpx.Response(404, json={"error": "No information available for that IP."})
    monkeypatch.setattr(InternetExposure, "client", mock_client(h))
    res = InternetExposure(settings).run(IDENT)
    assert res.status == "partial" and not res.findings          # never auto-closes everything on a fresh IP


def test_internetdb_fallback_without_key(monkeypatch, settings):
    def h(req):
        if "ipify" in req.url.host:
            return httpx.Response(200, json={"ip": "203.0.113.9"}) if "api6" not in req.url.host else httpx.Response(500)
        assert req.url.host == "internetdb.shodan.io"
        return httpx.Response(200, json={"ports": [23], "vulns": [], "tags": ["compromised"], "hostnames": []})
    monkeypatch.setattr(InternetExposure, "client", mock_client(h))
    res = InternetExposure(settings).run(IDENT)
    kinds = {(f.kind, f.severity) for f in res.findings}
    assert ("open_port", "high") in kinds and ("ip_reputation", "critical") in kinds


def test_domain_exposure_flags_home_pointing_subdomain(monkeypatch, settings):
    settings.shodan_api_key = "sk"
    settings.home_ips = ["203.0.113.7"]
    def h(req):
        if req.url.path == "/dns/domain/example.ca":
            return httpx.Response(200, json={"subdomains": ["plex", "www"]})
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": "*.example.ca\nmail.example.ca"}])
        if req.url.path.startswith("/shodan/host/"):
            return httpx.Response(200, json={"ports": [443], "data": []})
        raise AssertionError(req.url)
    monkeypatch.setattr(DomainExposure, "client", mock_client(h))
    dns_map = {"plex.example.ca": ["203.0.113.7"], "www.example.ca": ["192.0.2.10"], "example.ca": ["192.0.2.10"],
               "mail.example.ca": []}
    monkeypatch.setattr("app.scanners.exposure.resolve", lambda n: dns_map.get(n, []))
    res = DomainExposure(settings).run({**IDENT, "domains": ["example.ca"]})
    subs = {f.value: f.severity for f in res.findings if f.kind == "subdomain"}
    assert subs == {"plex.example.ca": "high", "www.example.ca": "info", "mail.example.ca": "info"}
    web = [f for f in res.findings if f.kind == "open_port"]
    assert web and web[0].severity == "info"                    # 443 on a website is expected


def test_whatsmyname_checker(monkeypatch, settings, tmp_path):
    sites = {"sites": [
        {"name": "Hit", "uri_check": "https://hit.example/u/{account}", "e_code": 200, "e_string": "profile-card",
         "m_code": 404, "m_string": "nope", "cat": "social"},
        {"name": "Miss", "uri_check": "https://miss.example/{account}", "e_code": 200, "e_string": "profile-card",
         "m_code": 404, "m_string": "nope", "cat": "social"},
        {"name": "Adult", "uri_check": "https://adult.example/{account}", "e_code": 200, "e_string": "x",
         "m_code": 404, "m_string": "nope", "cat": "xx NSFW xx"},
        {"name": "Post", "uri_check": "https://api.post.example/graphql", "uri_pretty": "https://post.example/{account}",
         "post_body": '{"u":"{account}"}', "e_code": 200, "e_string": '"id":', "m_code": 200, "m_string": "null", "cat": "social"}]}
    cache = tmp_path / "wmn.json"
    cache.write_text(json.dumps(sites))
    monkeypatch.setattr("app.scanners.usernames.WMN_CACHE", cache)
    monkeypatch.setattr("app.scanners.usernames.shutil.which", lambda x: None)
    import builtins
    real_import = builtins.__import__
    monkeypatch.setattr(builtins, "__import__", lambda n, *a, **k: (_ for _ in ()).throw(ImportError()) if n == "maigret" else real_import(n, *a, **k))
    calls = []
    def h(req):
        calls.append(req.url.host)
        if req.url.host == "hit.example":
            return httpx.Response(200, text="<div class=profile-card>")
        if req.url.host == "api.post.example":
            assert json.loads(req.content)["u"] == "sampleuser"
            return httpx.Response(200, text='{"data":{"id":1}}')
        return httpx.Response(404, text="nope")
    real_client = httpx.Client
    monkeypatch.setattr("app.scanners.usernames.httpx.Client", lambda **kw: real_client(transport=httpx.MockTransport(h), **{k: v for k, v in kw.items() if k != "transport"}))
    res = UsernameSearch(settings).run(IDENT)
    got = {(f.source, f.url) for f in res.findings}
    assert got == {("Hit", "https://hit.example/u/sampleuser"), ("Post", "https://post.example/sampleuser")}
    assert "adult.example" not in calls and all(f.identifier == "sampleuser" for f in res.findings)


def test_parse_maigret_report():
    report = json.dumps({
        "GitHub": {"status": {"status": "Claimed", "url": "https://github.com/sampleuser", "ids": {"fullname": "Sample Person", "uid": "1"},
                              "tags": ["coding"]}},
        "Reddit": {"status": {"status": "Available", "url": "https://reddit.com/u/sampleuser"}}})
    out = parse_maigret(report)
    assert out == [{"site": "GitHub", "url": "https://github.com/sampleuser", "category": "coding",
                    "ids": {"fullname": "Sample Person", "uid": "1"}}]


def test_identity_domains_roundtrip(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    ident = c.post("/api/identities", json={"name": "X", "domains": ["https://www.Example.ca/path", "example.ca", "bad"]}, headers=auth).json()
    assert ident["domains"] == ["example.ca"]


from app.scanners.intelx import LeakSearch


def test_intelx_flow_and_findings(monkeypatch, settings):
    settings.intelx_api_key = "ik"
    monkeypatch.setattr("app.scanners.intelx.polite_sleep", lambda s: None)
    calls = []
    def h(req):
        calls.append((req.method, req.url.path))
        assert req.headers["X-Key"] == "ik" and req.url.host == "free.intelx.io"
        if req.url.path == "/intelligent/search":
            body = json.loads(req.content)
            return httpx.Response(200, json={"id": f"sid-{body['term']}", "status": 0})
        if req.url.path == "/intelligent/search/result":
            if req.url.params["id"] == "sid-sample@example.com":
                return httpx.Response(200, json={"status": 1, "records": [
                    {"systemid": "a1", "name": "combo_2021.txt", "bucket": "leaks.private.comb", "date": "2021-03-01T00:00:00Z"},
                    {"systemid": "b2", "name": "Paste 9f3", "bucket": "pastes", "date": "2019-05-02T00:00:00Z"},
                    {"systemid": "c3", "name": "market dump", "bucket": "darknet.tor", "bucketh": "Darknet: Tor", "date": "2022-01-01"}]})
            return httpx.Response(200, json={"status": 1, "records": []})
        if req.url.path == "/intelligent/search/terminate":
            return httpx.Response(200, json=True)
        raise AssertionError(req.url)
    real_client = httpx.Client
    monkeypatch.setattr("app.scanners.intelx.httpx.Client", lambda **kw: real_client(transport=httpx.MockTransport(h), **kw))
    res = LeakSearch(settings).run({**IDENT, "domains": ["example.ca"]})
    got = {(f.kind, f.severity, f.source, f.source_year, f.identifier) for f in res.findings}
    assert got == {("leak_file", "high", "Combolist", 2021, "sample@example.com"),
                   ("paste", "medium", "Paste site", 2019, "sample@example.com"),
                   ("leak_file", "high", "Darknet: Tor", 2022, "sample@example.com")}
    assert ("GET", "/intelligent/search/terminate") in calls and res.status == "ok"
    assert len({f.fingerprint(1, "leak_search") for f in res.findings}) == 3   # distinct items stay distinct


def test_intelx_out_of_credits(monkeypatch, settings):
    settings.intelx_api_key = "ik"
    real_client = httpx.Client
    monkeypatch.setattr("app.scanners.intelx.httpx.Client",
                        lambda **kw: real_client(transport=httpx.MockTransport(lambda r: httpx.Response(402)), **kw))
    res = LeakSearch(settings).run(IDENT)
    assert res.status == "partial" and "daily search credits" in res.message


def test_scan_queue_runs_jobs_in_order(engine, monkeypatch):
    import threading as th
    gate, order = th.Event(), []
    def fake_run(iid, checks=None, manual=False, only=None):
        order.append(iid)
        if iid == 1:
            gate.wait(5)
        return {}
    monkeypatch.setattr(engine, "run_identity", fake_run)
    assert engine.enqueue([1]) == "started"
    import time as t
    t.sleep(0.1)
    assert engine.enqueue([2]) == "queued" and engine.enqueue([2]) == "duplicate" and engine.state["queued"] == 1
    gate.set()
    for _ in range(50):
        if not engine.state["running"] and engine.state["queued"] == 0 and len(order) == 2:
            break
        t.sleep(0.1)
    assert order == [1, 2]


def test_identifier_belongs_to_one_identity(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    a = c.post("/api/identities", json={"name": "Personal", "emails": ["me@example.com"]}, headers=auth)
    assert a.status_code == 200
    dup = c.post("/api/identities", json={"name": "Work", "emails": ["ME@example.com", "work@example.net"]}, headers=auth)
    assert dup.status_code == 409 and "Personal" in dup.json()["detail"]
    ok = c.post("/api/identities", json={"name": "Work", "emails": ["work@example.net"]}, headers=auth)
    assert ok.status_code == 200
    # editing Personal to steal Work's email is refused too; editing itself is fine
    assert c.put(f"/api/identities/{a.json()['id']}", json={"name": "Personal", "emails": ["me@example.com", "work@example.net"]}, headers=auth).status_code == 409
    assert c.put(f"/api/identities/{a.json()['id']}", json={"name": "Personal 2", "emails": ["me@example.com"]}, headers=auth).status_code == 200


from app.scanners.name_online import NameOnline, search_names


def test_search_names_uses_list_or_full_label():
    assert search_names({"name": "Personal", "names": []}) == []
    assert search_names({"name": "Personal", "names": ["Janet Example", "Jan Example", "Jan", "jan example"]}) == \
        ["Janet Example", "Jan Example"]
    assert search_names({"name": "Sample Person"}) == ["Sample Person"]


def test_name_online_with_label_identity(monkeypatch, settings):
    settings.brave_api_key = "bk"
    monkeypatch.setattr("app.scanners.name_online.polite_sleep", lambda s: None)
    queries = []
    def h(req):
        queries.append(req.url.params["q"])
        if "site:radaris.com" in req.url.params["q"]:
            return httpx.Response(200, json={"web": {"results": [{"url": "https://radaris.com/p/Janet/Example/", "title": "Janet Example - Springfield", "description": "Example, 40s"}]}})
        return httpx.Response(200, json={"web": {"results": []}})
    monkeypatch.setattr(NameOnline, "client", mock_client(h))
    brokers = [{"id": "radaris", "name": "Radaris", "domain": "radaris.com"}, {"id": "spokeo", "name": "Spokeo", "domain": "spokeo.com"}]
    skipped = NameOnline(settings, brokers).run({**IDENT, "name": "Personal", "names": []})
    assert skipped.status == "skipped" and "Full names to search" in skipped.message
    res = NameOnline(settings, brokers).run({**IDENT, "name": "Personal", "names": ["Janet Example", "Jan Example"], "location": "Springfield, Ontario"})
    assert any(q.startswith('"Janet Example" "Springfield"') for q in queries) and any('"Jan Example" site:spokeo.com' == q for q in queries)
    assert [f.source for f in res.findings if f.kind == "broker"] == ["Radaris"]


def test_footprint_nodes_carry_findings(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    ident = c.post("/api/identities", json={"name": "P", "emails": ["p@example.com"]}, headers=auth).json()
    iid = ident["id"]
    m.engine._ingest(iid, "breach_check", ScanResult(findings=[Finding(kind="breach", group_key="breach", title="X breach", severity="medium",
                                                                       value="p@example.com", source="X", identifier="p@example.com")]))
    m.engine._ingest(iid, "email_lookup", ScanResult(findings=[Finding(kind="password", group_key="password", title="Password", severity="critical",
                                                                       value="pw", source="X", secret=True)]))
    g = c.get(f"/api/footprint/{iid}", headers=auth).json()
    by = {n["id"]: n for n in g["nodes"]}
    assert len(by["breach:x"]["fids"]) == 1 and by["breach:x"]["severity"] == "medium"
    val = [n for n in g["nodes"] if n["type"] == "password"][0]
    assert val["severity"] == "critical" and {"from": "breach:x", "to": val["id"]} in g["edges"]
    fid = by["breach:x"]["fids"][0]
    c.post(f"/api/findings/{iid}/{fid}/status", json={"status": "fixed"}, headers=auth)
    assert "breach:x" in {n["id"] for n in c.get(f"/api/footprint/{iid}", headers=auth).json()["nodes"]}   # still a path to the password
    fixed = {n["id"]: n for n in c.get(f"/api/footprint/{iid}?include_fixed=true", headers=auth).json()["nodes"]}
    assert fixed["breach:x"]["resolved"] is True


def test_leakcheck_pro_provider(monkeypatch, settings):
    settings.dehashed_api_key = None
    settings.leakcheck_api_key = "lk"
    monkeypatch.setattr("app.scanners.email_lookup.polite_sleep", lambda s: None)
    pw = "Maple2014!"
    sha = hashlib.sha1(pw.encode()).hexdigest().upper()
    seen_types = []
    def h(req):
        if req.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text=f"{sha[5:]}:44" if req.url.path.endswith(sha[:5]) else "ABC:1")
        assert req.url.host == "leakcheck.io" and req.headers["X-API-Key"] == "lk"
        seen_types.append(req.url.params["type"])
        if req.url.params["type"] == "username":
            return httpx.Response(200, json={"success": False, "error": "Not found"})
        return httpx.Response(200, json={"success": True, "found": 2, "quota": 397, "result": [
            {"email": "sample@example.com", "password": pw, "username": "oldhandle", "dob": "1985-02-01",
             "source": {"name": "Example.com", "breach_date": "2019-04", "unverified": 0}, "fields": ["password", "username", "dob"]},
            {"email": "sample@example.com", "source": {"name": "Stealer Logs", "collected": "April 2024 or earlier"}, "fields": []}]})
    monkeypatch.setattr(EmailLookup, "client", mock_client(h))
    res = EmailLookup(settings).run(IDENT)
    assert res.status == "ok" and seen_types == ["email", "username"]
    p = [f for f in res.findings if f.kind == "password"][0]
    assert p.value == pw and p.in_circulation and p.severity == "critical" and p.source == "Example.com" and p.source_year == 2019
    assert p.details["via"] == "LeakCheck" and "397 LeakCheck queries left" in res.message
    assert {"kind": "username", "value": "oldhandle", "source": "Example.com", "seen_with": "sample@example.com"} in res.suggestions


def test_breachdirectory_provider(monkeypatch, settings):
    settings.dehashed_api_key = None
    settings.breachdirectory_api_key = "rk"
    monkeypatch.setattr("app.scanners.email_lookup.polite_sleep", lambda s: None)
    sha = hashlib.sha1(b"Sunflower88").hexdigest()
    def h(req):
        if req.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text=f"{sha.upper()[5:]}:9")
        assert req.headers["X-RapidAPI-Host"] == "breachdirectory.p.rapidapi.com" and req.url.params["func"] == "auto"
        if req.url.params["term"] == "sampleuser":
            return httpx.Response(200, json={"success": False, "found": 0, "result": []})
        return httpx.Response(200, json={"success": True, "found": 2, "result": [
            {"email": True, "has_password": True, "password": "Sunf****", "sha1": sha, "sources": ["Collection 1", "Canva.com"]}]})
    monkeypatch.setattr(EmailLookup, "client", mock_client(h))
    res = EmailLookup(settings).run(IDENT)
    pws = [f for f in res.findings if f.kind == "password"]
    assert res.status == "ok" and {f.source for f in pws} == {"Collection 1", "Canva.com"}
    assert all(f.value == "Sunf****" and f.in_circulation and f.title == "Password (partial)" for f in pws)


def test_providers_merge_and_quota_error(monkeypatch, settings):
    settings.leakcheck_api_key = "lk"
    settings.breachdirectory_api_key = "rk"
    monkeypatch.setattr("app.scanners.email_lookup.polite_sleep", lambda s: None)
    def h(req):
        if req.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text="ABC:1")
        if req.url.host == "api.dehashed.com":
            return httpx.Response(200, json={"entries": [{"database_name": "A", "password": ["x1"]}]})
        if req.url.host == "leakcheck.io":
            return httpx.Response(200, json={"success": True, "found": 1, "result": [{"password": "x2", "source": {"name": "B"}}]})
        return httpx.Response(429, json={"message": "You have exceeded the MONTHLY quota"})
    monkeypatch.setattr(EmailLookup, "client", mock_client(h))
    res = EmailLookup(settings).run(IDENT)
    assert {f.details["via"] for f in res.findings} == {"DeHashed", "LeakCheck"}
    assert res.status == "partial" and "monthly request quota used up" in res.message   # never auto-fixes on a quota error


# ------------------------------------------------------------------ phone, password patterns, WiGLE
from app import passwords as pwmod
from app.scanners import phone as phonemod
from app.scanners.phone import PhoneCheck, normalize_phone
from app.scanners.wifi import WifiLocation, parse_ssid_line, wigle_auth


def test_normalize_phone_with_and_without_phonenumbers(monkeypatch):
    assert normalize_phone("+1 (613) 555-0100") == {"cc": "1", "national": "6135550100", "e164": "16135550100"}
    assert normalize_phone("613.555.0100")["e164"] == "16135550100"
    assert normalize_phone("+44 20 7946 0958")["cc"] == "44"
    assert normalize_phone("12") is None
    monkeypatch.setattr(phonemod, "phonenumbers", None)
    assert normalize_phone("1-613-555-0100")["national"] == "6135550100"
    assert normalize_phone("+44 20 7946 0958") is None     # needs phonenumbers for non-NANP


def test_phone_check_runs_ignorant(monkeypatch, settings):
    calls = []

    class FakeProc:
        def __init__(self, args, **kw):
            calls.append(args)
            import io
            self.stdout = io.StringIO("[+] instagram.com\n[-] snapchat.com\n[+] amazon.com\n")
        def poll(self):
            return 0
    monkeypatch.setattr(phonemod, "tool_cmd", lambda m: ["py", "-c", "ignorant"])
    monkeypatch.setattr(phonemod.subprocess, "Popen", FakeProc)
    res = PhoneCheck(settings).run({**IDENT, "phones": ["+1 613 555 0100"]})
    assert calls[0][3:5] == ["1", "6135550100"]
    assert sorted(f.source for f in res.findings) == ["amazon.com", "instagram.com"]
    assert all(f.identifier == "+1 613 555 0100" for f in res.findings)


def test_email_lookup_searches_phones(monkeypatch, settings):
    settings.leakcheck_api_key = "lc"
    monkeypatch.setattr("app.scanners.email_lookup.polite_sleep", lambda s: None)
    seen = []

    def handler(req):
        if req.url.host == "api.dehashed.com":
            q = json.loads(req.content)["query"]
            seen.append(("dh", q))
            if q.startswith("phone:"):
                return httpx.Response(200, json={"entries": [{"database_name": "Telco", "email": ["old@example.net"],
                                                              "address": ["1 Main St"]}]})
            return httpx.Response(200, json={"entries": []})
        if req.url.host == "leakcheck.io":
            seen.append(("lc", req.url.path.rsplit("/", 1)[-1], req.url.params["type"]))
            return httpx.Response(200, json={"success": True, "result": []})
        raise AssertionError(req.url)
    monkeypatch.setattr(EmailLookup, "client", mock_client(handler))
    res = EmailLookup(settings).run({**IDENT, "phones": ["+1 613 555 0100"]})
    assert ("dh", 'phone:"6135550100"') in seen and ("lc", "16135550100", "phone") in seen
    addr = [f for f in res.findings if f.kind == "address"]
    assert addr and addr[0].identifier == "+1 613 555 0100"
    assert any(s["value"] == "old@example.net" for s in res.suggestions)


def test_password_patterns_group_variants():
    rows = [{"value": v, "source": s, "source_year": y, "in_circulation": c, "status": "open", "title": "Password"}
            for v, s, y, c in [("Maple2014!", "A", 2014, True), ("M@ple2019!", "B", 2019, False), ("maple88", "C", 2020, False),
                               ("Sunflower88", "D", 2019, False), ("k3#Vq!9zLp@2Wm$x7Rt", "E", 2021, False),
                               ("Maple2014!", "F", 2015, True)]]
    rows.append({"value": "ab12", "source": "G", "title": "Password (partial)"})
    out = pwmod.analyze(rows, ["sample", "sunflower"], reveal=True)
    top = out["patterns"][0]
    assert top["base"] == "maple" and top["risk"] == "critical" and len(top["variants"]) == 3 and len(top["sources"]) == 4
    assert "leetspeak" in top["traits"] and "year at end" in top["traits"]
    gen = next(p for p in out["patterns"] if p["generated"])
    assert gen["traits"] == [] and gen["risk"] == "medium"
    assert next(p for p in out["patterns"] if p["base"] == "sunflower")["personal"]
    assert out["stats"]["reused"] == 1 and out["stats"]["partial_records"] == 1
    masked = pwmod.analyze(rows, reveal=False)
    assert all("•" in p["base"] for p in masked["patterns"])
    assert "Maple2014!" not in json.dumps(masked)


def test_parse_ssid_and_auth():
    assert parse_ssid_line("My Wifi | AA-BB-CC-DD-EE-FF") == ("My Wifi", "aa:bb:cc:dd:ee:ff")
    assert parse_ssid_line("aa:bb:cc:dd:ee:ff") == (None, "aa:bb:cc:dd:ee:ff")
    assert wigle_auth("AID:tok") == "Basic " + base64.b64encode(b"AID:tok").decode()
    assert wigle_auth("QUlEOnRvaw==") == "Basic QUlEOnRvaw=="


def test_wifi_location(monkeypatch, settings):
    settings.wigle_api_key = "AID:tok"
    monkeypatch.setattr("app.scanners.wifi.polite_sleep", lambda s: None)

    def handler(req):
        assert req.headers["Authorization"].startswith("Basic ")
        p = req.url.params
        if p.get("netid") == "00:11:22:33:44:55":
            return httpx.Response(200, json={"success": True, "totalResults": 1, "results": [
                {"netid": "00:11:22:33:44:55", "ssid": "RareNest", "trilat": 45.1, "trilong": -75.2, "housenumber": "42",
                 "road": "Example St", "city": "Springfield", "encryption": "wpa2", "lasttime": "2023-08-02T00:00:00.000Z"}]})
        if p.get("ssid") == "RareNest":
            return httpx.Response(200, json={"success": True, "totalResults": 1, "results": [
                {"netid": "00:11:22:33:44:55", "ssid": "RareNest", "trilat": 45.1, "trilong": -75.2}]})
        if p.get("ssid") == "linksys":
            return httpx.Response(200, json={"success": True, "totalResults": 5000, "results": [
                {"netid": f"aa:00:00:00:00:{i:02x}", "ssid": "linksys", "trilat": 1, "trilong": 1, "city": "Elsewhere"} for i in range(100)]})
        raise AssertionError(req.url)
    monkeypatch.setattr(WifiLocation, "client", mock_client(handler))
    res = WifiLocation(settings).run({**IDENT, "ssids": ["RareNest | 00:11:22:33:44:55", "linksys"]})
    assert res.status == "ok" and len(res.findings) == 1     # same router not duplicated; common SSID not flagged
    f = res.findings[0]
    assert f.severity == "high" and f.details["router_match"] and f.value.startswith("42 Example St, Springfield")
    assert f.source_year == 2023 and "common name" in res.message


def test_wifi_rate_limited_is_partial(monkeypatch, settings):
    settings.wigle_api_key = "QUlEOnRvaw=="
    monkeypatch.setattr("app.scanners.wifi.polite_sleep", lambda s: None)
    monkeypatch.setattr(WifiLocation, "client", mock_client(
        lambda r: httpx.Response(429, json={"success": False, "message": "too many queries today"})))
    res = WifiLocation(settings).run({**IDENT, "ssids": ["RareNest"]})
    assert res.status == "partial" and "resets tomorrow" in res.message


def test_identity_phone_uniqueness_and_ssids(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    a = c.post("/api/identities", json={"name": "A", "phones": ["+1 613 555 0100"], "ssids": ["Nest | 00:11:22:33:44:55"]},
               headers=auth).json()
    assert a["ssids"] == ["Nest | 00:11:22:33:44:55"]
    r = c.post("/api/identities", json={"name": "B", "phones": ["613-555-0100"]}, headers=auth)
    assert r.status_code == 409
    pp = c.get(f"/api/identities/{a['id']}/password-patterns", headers=auth).json()
    assert pp["stats"]["records"] == 0


# ------------------------------------------------------------------ security regressions
from app.scanners.base import safe_arg, tool_cmd
from app.scanners.usernames import UsernameSearch


@pytest.fixture
def local_client(tmp_path, monkeypatch):
    """No APP_PASSWORD: localhost-only mode."""
    monkeypatch.setenv("EW_DB", str(tmp_path / "local.db"))
    monkeypatch.setenv("EW_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.delenv("APP_PASSWORD", raising=False)
    monkeypatch.setenv("APP_PASSWORD", "")
    import app.main as m
    importlib.reload(m)
    from fastapi.testclient import TestClient
    return TestClient(m.app, base_url="http://127.0.0.1:8088"), m


def test_dns_rebinding_blocked_without_password(local_client):
    c, m = local_client
    assert c.get("/api/identities").status_code == 200
    assert c.get("/api/identities", headers={"Host": "localhost:8088"}).status_code == 200
    r = c.get("/api/identities", headers={"Host": "rebind.attacker.example"})
    assert r.status_code == 421


def test_allowed_hosts_need_a_password(local_client, monkeypatch):
    """A proxy on the same machine (nginx, Caddy, Tailscale serve/funnel) makes requests look local, so a
    forwarded host name must never get in without APP_PASSWORD, even if it's listed."""
    c, m = local_client
    monkeypatch.setattr(m.settings, "allowed_hosts", ["nas.tailnet.ts.net"])
    assert c.get("/api/identities", headers={"Host": "nas.tailnet.ts.net:8088"}).status_code == 421
    monkeypatch.setattr(m.settings, "app_password", "a-long-real-password")
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:a-long-real-password").decode()}
    assert c.get("/api/identities", headers={"Host": "nas.tailnet.ts.net:8088", **auth}).status_code == 200
    assert c.get("/api/identities", headers={"Host": "nas.tailnet.ts.net:8088"}).status_code == 401
    assert c.get("/api/identities", headers={"Host": "other.example", **auth}).status_code == 421


def test_csrf_writes_blocked(local_client):
    c, m = local_client
    assert c.post("/api/scan/stop", headers={"Content-Type": "application/json"}).status_code == 200
    assert c.post("/api/scan/stop").status_code == 403                                    # form/no-cors style
    assert c.post("/api/scan/stop", headers={"Content-Type": "text/plain"}).status_code == 403
    assert c.post("/api/scan/stop", headers={"Content-Type": "application/json",
                                             "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/scan/stop", headers={"Content-Type": "application/json",
                                             "Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert c.post("/api/scan/stop", headers={"Content-Type": "application/json",
                                             "Origin": "http://127.0.0.1:8088"}).status_code == 200


def test_security_headers(local_client):
    c, _ = local_client
    h = c.get("/").headers
    assert "frame-ancestors 'none'" in h["content-security-policy"] and "connect-src 'self'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY"


def test_placeholder_password_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("EW_DB", str(tmp_path / "p.db"))
    monkeypatch.setenv("EW_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("APP_PASSWORD", "change-me-to-something-long")
    import app.main as m
    importlib.reload(m)
    from fastapi.testclient import TestClient
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:change-me-to-something-long").decode()}
    assert TestClient(m.app).get("/api/identities", headers=auth).status_code == 503


def test_login_throttled(client):
    c, m = client
    bad = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
    good = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    for _ in range(m.MAX_FAILURES):
        assert c.get("/api/identities", headers=bad).status_code == 401
    assert c.get("/api/identities", headers=good).status_code == 429
    m._failures.clear()
    assert c.get("/api/identities", headers=good).status_code == 200


def test_option_like_identifiers_rejected(client):
    c, m = client
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}
    r = c.post("/api/identities", json={"name": "X", "usernames": ["--folderoutput=/etc"]}, headers=auth)
    assert r.status_code == 400
    assert not safe_arg("-x") and not safe_arg("a\nb") and safe_arg("sample.user")


def test_unsafe_suggestion_cannot_be_accepted(engine):
    with engine.db.tx() as c:
        sid = c.execute("INSERT INTO suggestions(identity_id, kind, value, value_key, sources, seen_with, first_seen) "
                        "VALUES (1,'username','--json','--json','[]','x','t')").lastrowid
    with pytest.raises(ValueError):
        engine.accept_suggestion(sid)


def test_wmn_username_is_url_encoded():
    seen = []

    def h(req):
        seen.append(str(req.url))
        return httpx.Response(404)
    with httpx.Client(transport=httpx.MockTransport(h)) as c:
        UsernameSearch._wmn_check(c, {"name": "S", "uri_check": "https://{account}.example.com/u/{account}", "e_code": 200,
                                      "e_string": "x"}, "evil.com/#")
    assert seen and httpx.URL(seen[0]).host.lower() != "evil.com" and seen[0].lower().startswith("https://evil.com%2f%23.example.com/")


def test_tool_cmd_disables_self_update():
    cmd = tool_cmd("json")   # any importable module: only the command shape is checked
    assert cmd[1] == "-c" and "check_update = lambda" in cmd[2]
    assert tool_cmd("definitely_not_installed_xyz") is None


def test_httpx_request_lines_not_logged():
    import logging
    import app.main  # noqa: F401
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING


def test_db_files_owner_only(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX permissions")
    d = DB(tmp_path / "perm.db")
    d.event("x", "y")
    for f in tmp_path.iterdir():
        assert (f.stat().st_mode & 0o077) == 0, f


# ---------------------------------------------------------------- Canadian broker dataset
def test_ca_brokers_merge_fills_gaps_without_overriding_local():
    from app.config import merge_brokers
    local = [{"id": "radaris", "name": "Radaris", "domain": "radaris.com", "optout_url": "https://local/optout",
              "method": "form", "regions": ["us"]}]
    ca = [{"id": "radaris", "name": "Radaris CA", "category": "people_search", "domains": ["radaris.com", "radaris.ca"],
           "method": "form", "url": "https://ca/optout", "notes": "Covers radaris.ca", "source": "https://x", "verified": None},
          {"id": "canada-post-addressed", "name": "Canada Post", "category": "marketing", "domains": ["canadapost.ca"],
           "method": "form", "url": "https://cp/optout", "source": "https://x", "verified": "2026-12-20"},
          {"id": "carrier-unlisting", "name": "Phone provider", "category": "telecom", "domains": [],
           "method": "carrier", "url": "https://carrier", "source": "https://x", "verified": None}]
    out = {b["id"]: b for b in merge_brokers(local, ca)}
    r = out["radaris"]
    assert r["name"] == "Radaris" and r["optout_url"] == "https://local/optout"   # local wins
    assert r["regions"] == ["ca", "us"] and "radaris.ca" in r["alt_domains"] and r["notes"] == "Covers radaris.ca"
    cp = out["canada-post-addressed"]
    assert cp["regions"] == ["ca"] and cp["searchable"] is False and cp["optout_url"] == "https://cp/optout"
    assert out["carrier-unlisting"]["domain"] == "" and out["carrier-unlisting"]["searchable"] is False


def test_shipped_brokers_load_and_drafts_work_without_domain():
    from app.config import load_brokers
    from app.removals import draft_request
    brokers = load_brokers()
    ids = [b["id"] for b in brokers]
    assert len(ids) == len(set(ids))
    assert {"canada-post-addressed", "elections-canada", "zoominfo"} <= set(ids)
    d = draft_request(next(b for b in brokers if b["id"] == "carrier-unlisting"), {"name": "Sample Person"}, None)
    assert "suppress it from your services" in d["body"]
