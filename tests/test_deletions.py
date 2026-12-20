"""Account deletions: dataset matching, tracker lifecycle, legal drafts, API."""
import base64
import importlib
import json

import pytest

from app import deletions as dl
from app.config import Settings
from app.db import DB
from app.engine import Engine
from app.scanners.base import Finding, ScanResult

EMAIL = "sample@example.com"


@pytest.fixture
def engine(tmp_path):
    s = Settings(db_path=tmp_path / "d.db")
    db = DB(s.db_path)
    with db.tx() as c:
        c.execute("INSERT INTO identities(id,name,location,emails,usernames,phones,created_at) VALUES (1,'Sample Person',"
                  "'Halifax, NS',?, '[\"sampleuser\"]','[]','x')", (json.dumps([EMAIL]),))
    return Engine(s, db)


def acct(site, ident=EMAIL, url=None, title=None):
    return Finding(kind="account", group_key="account", severity="low", title=title or f"Account on {site}", value=ident,
                   source=site, url=url or f"https://{site}", identifier=ident, details={"via": "holehe"})


def scan(engine, *findings, check="account_discovery"):
    engine._ingest(1, check, ScanResult(findings=list(findings)))
    engine.sync_deletions(1)


def row(engine, key):
    return engine.db.one("SELECT * FROM deletions WHERE site_key=?", (key,))


def test_catalog_matches_scanner_output():
    cat = dl.Catalog.load()
    assert len(cat.sites) > 2000
    assert cat.for_finding({"source": "instagram.com", "url": "https://instagram.com"})["id"] == "instagram"
    assert cat.for_finding({"source": "protonmail.ch", "url": "https://protonmail.ch"})["id"] == "proton"   # alias
    assert cat.for_finding({"source": "office365.com", "url": None})["id"] == "microsoft-account"
    assert cat.for_finding({"source": "GitHub", "url": "https://github.com/sampleuser"})["id"] == "github"
    assert cat.for_finding({"source": "Some Forum", "url": "https://forum.nowhere.example/u/1"}) is None
    assert dl.site_key({"source": "Some Forum", "url": "https://forum.nowhere.example/u/1"}, None) == "forum.nowhere.example"


def test_requested_account_is_marked_deleted_when_scan_stops_finding_it(engine):
    scan(engine, acct("instagram.com"), acct("snapchat.com"))
    assert {r["site_key"] for r in engine.db.q("SELECT site_key FROM deletions")} == {"instagram", "snapchat"}
    engine.set_deletion_status(row(engine, "instagram")["id"], "requested", method="self_service")
    r = row(engine, "instagram")
    assert r["status"] == "requested" and r["next_check"] and r["method"] == "self_service"

    scan(engine, acct("snapchat.com"))   # complete scan, instagram gone
    r = row(engine, "instagram")
    assert r["status"] == "deleted" and "[auto]" in r["notes"]
    assert row(engine, "snapchat")["status"] == "found"   # never requested: stays to-do
    ev = [e["message"] for e in engine.db.q("SELECT message FROM events WHERE kind='deletion'")]
    assert any("Account deleted: Instagram" in m for m in ev)

    scan(engine, acct("instagram.com"), acct("snapchat.com"))   # it came back
    assert row(engine, "instagram")["status"] == "reappeared"
    f = engine.db.one("SELECT status FROM findings WHERE source='instagram.com'")
    assert f["status"] == "open"


def test_manual_delete_respects_grace_period(engine):
    scan(engine, acct("instagram.com"))
    rid = row(engine, "instagram")["id"]
    engine.set_deletion_status(rid, "deleted")
    assert engine.db.one("SELECT status, resolved_by FROM findings")["status"] == "fixed"
    scan(engine, acct("instagram.com"))          # still visible during the grace period
    assert row(engine, "instagram")["status"] == "deleted"
    with engine.db.tx() as c:                    # pretend the grace period has passed
        c.execute("UPDATE deletions SET grace_until='2000-01-01', deleted_at='2000-01-01T00:00:00+00:00'")
    scan(engine, acct("instagram.com"))
    assert row(engine, "instagram")["status"] == "reappeared"
    assert engine.db.one("SELECT status FROM findings")["status"] == "open"


def test_kept_and_not_mine_accept_the_finding_and_raise_the_score(engine):
    scan(engine, acct("instagram.com"), acct("snapchat.com"))
    before = engine.snapshot_score(1)
    engine.set_deletion_status(row(engine, "instagram")["id"], "kept")
    engine.set_deletion_status(row(engine, "snapchat")["id"], "not_mine")
    assert {f["status"] for f in engine.db.q("SELECT status FROM findings")} == {"accepted"}
    assert engine.snapshot_score(1) > before
    engine.set_deletion_status(row(engine, "snapchat")["id"], "found")
    assert engine.db.one("SELECT status FROM findings WHERE source='snapchat.com'")["status"] == "open"
    with pytest.raises(ValueError):
        engine.set_deletion_status(row(engine, "snapchat")["id"], "gone")


def test_phone_and_username_accounts_are_tracked_separately(engine):
    scan(engine, acct("instagram.com"))
    scan(engine, acct("instagram.com", ident="+1 613 555 0100"), check="phone_check")
    scan(engine, acct("GitHub", ident="sampleuser", url="https://github.com/sampleuser", title="Username sampleuser on GitHub"),
         check="username_search")
    rows = engine.db.q("SELECT site_key, identifier FROM deletions ORDER BY site_key, identifier")
    assert [(r["site_key"], r["identifier"]) for r in rows] == [
        ("github", "sampleuser"), ("instagram", "+1 613 555 0100"), ("instagram", EMAIL)]


def test_clear_identifier_drops_its_deletions(engine):
    scan(engine, acct("instagram.com"))
    engine.clear_results(1, EMAIL)
    assert engine.db.q("SELECT * FROM deletions") == []


@pytest.mark.parametrize("loc,laws", [
    ("Halifax, NS", ["pipeda"]),
    ("Montréal, QC", ["pipeda", "quebec"]),
    ("Springfield, Ontario", ["pipeda"]),
    ("Stratford-on-Avon, England", ["ukgdpr"]),
    ("Berlin, Germany", ["gdpr"]),
    ("San Diego, California", ["ccpa"]),
    ("Austin, Texas", []),
    (None, []),
])
def test_laws_for_location(loc, laws):
    assert dl.laws_for(loc) == laws


def test_legal_draft_cites_law_and_deadline():
    ident = {"name": "Sample", "names": ["Sample Person"], "location": "Montréal, QC"}
    d = dl.draft(None, ident, {"site_key": "forum.nowhere.example", "identifier": EMAIL},
                 {"source": "forum.nowhere.example", "url": "https://forum.nowhere.example"})
    assert d["kind"] == "legal" and d["to"] is None and "privacy+policy" in d["privacy_search"]
    assert "Principle 4.5.3" in d["body"] and "Law 25" in d["body"] and EMAIL in d["body"]
    assert d["body"].rstrip().endswith("Sample Person") and d["deadline_days"] == 30
    ca = dl.draft({"id": "x", "name": "X", "domains": ["x.example"], "privacy_email": "dpo@x.example"},
                  {"name": "S", "location": "San Diego, California"}, {"site_key": "x", "identifier": "u"}, None)
    assert ca["to"] == "dpo@x.example" and ca["deadline_days"] == 45 and "1798.105" in ca["body"]
    none = dl.draft(None, {"name": "S", "location": ""}, {"site_key": "y", "identifier": ""}, None, laws=[])
    assert "applicable privacy law" in none["body"] and none["laws"] == []


def test_account_email_draft_uses_site_template():
    site = {"id": "s", "name": "S", "email": "support@s.example", "email_body": "Please delete my account, my username is XXXXXX",
            "difficulty": "hard", "domains": ["s.example"]}
    d = dl.draft(site, {"name": "Sample Person", "location": "Halifax"}, {"site_key": "s", "identifier": "sampleuser"}, None)
    assert d["kind"] == "account" and d["to"] == "support@s.example"
    assert "my username is sampleuser" in d["body"] and "XXXXXX" not in d["body"]
    assert dl.draft(site, {"name": "S"}, {"site_key": "s", "identifier": "u"}, None, kind="legal")["kind"] == "legal"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("EW_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("APP_PASSWORD", "s3cret")
    monkeypatch.setenv("EW_CONFIG", str(tmp_path / "none.yaml"))
    import app.main as m
    importlib.reload(m)
    from fastapi.testclient import TestClient
    return TestClient(m.app), m, {"Authorization": "Basic " + base64.b64encode(b"admin:s3cret").decode()}


def test_api_lists_masks_updates_and_drafts(client):
    c, m, auth = client
    ident = c.post("/api/identities", json={"name": "Sample Person", "location": "Halifax, NS", "emails": [EMAIL]}, headers=auth).json()
    iid = ident["id"]
    m.engine._ingest(iid, "account_discovery", ScanResult(findings=[
        Finding(kind="account", group_key="account", severity="low", title="Account on instagram.com", value=EMAIL,
                mask={"head": 1, "keep": list(range(EMAIL.find("@"), len(EMAIL)))}, source="instagram.com",
                url="https://instagram.com", details={"via": "holehe"})]))
    body = c.get(f"/api/deletions/{iid}", headers=auth).json()
    assert body["laws_default"] == ["pipeda"]
    r = body["rows"][0]
    assert r["display_name"] == "Instagram" and r["site"]["difficulty"] and r["status"] == "found"
    assert EMAIL not in json.dumps(body) and r["identifier"].endswith("@example.com")
    assert c.get(f"/api/deletions/{iid}?reveal=true", headers=auth).json()["rows"][0]["finding"]["value"] == EMAIL
    assert c.get("/api/identities", headers=auth).json()[0]["deletions_todo"] == 1

    d = c.get(f"/api/deletions/{iid}/{r['id']}/draft?kind=legal&laws=gdpr,bogus", headers=auth).json()
    assert [x["id"] for x in d["laws"]] == ["gdpr"] and "Article 17" in d["body"]
    assert c.get(f"/api/deletions/{iid}/{r['id']}/draft?kind=nope", headers=auth).status_code == 400

    assert c.post(f"/api/deletions/{iid}/{r['id']}", json={"status": "bad"}, headers=auth).status_code == 400
    assert c.post(f"/api/deletions/{iid}/999", json={"status": "kept"}, headers=auth).status_code == 404
    assert c.post(f"/api/deletions/{iid}/{r['id']}", json={"status": "requested", "method": "legal", "deadline_days": 45},
                  headers=auth).json()["ok"]
    r2 = c.get(f"/api/deletions/{iid}", headers=auth).json()["rows"][0]
    assert r2["status"] == "requested" and r2["method"] == "legal" and r2["next_check"]
    ov = c.get(f"/api/overview/{iid}", headers=auth).json()
    assert ov["deletions"] == {"requested": 1}
    rep = c.get(f"/api/report/{iid}", headers=auth).json()
    assert rep["deletions_list"][0]["display_name"] == "Instagram"
    meta = c.get("/api/deletions/meta", headers=auth).json()
    assert meta["sites"] > 2000 and "pipeda" in meta["laws"]
