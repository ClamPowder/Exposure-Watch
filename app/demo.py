"""Seed a fictional identity with realistic findings so the UI can be explored without API keys.
Usage: python -m app.demo   (writes to the configured DB; use EW_DB=data/demo.db to keep it separate)"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

from .config import load_settings
from .db import DB
from .engine import Engine
from .scanners.base import Finding, ScanResult, mask_date, mask_password, mask_username, mask_email


def ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0).isoformat()


def main():
    s = load_settings()
    db = DB(s.db_path)
    eng = Engine(s, db)
    with db.tx() as c:
        iid = c.execute("INSERT INTO identities(name, location, emails, usernames, phones, created_at) VALUES (?,?,?,?,?,?)",
                        ("Sample Person", "Springfield, Ontario", json.dumps(["sample.person@example.com", "sp@example.org"]),
                         json.dumps(["sampleuser"]), json.dumps([]), ago(40))).lastrowid
        c.execute("UPDATE identities SET domains=?, phones=?, ssids=? WHERE id=?",
                  (json.dumps(["example.ca"]), json.dumps(["+1 613 555 0100"]), json.dumps(["SamplesNest"]), iid))

    F = Finding
    sets = {
        "breach_check": [
            F("breach", "breach", "Example Forum breach", "high", "sample.person@example.com", mask_email("sample.person@example.com"), "Example Forum", 2014,
              details={"data_classes": ["Email addresses", "Passwords", "Usernames", "IP addresses"], "via": "HIBP"}),
            F("breach", "breach", "ShopSite breach", "medium", "sample.person@example.com", mask_email("sample.person@example.com"), "ShopSite", 2019,
              details={"data_classes": ["Email addresses", "Names", "Phone numbers"], "via": "HIBP"}),
            F("breach", "breach", "Collection #1 leak", "high", "sp@example.org", mask_email("sp@example.org"), "Collection #1", 2019,
              details={"fields": ["password", "username"], "via": "LeakCheck"}),
        ],
        "darkweb_scan": [
            F("stealer", "stealer", "Infostealer infection on DESKTOP-4F2A9", "critical", "sample.person@example.com", mask_email("sample.person@example.com"),
              "RedLine", 2023, in_circulation=True,
              details={"computer_name": "DESKTOP-4F2A9", "operating_system": "Windows 10 Pro x64", "date_compromised": "2023-03-14",
                       "malware_path": "C:\\Users\\sp\\AppData\\Local\\Temp\\setup.exe", "user_services": 41, "via": "Hudson Rock"}),
        ],
        "email_lookup": [
            F("password", "password", "Password", "critical", "Maple2014!", mask_password("Maple2014!"), "Example Forum", in_circulation=True,
              secret=True, details={"pwned_count": 312}),
            F("password", "password", "Password", "critical", "Sunflower88", mask_password("Sunflower88"), "Collection #1", in_circulation=True,
              secret=True, details={"pwned_count": 87}),
            F("password", "password", "Password", "high", 'k3#Vq!9zLp@2Wm$x7Rt', mask_password('k3#Vq!9zLp@2Wm$x7Rt'), "ShopSite", secret=True,
              details={"pwned_count": 0}),
            F("username", "identity_data", "Username", "low", "sampleuser", mask_username("sampleuser"), "Example Forum", 2014),
            F("dob", "identity_data", "Date of birth", "medium", "01/02/1985", mask_date("01/02/1985"), "ShopSite", 2019),
            F("ip", "identity_data", "IP address", "low", "203.0.113.11", None, "Example Forum", 2014),
            F("ip", "identity_data", "IP address", "low", "2001:db8:71c0:6d51::1", None, "Unknown"),
            F("ip", "identity_data", "IP address", "low", "198.51.100.138", None, "Unknown"),
            F("ip", "identity_data", "IP address", "low", "192.0.2.187", None, "Unknown"),
            F("password_hash", "password", "Password hash", "medium", "5f4dcc3b5aa765d61d8327deb882cf99a2b1", {"head": 18}, "ExampleDump", 2020, secret=True),
            F("password", "password", "Password", "high", "0073735963", mask_password("0073735963"), "PhotoShare", 2013, secret=True),
            F("password", "password", "Password", "critical", "Maple2016", mask_password("Maple2016"), "ShopSite", 2019, in_circulation=True,
              secret=True, details={"pwned_count": 41}),
            F("password", "password", "Password", "high", "M@ple2019!", mask_password("M@ple2019!"), "FitTrack", 2020, secret=True),
            F("password", "password", "Password", "high", "Maple2014!", mask_password("Maple2014!"), "PhotoShare", 2013, secret=True),
            F("password", "password", "Password", "high", "sampleuser1", mask_password("sampleuser1"), "RaidForum", 2016, secret=True),
            F("phone", "identity_data", "Phone number", "medium", "+1 613 555 0100", {"tail": 2}, "ShopSite", 2019,
              identifier="+1 613 555 0100"),
            F("username", "identity_data", "Username", "low", "fitnessfan", mask_username("fitnessfan"), "FitTrack"),
            F("username", "identity_data", "Username", "low", "riverstone", mask_username("riverstone"), "TrackerSite"),
            F("username", "identity_data", "Username", "low", "sampleraider", mask_username("sampleraider"), "RaidForum"),
        ],
        "account_discovery": [
            F("account", "account", f"Account on {d}", "low", "sample.person@example.com", mask_email("sample.person@example.com"), d, url=f"https://{d}")
            for d in ["spotify.com", "pinterest.com", "adobe.com", "wordpress.com", "imgur.com", "vivino.com"]
        ],
        "email_safety": [
            F("email_config", "email_config", "example.org DMARC is monitor-only (p=none)", "low", "example.org", None, "example.org",
              details={"record": "v=DMARC1; p=none; rua=mailto:d@example.org"}),
        ],
        "name_online": [
            F("broker", "broker", "Listed on Radaris", "medium", "Sample Person", None, "Radaris", url="https://radaris.com/p/Sample/Person/",
              details={"broker_id": "radaris"}),
            F("broker", "broker", "Listed on Nuwber", "medium", "Sample Person", None, "Nuwber", url="https://nuwber.ca/person/sample-person",
              details={"broker_id": "nuwber"}),
            F("broker", "broker", "Listed on Whitepages", "medium", "Sample Person", None, "Whitepages", url="https://www.whitepages.ca/name/Sample-Person",
              details={"broker_id": "whitepages"}),
            F("broker", "broker", "Listed on Canada411", "medium", "Sample Person", None, "Canada411", url="https://www.canada411.ca/res/sample",
              details={"broker_id": "canada411"}),
            F("mention", "mention", "Sample Person — Springfield Running Club results", "info", "Sample Person", None, "springfieldrc.example",
              url="https://springfieldrc.example/results"),
        ],
    }
    home = lambda port, svc, sev, product=None: F("open_port", "infra", f"Home IPv4: {svc} open ({port}/tcp)", sev, f"203.0.113.7:{port}",
                                                   None, "Shodan", details={"scope": "home", "ip": "203.0.113.7", "port": port,
                                                   "service": svc, "product": product, "fp": f"home:{port}"})
    sets["internet_exposure"] = [
        home(3389, "RDP", "high", "Remote Desktop Protocol"),
        home(32400, "Plex", "medium", "Plex Media Server"),
        home(443, "HTTPS", "medium", "nginx"),
        F("vuln", "infra", "Home IPv4: CVE-2024-0000 (CVSS 9.8)", "critical", "203.0.113.7 CVE-2024-0000", None, "Shodan",
          url="https://nvd.nist.gov/vuln/detail/CVE-2024-0000",
          details={"scope": "home", "ip": "203.0.113.7", "cve": "CVE-2024-0000", "cvss": 9.8, "port": 443, "fp": "home:CVE-2024-0000",
                   "note": "Inferred from the software version; confirm before acting."}),
    ]
    sets["phone_check"] = [
        F("account", "account", f"Phone registered on {d}", "low", "+1 613 555 0100", {"tail": 2}, d, url=f"https://{d}",
          identifier="+1 613 555 0100", details={"via": "ignorant", "fp": f"16135550100@{d}"})
        for d in ["instagram.com", "amazon.com"]
    ]
    sets["wifi_location"] = [
        F("wifi_location", "location", "Wi-Fi “SamplesNest” is mapped on WiGLE", "high", "42 Example Street, Springfield, ON",
          {"head": 6}, "WiGLE", 2023, url="https://wigle.net/map?maplat=45.4&maplon=-75.7&mapzoom=18",
          details={"ssid": "SamplesNest", "netid": "00:11:22:33:44:55", "encryption": "wpa2", "lat": 45.4, "lon": -75.7,
                   "last_seen": "2023-08-02T00:00:00", "router_match": False, "fp": "00:11:22:33:44:55", "via": "WiGLE"}),
    ]
    sets["domain_exposure"] = [
        F("subdomain", "infra", "plex.example.ca points at your home IP", "high", "plex.example.ca", None, "example.ca",
          details={"domain": "example.ca", "resolves_to": ["203.0.113.7"], "points_home": True}),
        F("subdomain", "infra", "Subdomain www.example.ca", "info", "www.example.ca", None, "example.ca",
          details={"domain": "example.ca", "resolves_to": ["192.0.2.10"], "points_home": False}),
    ]
    sets["username_search"] = [
        F("account", "account", f"Username sampleuser on {site}", sev, "sampleuser", None, site, url=url, identifier="sampleuser",
          details={"via": via, "profile_data": pd, "note": "Matched by username only — confirm it's yours; others may use the same name."})
        for site, url, sev, via, pd in [
            ("GitHub", "https://github.com/sampleuser", "medium", ["Maigret", "WhatsMyName"], {"fullname": "Sample Person", "location": "Springfield"}),
            ("Reddit", "https://reddit.com/user/sampleuser", "low", ["WhatsMyName"], None),
            ("Steam", "https://steamcommunity.com/id/sampleuser", "low", ["Maigret", "WhatsMyName"], None),
            ("Chess.com", "https://www.chess.com/member/sampleuser", "low", ["WhatsMyName"], None)]
    ]
    for check, fs in sets.items():
        res = ScanResult(findings=fs, sources_run=["demo"])
        eng._ingest(iid, check, res)
        with db.tx() as c:
            for d in (21, 14, 7, 1, 0):
                c.execute("INSERT INTO scans(identity_id, check_id, started_at, finished_at, status, findings, new_findings) "
                          "VALUES (?,?,?,?, 'ok', ?, ?)", (iid, check, ago(d), ago(d), len(fs), len(fs) if d == 21 else 0))
        if check == "name_online":
            eng._sync_removals(iid, res)

    # backdate first_seen, add history and removal progress
    with db.tx() as c:
        c.execute("UPDATE findings SET first_seen=? WHERE identity_id=?", (ago(21), iid))
        c.execute("UPDATE removals SET found_at=? WHERE identity_id=?", (ago(21), iid))
    rem = {r["broker_id"]: r["id"] for r in db.q("SELECT id, broker_id FROM removals WHERE identity_id=?", (iid,))}
    eng.set_removal_status(rem["radaris"], "removed")
    eng.set_removal_status(rem["nuwber"], "sent")
    eng.set_removal_status(rem["whitepages"], "in_review")
    acct = db.one("SELECT id FROM findings WHERE identity_id=? AND source='imgur.com'", (iid,))
    with db.tx() as c:
        c.execute("UPDATE findings SET status='fixed', resolved_at=?, resolved_by='user' WHERE id=?", (ago(3), acct["id"]))
    eng.sync_deletions(iid)
    with db.tx() as c:
        c.execute("UPDATE deletions SET found_at=? WHERE identity_id=?", (ago(21), iid))
    dele = {r["site_key"]: r["id"] for r in db.q("SELECT id, site_key FROM deletions WHERE identity_id=?", (iid,))}
    for key, st in (("adobe", "requested"), ("pinterest", "deleted"), ("github", "kept"), ("chess-com", "not_mine")):
        if key in dele:
            eng.set_deletion_status(dele[key], st, method="self_service" if st == "requested" else None)
    eng._store_suggestions(iid, ScanResult(suggestions=[
        {"kind": "username", "value": "fitnessfan", "source": "FitTrack", "seen_with": "sample.person@example.com"},
        {"kind": "email", "value": "sp.old@example.net", "source": "PhotoShare", "seen_with": "sampleuser"},
        {"kind": "username", "value": "sampleraider", "source": "RaidForum", "seen_with": "sample.person@example.com"}]))
    final = eng.snapshot_score(iid)
    random.seed(4)
    with db.tx() as c:
        c.execute("DELETE FROM score_history WHERE identity_id=?", (iid,))
        sc = max(0, final - 12)
        for d in range(21, 0, -1):  # monitoring started 21 days ago; score climbs as things get fixed
            sc = min(final, sc + random.choice([0, 0, 1, 1, 2]))
            c.execute("INSERT INTO score_history VALUES (?,?,?,?,?)",
                      (iid, (datetime.now(timezone.utc) - timedelta(days=d)).date().isoformat(), sc, 21, 0))
    eng.snapshot_score(iid)
    print(f"Seeded demo identity {iid} in {s.db_path}")


if __name__ == "__main__":
    main()
