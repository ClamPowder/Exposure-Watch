"""Username Search — where your usernames exist, via WhatsMyName (built in) and Maigret (if installed).

WhatsMyName: the community site list (wmn-data.json) is downloaded and cached weekly, then each site's
check is run directly from here. Maigret: run as a subprocess, its JSON report parsed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx

from ..config import DATA_DIR
from .base import CANCEL, Cancelled, Finding, ScanResult, Scanner, check_cancel, safe_arg, scoped

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
WMN_CACHE = DATA_DIR / "wmn-data.json"
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def site_key(name: str, url: str | None) -> str:
    host = (urlparse(url).hostname or "") if url else ""
    host = host[4:] if host.startswith("www.") else host
    base = host.split(".")[-2] if host.count(".") >= 1 else ""
    return (base or name).lower().replace(" ", "").replace("-", "").replace(".", "")


class UsernameSearch(Scanner):
    id = "username_search"
    name = "Username Search"
    description = "Where your usernames exist across ~700 sites (WhatsMyName) and Maigret's site list."

    WORKERS = 24
    TIMEOUT = 12

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        _, users = scoped(identity)
        res.subset = bool(identity.get("_only"))
        if not users:
            res.status, res.message = "skipped", "No usernames on this identity."
            return res
        found: dict[tuple[str, str], dict] = {}   # (username, sitekey) -> record
        for u in users:
            check_cancel()
            if not safe_arg(u) or len(u) > 100:
                res.note(f"Skipped {u!r}: not a usable username.", partial=True)
                continue
            for rec in self._whatsmyname(u, res):
                found.setdefault((u.lower(), site_key(rec["site"], rec["url"])), {"username": u, **rec, "via": []})["via"].append("WhatsMyName")
            for rec in self._maigret(u, res):
                key = (u.lower(), site_key(rec["site"], rec["url"]))
                entry = found.setdefault(key, {"username": u, **rec, "via": []})
                entry["via"].append("Maigret")
                if rec.get("ids"):
                    entry["ids"] = rec["ids"]
        for rec in found.values():
            ids = rec.get("ids") or {}
            revealing = {k: v for k, v in ids.items() if k in ("fullname", "name", "location", "city", "country", "email", "phone",
                                                                "website", "links", "bio", "birthday", "gender")}
            res.findings.append(Finding(
                kind="account", group_key="account", severity="medium" if revealing else "low",
                title=f"Username {rec['username']} on {rec['site']}", value=rec["username"], source=rec["site"],
                url=rec["url"], identifier=rec["username"],
                details={"via": sorted(set(rec["via"])), "category": rec.get("category"), "profile_data": revealing or None,
                         "note": "Matched by username only — confirm it's yours; others may use the same name."},
            ))
        if not res.sources_run:
            res.status = "error"
        return res

    # ---------------------------------------------------------------- WhatsMyName
    def _wmn_sites(self, res: ScanResult) -> list[dict]:
        fresh = WMN_CACHE.exists() and time.time() - WMN_CACHE.stat().st_mtime < 7 * 86400
        if not fresh:
            try:
                r = httpx.get(WMN_URL, timeout=30, follow_redirects=True)
                r.raise_for_status()
                r.json()
                WMN_CACHE.parent.mkdir(parents=True, exist_ok=True)
                WMN_CACHE.write_text(r.text, encoding="utf-8")
            except (httpx.HTTPError, ValueError) as e:
                if not WMN_CACHE.exists():
                    res.note(f"Couldn't download the WhatsMyName site list: {e}.", partial=True)
                    return []
        try:
            sites = json.loads(WMN_CACHE.read_text(encoding="utf-8")).get("sites") or []
        except (OSError, ValueError):
            return []
        nsfw = bool(self.s.wmn_include_nsfw)
        return [s for s in sites if s.get("valid", True) is not False and (nsfw or s.get("cat") != "xx NSFW xx")]

    def _whatsmyname(self, username: str, res: ScanResult) -> list[dict]:
        sites = self._wmn_sites(res)
        if not sites:
            return []
        res.sources_run.append("whatsmyname")
        hits, errors = [], 0
        headers = {"User-Agent": BROWSER_UA, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
        with httpx.Client(timeout=self.TIMEOUT, follow_redirects=True, headers=headers) as c, \
                ThreadPoolExecutor(max_workers=self.WORKERS) as pool:
            futs = {pool.submit(self._wmn_check, c, s, username): s for s in sites}
            for fut in as_completed(futs):
                if CANCEL.is_set():
                    for f in futs:
                        f.cancel()
                    raise Cancelled()
                try:
                    hit = fut.result()
                except Exception:
                    errors += 1
                    continue
                if hit:
                    hits.append(hit)
        res.note(f"WhatsMyName: {len(hits)} hits on {len(sites)} sites"
                 + (f" ({errors} sites didn't respond)" if errors else "") + ".")
        return hits

    @staticmethod
    def _wmn_check(c: httpx.Client, site: dict, username: str) -> dict | None:
        u = username
        for ch in site.get("strip_bad_char", "") or "":
            u = u.replace(ch, "")
        # encode it: a username containing / ? # or @ must not change which host or path is requested
        url = site["uri_check"].replace("{account}", quote(u, safe=""))
        hdrs = site.get("headers") or {}
        if site.get("post_body"):
            r = c.post(url, content=site["post_body"].replace("{account}", u), headers=hdrs)
        else:
            r = c.get(url, headers=hdrs)
        if r.status_code != int(site.get("e_code", 200)) or site.get("e_string", "") not in r.text:
            return None
        if site.get("m_string") and site["m_string"] in r.text and r.status_code == int(site.get("m_code", -1)):
            return None
        pretty = (site.get("uri_pretty") or site["uri_check"]).replace("{account}", quote(u, safe=""))
        return {"site": site["name"], "url": pretty, "category": site.get("cat")}

    # ---------------------------------------------------------------- Maigret
    def _maigret(self, username: str, res: ScanResult) -> list[dict]:
        exe = shutil.which("maigret")
        cmd = [exe] if exe else None
        if not cmd:
            try:
                import maigret  # noqa: F401
                cmd = [sys.executable, "-m", "maigret"]
            except ImportError:
                if not getattr(self, "_noted_missing", False):
                    self._noted_missing = True
                    res.note("Maigret not installed (pip install maigret) — WhatsMyName only.")
                return []
        res.sources_run.append("maigret")
        with tempfile.TemporaryDirectory() as tmp:
            try:
                proc = subprocess.Popen(cmd + [username, "--json", "simple", "--folderoutput", tmp, "--no-color",
                                               "--no-progressbar", "--no-recursion", "--timeout", "15", "--retries", "1"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=tmp)
            except OSError as e:
                res.note(f"Maigret failed to start: {e}.", partial=True)
                return []
            waited = 0.0
            while proc.poll() is None:
                if CANCEL.wait(0.5):
                    proc.kill()
                    raise Cancelled()
                waited += 0.5
                if waited > 1200:
                    proc.kill()
                    res.note("Maigret timed out after 20 minutes.", partial=True)
                    return []
            report = next(Path(tmp).glob("report_*_simple.json"), None)
            if not report:
                res.note("Maigret produced no report.", partial=True)
                return []
            return parse_maigret(report.read_text(encoding="utf-8", errors="ignore"))


def parse_maigret(text: str) -> list[dict]:
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return []
    out = []
    for sitename, rec in data.items():
        st = rec.get("status") or {}
        if isinstance(st, dict) and str(st.get("status", "")).lower() not in ("claimed", "found"):
            continue
        url = (st.get("url") if isinstance(st, dict) else None) or rec.get("url_user")
        if not url:
            continue
        tags = (st.get("tags") if isinstance(st, dict) else None) or (rec.get("site") or {}).get("tags") or []
        out.append({"site": sitename, "url": url, "category": ", ".join(tags[:3]) if tags else None,
                    "ids": (st.get("ids") if isinstance(st, dict) else None) or {}})
    return out
