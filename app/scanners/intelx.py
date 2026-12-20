"""Leak & Paste Search — Intelligence X: leak files, combolists, pastes and dark-web documents that
mention your emails or domains. Metadata only: file contents aren't downloaded (that costs credits
and pulls other people's data onto your disk); each finding links to the item on intelx.io.
"""
from __future__ import annotations

import time

import httpx

from .base import Finding, ScanResult, Scanner, check_cancel, polite_sleep, scoped, year_of

BUCKET_SEVERITY = [            # first prefix that matches wins
    ("darknet", "high"), ("leaks.private", "high"), ("leaks.logs", "critical"), ("leaks.public", "medium"),
    ("leaks", "medium"), ("pastes", "medium"), ("dumpster", "low"), ("usenet", "low"),
    ("whois", "info"), ("web", "info"), ("documents", "low"),
]
BUCKET_LABEL = {"darknet.tor": "Dark web (Tor)", "darknet.i2p": "Dark web (I2P)", "leaks.private.general": "Private leak",
                "leaks.private.comb": "Combolist", "leaks.public.general": "Public leak", "leaks.public.wikileaks": "WikiLeaks",
                "leaks.logs": "Stealer logs", "pastes": "Paste site", "dumpster": "Dumpster (misc. data)",
                "whois": "WHOIS record", "web.public": "Public web", "usenet": "Usenet"}


def bucket_severity(bucket: str) -> str:
    b = (bucket or "").lower()
    return next((sev for prefix, sev in BUCKET_SEVERITY if b.startswith(prefix)), "low")


class LeakSearch(Scanner):
    id = "leak_search"
    name = "Leak & Paste Search"
    description = "Leak files, combolists, pastes and dark-web documents mentioning your emails or domains (Intelligence X)."

    MAX_RESULTS = 100
    POLL_SECONDS = 60

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        if not self.s.intelx_api_key:
            res.status, res.message = "skipped", "Needs INTELX_API_KEY (a free intelx.io account works)."
            return res
        emails, _ = scoped(identity)
        res.subset = bool(identity.get("_only"))
        terms = [(e, e) for e in emails] + ([] if identity.get("_only") else [(d, None) for d in identity.get("domains") or []])
        if not terms:
            res.status, res.message = "skipped", "No emails or domains on this identity (IntelX doesn't search usernames)."
            return res
        res.sources_run.append("intelx")
        base = (self.s.intelx_api_url or "https://free.intelx.io").rstrip("/")
        with httpx.Client(timeout=30, headers={"X-Key": self.s.intelx_api_key, "User-Agent": self.s.user_agent}) as c:
            total = 0
            for term, identifier in terms:
                check_cancel()
                records = self._search(c, base, term, res)
                total += len(records)
                for r in records:
                    res.findings.append(self._finding(r, term, identifier))
                polite_sleep(1.5)
        res.note(f"IntelX: {total} item{'s' if total != 1 else ''} across {len(terms)} term{'s' if len(terms) != 1 else ''}.")
        return res

    def _search(self, c: httpx.Client, base: str, term: str, res: ScanResult) -> list[dict]:
        body = {"term": term, "buckets": [], "lookuplevel": 0, "maxresults": self.MAX_RESULTS, "timeout": 10,
                "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []}
        try:
            r = c.post(f"{base}/intelligent/search", json=body)
        except httpx.HTTPError as e:
            res.note(f"IntelX unreachable: {e}.", partial=True)
            return []
        if r.status_code != 200:
            hint = {401: "API key rejected, or it belongs to a different API instance (free.intelx.io vs 2.intelx.io)",
                    402: "out of daily search credits", 400: "term rejected (IntelX only accepts emails, domains, IPs, URLs…)"}
            res.note(f"IntelX {r.status_code}: {hint.get(r.status_code, r.reason_phrase)}.", partial=True)
            return []
        data = r.json()
        if data.get("status") == 1:
            res.note(f"IntelX rejected the search for {term}.", partial=True)
            return []
        sid = data.get("id")
        records, t0 = [], time.time()
        try:
            while time.time() - t0 < self.POLL_SECONDS and len(records) < self.MAX_RESULTS:
                check_cancel()
                polite_sleep(1)
                rr = c.get(f"{base}/intelligent/search/result", params={"id": sid, "limit": self.MAX_RESULTS})
                if rr.status_code != 200:
                    res.note(f"IntelX result fetch failed ({rr.status_code}).", partial=True)
                    break
                page = rr.json()
                records += page.get("records") or []
                if page.get("status") in (1, 2):   # 1 = done, 2 = search id gone
                    break
            else:
                res.note(f"IntelX search for {term} didn't finish in {self.POLL_SECONDS}s; partial results kept.", partial=True)
        finally:
            try:
                c.get(f"{base}/intelligent/search/terminate", params={"id": sid})
            except httpx.HTTPError:
                pass
        return records[: self.MAX_RESULTS]

    @staticmethod
    def _finding(r: dict, term: str, identifier: str | None) -> Finding:
        bucket = r.get("bucket") or ""
        label = r.get("bucketh") or BUCKET_LABEL.get(bucket, bucket or "IntelX")
        name = (r.get("name") or r.get("description") or "Untitled item").strip()
        sid = r.get("systemid") or r.get("storageid") or name
        kind = "paste" if bucket.startswith("pastes") else "leak_file"
        return Finding(
            kind=kind, group_key="breach", severity=bucket_severity(bucket),
            title=f"{label}: {name[:120]}", value=term, source=label, source_year=year_of(r.get("date") or r.get("added")),
            url=f"https://intelx.io/?did={sid}", identifier=identifier,
            details={"via": "IntelX", "bucket": bucket, "name": name, "date": r.get("date"), "added": r.get("added"),
                     "media": r.get("mediah") or r.get("media"), "size": r.get("size"), "xscore": r.get("xscore"),
                     "fp": f"intelx:{sid}"},
        )
