"""Breach Check — HIBP breaches + pastes, with LeakCheck's free public API as a second source."""
from __future__ import annotations

from urllib.parse import quote

import httpx

from .base import Finding, ScanResult, Scanner, check_cancel, polite_sleep, scoped, year_of, mask_email

PASSWORD_CLASSES = {"Passwords", "Password hints", "Historical passwords"}
SENSITIVE_CLASSES = {"Dates of birth", "Physical addresses", "Phone numbers", "Government issued IDs",
                     "Credit cards", "Bank account numbers", "Security questions and answers"}


class BreachCheck(Scanner):
    id = "breach_check"
    name = "Breach Check"
    description = "Checks Have I Been Pwned breach and paste records (plus LeakCheck's public index) for your emails."

    HIBP = "https://haveibeenpwned.com/api/v3"

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        emails, _ = scoped(identity)
        res.subset = bool(identity.get("_only"))
        if not emails:
            res.status, res.message = "skipped", "No email addresses on this identity."
            return res
        with self.client() as c:
            if self.s.hibp_api_key:
                res.sources_run.append("hibp")
                for i, email in enumerate(emails):
                    if i:
                        polite_sleep(6.5)  # Core 1 = 10 requests/minute
                    self._hibp(c, email, res)
            else:
                res.note("HIBP skipped (no HIBP_API_KEY).", partial=True)
            res.sources_run.append("leakcheck")
            for email in emails:
                check_cancel()
                self._leakcheck(c, email, res)
        return res

    def _hibp(self, c: httpx.Client, email: str, res: ScanResult):
        h = {"hibp-api-key": self.s.hibp_api_key}
        try:
            r = c.get(f"{self.HIBP}/breachedaccount/{quote(email)}", params={"truncateResponse": "false"}, headers=h)
            if r.status_code == 404:
                breaches = []
            else:
                r.raise_for_status()
                breaches = r.json()
        except httpx.HTTPError as e:
            res.note(f"HIBP breaches failed for an email: {e}.", partial=True)
            return
        for b in breaches:
            classes = set(b.get("DataClasses") or [])
            sev = "high" if classes & PASSWORD_CLASSES else ("medium" if classes & SENSITIVE_CLASSES else "low")
            res.findings.append(Finding(
                kind="breach", group_key="breach", severity=sev,
                title=f"{b.get('Title') or b.get('Name')} breach",
                value=email, mask=mask_email(email), source=b.get("Title") or b.get("Name"),
                source_year=year_of(b.get("BreachDate")),
                url=f"https://haveibeenpwned.com/Breach/{b.get('Name')}",
                details={"data_classes": sorted(classes), "domain": b.get("Domain"),
                         "breach_date": b.get("BreachDate"), "verified": b.get("IsVerified"),
                         "pwn_count": b.get("PwnCount"), "via": "HIBP"},
            ))
        polite_sleep(6.5)
        try:
            r = c.get(f"{self.HIBP}/pasteaccount/{quote(email)}", headers=h)
            if r.status_code == 404:
                pastes = []
            else:
                r.raise_for_status()
                pastes = r.json() or []
        except httpx.HTTPError as e:
            res.note(f"HIBP pastes failed: {e}.", partial=True)
            return
        for p in pastes:
            res.findings.append(Finding(
                kind="paste", group_key="breach", severity="medium",
                title=f"Paste on {p.get('Source')}", value=email, mask=mask_email(email),
                source=f"{p.get('Source')} {p.get('Id')}", source_year=year_of(p.get("Date")),
                details={"title": p.get("Title"), "date": p.get("Date"), "email_count": p.get("EmailCount"), "via": "HIBP"},
            ))

    def _leakcheck(self, c: httpx.Client, email: str, res: ScanResult):
        try:
            r = c.get("https://leakcheck.io/api/public", params={"check": email})
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"LeakCheck failed: {e}.", partial=True)
            return
        if not data.get("success"):
            if "not found" not in str(data.get("error", "")).lower():
                res.note(f"LeakCheck: {data.get('error')}.", partial=True)
            return
        fields = set(data.get("fields") or [])
        for s in data.get("sources") or []:
            name = s.get("name") or "Unknown"
            res.findings.append(Finding(
                kind="breach", group_key="breach",
                severity="high" if "password" in fields else "medium",
                title=f"{name} leak", value=email, mask=mask_email(email), source=name,
                source_year=year_of(s.get("date")),
                details={"fields": sorted(fields), "date": s.get("date"), "via": "LeakCheck"},
            ))
