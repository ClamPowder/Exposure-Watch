"""Darkweb Email Scan — infostealer logs via Hudson Rock's free Cavalier OSINT API (+ HIBP stealer logs if your plan has them)."""
from __future__ import annotations

from urllib.parse import quote

import httpx

from .base import Finding, ScanResult, Scanner, check_cancel, scoped, year_of, mask_email

HR = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


class DarkwebScan(Scanner):
    id = "darkweb_scan"
    name = "Darkweb Email Scan"
    description = "Searches infostealer logs sold on dark-web markets for your emails and usernames."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        emails, users = scoped(identity)
        res.subset = bool(identity.get("_only"))
        targets = [("email", e) for e in emails] + [("username", u) for u in users]
        if not targets:
            res.status, res.message = "skipped", "No emails or usernames on this identity."
            return res
        with self.client() as c:
            res.sources_run.append("hudsonrock")
            for kind, val in targets:
                check_cancel()
                self._hudson(c, kind, val, res)
            if self.s.hibp_api_key and self.s.hibp_stealer_logs:
                res.sources_run.append("hibp_stealer")
                for e in emails:
                    self._hibp_stealer(c, e, res)
        return res

    def _hudson(self, c: httpx.Client, kind: str, val: str, res: ScanResult):
        try:
            r = c.get(f"{HR}/search-by-{kind}", params={kind: val})
            if r.status_code == 404:
                return
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"Hudson Rock {kind} lookup failed: {e}.", partial=True)
            return
        for st in data.get("stealers") or []:
            date = st.get("date_compromised")
            computer = st.get("computer_name") or "unknown device"
            res.findings.append(Finding(
                kind="stealer", group_key="stealer", severity="critical", in_circulation=True,
                title=f"Infostealer infection on {computer}",
                value=val, mask={"head": 2, "tail": 1} if kind == "username" else mask_email(val),
                source=st.get("stealer_family") or "Infostealer log",
                source_year=year_of(date),
                details={
                    "matched_on": kind, "date_compromised": date, "computer_name": computer,
                    "operating_system": st.get("operating_system"), "malware_path": st.get("malware_path"),
                    "ip": st.get("ip"), "antiviruses": st.get("antiviruses"),
                    "top_logins": st.get("top_logins"), "top_passwords": st.get("top_passwords"),
                    "corporate_services": st.get("total_corporate_services"),
                    "user_services": st.get("total_user_services"), "via": "Hudson Rock",
                },
            ))

    def _hibp_stealer(self, c: httpx.Client, email: str, res: ScanResult):
        try:
            r = c.get(f"https://haveibeenpwned.com/api/v3/stealerlogsbyemail/{quote(email)}",
                      headers={"hibp-api-key": self.s.hibp_api_key})
            if r.status_code == 404:
                return
            if r.status_code in (401, 403):
                res.note("HIBP stealer logs not included in your plan.", partial=True)
                return
            r.raise_for_status()
            domains = r.json() or []
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"HIBP stealer logs failed: {e}.", partial=True)
            return
        if domains:
            res.findings.append(Finding(
                kind="stealer", group_key="stealer", severity="critical", in_circulation=True,
                title=f"Credentials for {len(domains)} sites in stealer logs",
                value=email, mask=mask_email(email), source="HIBP stealer logs",
                details={"websites": domains, "via": "HIBP"},
            ))
