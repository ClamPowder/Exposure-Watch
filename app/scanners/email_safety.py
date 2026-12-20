"""Email Safety Check — SPF/DMARC/MX on your own domains, Spamhaus DBL listing, optional EmailRep reputation."""
from __future__ import annotations

import dns.exception
import dns.resolver
import httpx

from .base import Finding, ScanResult, Scanner, mask_email

WEBMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
           "yahoo.ca", "icloud.com", "me.com", "proton.me", "protonmail.com", "pm.me", "aol.com", "gmx.com",
           "fastmail.com", "zoho.com", "tutanota.com", "duck.com"}


def txt_records(name: str) -> list[str]:
    try:
        return [b"".join(r.strings).decode(errors="ignore") for r in dns.resolver.resolve(name, "TXT", lifetime=10)]
    except (dns.exception.DNSException, OSError):
        return []


def has_mx(domain: str) -> bool:
    try:
        return bool(dns.resolver.resolve(domain, "MX", lifetime=10))
    except (dns.exception.DNSException, OSError):
        return False


def dbl_listed(domain: str) -> str | None:
    """Spamhaus DBL. 127.0.1.x = listed; 127.255.255.x = query refused (public resolver) → unknown."""
    try:
        ans = dns.resolver.resolve(f"{domain}.dbl.spamhaus.org", "A", lifetime=10)
    except (dns.exception.DNSException, OSError):
        return None
    for a in ans:
        ip = a.to_text()
        if ip.startswith("127.0.1."):
            return ip
    return None


class EmailSafety(Scanner):
    id = "email_safety"
    name = "Email Safety Check"
    description = "Checks how trustworthy your email address and domain look to the rest of the internet."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        emails = identity["emails"]
        if not emails:
            res.status, res.message = "skipped", "No email addresses on this identity."
            return res
        res.sources_run.append("dns")
        for d in sorted({e.split("@")[-1].lower() for e in emails}):
            if d in WEBMAIL:
                continue  # provider-managed; nothing actionable
            self._domain(d, res)
        if self.s.emailrep_api_key:
            res.sources_run.append("emailrep")
            with self.client() as c:
                for e in emails:
                    self._emailrep(c, e, res)
        if not res.findings and not res.message:
            res.message = "All addresses use provider-managed domains or passed."
        return res

    def _domain(self, d: str, res: ScanResult):
        def add(title, sev, **details):
            res.findings.append(Finding(kind="email_config", group_key="email_config", severity=sev,
                                        title=title, value=d, source=d, details=details))
        if not has_mx(d):
            add(f"{d} has no MX record", "medium", note="Mail to this domain can't be delivered.")
        spf = [t for t in txt_records(d) if t.lower().startswith("v=spf1")]
        if not spf:
            add(f"{d} has no SPF record", "high", note="Anyone can send mail claiming to be from this domain.")
        elif len(spf) > 1:
            add(f"{d} has multiple SPF records", "medium", records=spf)
        elif spf[0].rstrip().endswith("+all"):
            add(f"{d} SPF allows every sender (+all)", "high", record=spf[0])
        dmarc = [t for t in txt_records(f"_dmarc.{d}") if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            add(f"{d} has no DMARC policy", "high", note="Receivers have no instruction to reject spoofed mail.")
        else:
            tags = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in dmarc[0].split(";")) if k}
            if tags.get("p", "none").lower() == "none":
                add(f"{d} DMARC is monitor-only (p=none)", "low", record=dmarc[0])
        listed = dbl_listed(d)
        if listed:
            add(f"{d} is on the Spamhaus Domain Blocklist", "high", return_code=listed)

    def _emailrep(self, c: httpx.Client, email: str, res: ScanResult):
        try:
            r = c.get(f"https://emailrep.io/{email}", headers={"Key": self.s.emailrep_api_key})
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"EmailRep failed: {e}.", partial=True)
            return
        det = data.get("details") or {}
        if det.get("blacklisted") or det.get("malicious_activity") or det.get("spam"):
            res.findings.append(Finding(
                kind="email_reputation", group_key="email_config", severity="high",
                title="Address flagged for malicious activity or spam", value=email, mask=mask_email(email),
                source="EmailRep", details={"reputation": data.get("reputation"), **det},
            ))
