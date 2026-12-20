"""Account deletions: match discovered accounts to deletion instructions and draft deletion requests.

The deletion data is the Account Deletions dataset (https://github.com/ClamPowder/Account-Deletions), built on
JustDeleteMe. A copy ships as deletions.json; point EW_DELETIONS at a newer build to override it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import quote_plus, urlsplit

from .config import DELETIONS_PATH

STATUSES = ("found", "requested", "deleted", "reappeared", "kept", "not_mine")
GRACE_DAYS = 30           # many services keep an account for a grace period after you delete it
RECHECK_AFTER_DELETED = 90

DIFFICULTY_TEXT = {
    "easy": "There's a delete option in the account settings.",
    "medium": "Deletion is possible but takes extra steps.",
    "hard": "No self-service deletion: you have to contact the company.",
    "limited": "They only delete accounts where privacy law makes them, so cite the law that covers you.",
    "impossible": "They don't fully delete accounts. Strip the data out and send a legal request anyway.",
}

GENERIC_STEPS = [
    "Sign in. If you can't, use 'forgot password' with the email or phone this account is under.",
    "Look under Settings → Account, Privacy or Security for 'Delete', 'Close' or 'Deactivate account'.",
    "Before deleting, remove what you can: profile details, posts, payment methods, linked apps.",
    "No delete option? Find the privacy contact in the site's privacy policy and send the legal request "
    "drafted here. On a small forum, message the administrator.",
    "Click 'I've started deleting it'. Exposure Watch marks it deleted once scans stop finding it.",
]


def host_of(value: str | None) -> str:
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "://" not in v:
        v = "//" + v
    try:
        return (urlsplit(v).hostname or "").removeprefix("www.")
    except ValueError:
        return ""


def _name_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


class Catalog:
    """Domain/name index over the dataset. Longest domain suffix wins; never matches a bare TLD."""

    def __init__(self, sites: list[dict], meta: dict | None = None):
        self.sites = sites
        self.meta = meta or {}
        self.by_id = {s["id"]: s for s in sites}
        self.by_domain: dict[str, dict] = {}
        self.by_name: dict[str, dict] = {}
        for s in sites:
            for d in s.get("domains", []):
                self.by_domain.setdefault(d, s)
            self.by_name.setdefault(_name_key(s["name"]), s)

    @classmethod
    def load(cls, path: Path = DELETIONS_PATH) -> "Catalog":
        if not Path(path).exists():
            return cls([])
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(doc.get("sites", []), {k: v for k, v in doc.items() if k != "sites"})

    def match_domain(self, value: str | None) -> dict | None:
        parts = host_of(value).split(".")
        for i in range(len(parts) - 1):
            hit = self.by_domain.get(".".join(parts[i:]))
            if hit:
                return hit
        return None

    def for_finding(self, f: dict) -> dict | None:
        """holehe/ignorant give a domain as source; username searches give a site name and a profile URL."""
        return (self.match_domain(f.get("url")) or self.match_domain(f.get("source"))
                or self.by_name.get(_name_key(f.get("source") or "")))


def site_key(f: dict, site: dict | None) -> str:
    if site:
        return site["id"]
    return host_of(f.get("url")) or host_of(f.get("source")) or _name_key(f.get("source") or f.get("title") or "")


# ------------------------------------------------------------------ legal requests
LAWS = {
    "pipeda": {
        "name": "PIPEDA (Canada)",
        "days": 30,
        "text": ("Under the Personal Information Protection and Electronic Documents Act (PIPEDA), I withdraw my "
                 "consent to your collection, use and disclosure of my personal information (Schedule 1, Principle "
                 "4.3.8). Personal information that is no longer needed for an identified purpose must be destroyed, "
                 "erased or made anonymous (Principle 4.5.3), so I ask that you delete my account and that information."),
    },
    "quebec": {
        "name": "Quebec private-sector privacy act (Law 25)",
        "days": 30,
        "text": ("Under the Act respecting the protection of personal information in the private sector (Quebec), as "
                 "amended by Law 25, I ask that you delete my personal information and stop disseminating it. The Act "
                 "requires a written response within 30 days of receiving this request."),
    },
    "gdpr": {
        "name": "GDPR (EU)",
        "days": 30,
        "text": ("Under Article 17 of the General Data Protection Regulation (GDPR), I request erasure of all personal "
                 "data you hold about me. Under Article 12(3) you must act on this request without undue delay and "
                 "within one month of receiving it."),
    },
    "ukgdpr": {
        "name": "UK GDPR",
        "days": 30,
        "text": ("Under Article 17 of the UK GDPR, I request erasure of all personal data you hold about me. You must "
                 "respond without undue delay and within one month of receiving this request."),
    },
    "ccpa": {
        "name": "CCPA (California)",
        "days": 45,
        "text": ("Under the California Consumer Privacy Act (Cal. Civ. Code § 1798.105), I request that you delete the "
                 "personal information you have collected about me and direct your service providers and contractors "
                 "to do the same. You must respond within 45 days (§ 1798.130)."),
    },
}

_CA = ("canada", "ontario", "quebec", "québec", "british columbia", "alberta", "manitoba", "saskatchewan",
       "nova scotia", "new brunswick", "newfoundland", "prince edward island", "yukon", "northwest territories",
       "nunavut", "ottawa", "toronto", "montreal", "montréal", "vancouver", "calgary", "edmonton", "winnipeg", "halifax")
_CA_ABBR = {"on", "qc", "bc", "ab", "mb", "sk", "ns", "nb", "nl", "pe", "pei", "yt", "nt", "nu"}
_EU = ("austria", "belgium", "bulgaria", "croatia", "cyprus", "czech", "denmark", "estonia", "finland", "france",
       "germany", "greece", "hungary", "ireland", "italy", "latvia", "lithuania", "luxembourg", "malta", "netherlands",
       "poland", "portugal", "romania", "slovakia", "slovenia", "spain", "sweden", "iceland", "norway", "liechtenstein")
_UK = ("united kingdom", "england", "scotland", "wales", "northern ireland", "london")


def laws_for(location: str | None) -> list[str]:
    loc = (location or "").lower()
    tokens = set(re.findall(r"[a-zé]+", loc))
    abbr = set(re.findall(r",\s*([a-z]{2,3})\b", loc)) & _CA_ABBR   # "Halifax, NS" but not "Stratford-on-Avon"
    out = []
    if any(w in loc for w in _CA) or abbr:
        out.append("pipeda")
        if "quebec" in loc or "québec" in loc or "montreal" in loc or "montréal" in loc or "qc" in abbr:
            out.append("quebec")
    if any(w in loc for w in _UK) or "uk" in tokens:
        out.append("ukgdpr")
    if any(w in loc for w in _EU) or "eu" in tokens:
        out.append("gdpr")
    if "california" in loc:
        out.append("ccpa")
    return out


def response_days(laws: list[str]) -> int:
    return min((LAWS[k]["days"] for k in laws if k in LAWS), default=30)


def draft(site: dict | None, identity: dict, deletion: dict, finding: dict | None, laws: list[str] | None = None,
          kind: str = "auto") -> dict:
    """kind: 'account' (the site's own deletion email), 'legal' (privacy-law request) or 'auto'."""
    full = next((n for n in identity.get("names") or [] if len(n.split()) >= 2), identity["name"])
    laws = [k for k in (laws if laws is not None else laws_for(identity.get("location"))) if k in LAWS]
    site_name = site["name"] if site else (finding or {}).get("source") or deletion["site_key"]
    ident = deletion.get("identifier") or ""
    account_url = (finding or {}).get("url")
    if kind == "auto":
        kind = "account" if site and site.get("email") and site.get("difficulty") != "limited" else "legal"

    if kind == "account" and site and site.get("email"):
        subject = site.get("email_subject") or "Account Deletion Request"
        body = site.get("email_body") or "Please delete my account. My account is registered under XXXXXX."
        body = body.replace("XXXXXX", ident or "[your username or email]")
        if not body.rstrip().endswith(full):
            body = f"Hello,\n\n{body}\n\nPlease confirm once it's done.\n\nRegards,\n{full}"
        return {"kind": "account", "to": site["email"], "subject": subject, "body": body, "laws": [],
                "deadline_days": 30, "privacy_search": None}

    law_lines = [LAWS[k]["text"] for k in laws] or [
        "I am asking you to delete my account and all personal information associated with it, as applicable "
        "privacy law allows."]
    lines = [f"To the {site_name} privacy team,", "",
             f"I am requesting the deletion of my {site_name} account and all personal information associated with it.", ""]
    lines += [f"Account: {ident}" if ident else "Account: [the email, phone or username it's registered under]"]
    if account_url and "://" in account_url and host_of(account_url) and account_url.rstrip("/").count("/") > 2:
        lines.append(f"Profile: {account_url}")
    lines += [f"Name: {full}", ""]
    for t in law_lines:
        lines += [t, ""]
    lines += [
        "Please also delete the data from backups and from service providers you shared it with, stop any sale or "
        "sharing of it, and confirm in writing once this is done. The account identifier above is enough to locate "
        "my records; if you need to verify my identity, please ask only for what's needed to show I control this "
        "account.",
        "",
        "Regards,",
        full,
    ]
    to = (site or {}).get("privacy_email") or (site or {}).get("email")
    domain = ((site or {}).get("domains") or [host_of(account_url) or deletion["site_key"]])[0]
    return {
        "kind": "legal", "to": to, "subject": f"Personal information deletion request — {site_name} account",
        "body": "\n".join(lines), "laws": [{"id": k, "name": LAWS[k]["name"]} for k in laws],
        "deadline_days": response_days(laws),
        "privacy_search": None if to else f"https://search.brave.com/search?q={quote_plus(f'{domain} privacy policy contact')}",
    }
