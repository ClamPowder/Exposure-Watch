"""Email Address Check — reverse lookup of breach records (passwords, usernames, IPs, DOB) for your emails
usernames and phone numbers. Any combination of three providers can be used; results are merged:

  * DeHashed        (DEHASHED_API_KEY)        plaintext passwords, hashes, usernames, IPs, DOB, addresses
  * LeakCheck Pro   (LEAKCHECK_API_KEY)       plaintext passwords + personal fields, breach dates
  * BreachDirectory (BREACHDIRECTORY_API_KEY) partial passwords + SHA-1, via RapidAPI

Every recovered password is checked against Pwned Passwords (k-anonymity) to flag ones 'in circulation'.
"""
from __future__ import annotations

import hashlib
from urllib.parse import quote

import httpx

from .base import (Finding, ScanResult, Scanner, as_list, check_cancel, mask_date, mask_password, mask_phone,
                   mask_username, polite_sleep, pwned_password_count, pwned_sha1_count, safe_arg, year_of)
from .phone import normalize_phone

DEHASHED = "https://api.dehashed.com/v2/search"
LEAKCHECK = "https://leakcheck.io/api/v2/query"
BREACHDIR = "https://breachdirectory.p.rapidapi.com/"
BREACHDIR_HOST = "breachdirectory.p.rapidapi.com"


def blank_record(source: str, via: str, year: int | None = None) -> dict:
    return {"source": source or "Unknown", "via": via, "year": year, "passwords": [], "partials": [], "hashes": [],
            "usernames": [], "emails": [], "ips": [], "dobs": [], "addresses": [], "phones": [], "names": []}


class EmailLookup(Scanner):
    id = "email_lookup"
    name = "Email Address Check"
    description = ("A reverse lookup on your emails, usernames and phone numbers: leaked passwords, usernames, IPs "
                   "and personal details.")

    def providers(self) -> list[tuple[str, callable]]:
        out = []
        if self.s.dehashed_api_key:
            out.append(("DeHashed", self._dehashed))
        if self.s.leakcheck_api_key:
            out.append(("LeakCheck", self._leakcheck))
        if self.s.breachdirectory_api_key:
            out.append(("BreachDirectory", self._breachdirectory))
        return out

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        providers = self.providers()
        if not providers:
            res.status, res.message = "skipped", ("Needs a key for DeHashed, LeakCheck Pro or BreachDirectory "
                                                  "(DEHASHED_API_KEY / LEAKCHECK_API_KEY / BREACHDIRECTORY_API_KEY). "
                                                  "Breach Check and Darkweb Scan still run.")
            return res
        only = {x.lower() for x in identity.get("_only", [])}
        emails = [e for e in identity["emails"] if not only or e.lower() in only]
        users = [u for u in identity["usernames"] if not only or u.lower() in only]
        phones = [p for p in identity.get("phones", []) if not only or p.lower() in only]
        res.subset = bool(only)
        self._known = {x.lower() for x in identity["emails"] + identity["usernames"]}
        targets = [("email", e) for e in emails] + [("username", u) for u in users]
        for p in phones:
            if normalize_phone(p):
                targets.append(("phone", p))
            else:
                res.note(f"Skipped {p}: not a readable phone number (use +<country code> format).", partial=True)
        if not targets:
            res.status, res.message = "skipped", "No emails, usernames or phone numbers on this identity."
            return res
        seen: set[tuple] = set()
        self._notes: dict[str, str] = {}
        with self.client() as c:
            for pname, fetch in providers:
                res.sources_run.append(pname.lower())
                for kind, value in targets:
                    check_cancel()
                    if kind == "phone" and pname == "BreachDirectory":
                        continue   # BreachDirectory only searches emails and usernames
                    for rec in fetch(c, kind, value, res):
                        self._record(c, rec, res, seen, value)
        if res.balance is not None:
            res.note(f"{res.balance} DeHashed credits left.")
        for note in self._notes.values():
            res.note(note)
        return res

    # ---------------------------------------------------------------- providers → normalised records
    def _dehashed(self, c: httpx.Client, kind: str, value: str, res: ScanResult) -> list[dict]:
        if kind == "phone":
            value = normalize_phone(value)["national"]   # DeHashed stores numbers without the country code
        try:
            r = c.post(DEHASHED, json={"query": f'{kind}:"{value}"', "page": 1, "size": 1000, "de_dupe": True},
                       headers={"Dehashed-Api-Key": self.s.dehashed_api_key, "Content-Type": "application/json"})
        except httpx.HTTPError as e:
            res.note(f"DeHashed unreachable: {e}.", partial=True)
            return []
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code != 200:
            hint = {401: "account needs a search subscription (credits alone aren't enough)",
                    403: "out of search credits", 429: "rate limited", 400: "API key rejected — refresh it in DeHashed"}
            res.note(f"DeHashed {r.status_code}: {data.get('error') or hint.get(r.status_code, r.reason_phrase)}"
                     f"{' — ' + hint[r.status_code] if r.status_code in hint and data.get('error') else ''}.", partial=True)
            return []
        if "balance" in data:
            res.balance = data["balance"]
        out = []
        for e in data.get("entries") or []:
            rec = blank_record(e.get("database_name"), "DeHashed")
            rec["passwords"] = as_list(e.get("password"))
            rec["hashes"] = as_list(e.get("hashed_password"))
            rec["ips"] = as_list(e.get("ip_address"))
            rec["dobs"] = as_list(e.get("dob"))
            rec["addresses"] = as_list(e.get("address"))
            rec["phones"] = as_list(e.get("phone"))
            for u in as_list(e.get("username")):
                (rec["emails"] if "@" in str(u) else rec["usernames"]).append(u)
            rec["emails"] += as_list(e.get("email"))
            out.append(rec)
        return out

    def _leakcheck(self, c: httpx.Client, kind: str, value: str, res: ScanResult) -> list[dict]:
        polite_sleep(0.4)   # Pro API: 3 requests/second
        if kind == "phone":
            value = normalize_phone(value)["e164"]
        try:
            r = c.get(f"{LEAKCHECK}/{quote(value, safe='@')}", params={"type": kind, "limit": 1000},
                      headers={"X-API-Key": self.s.leakcheck_api_key, "Accept": "application/json"})
        except httpx.HTTPError as e:
            res.note(f"LeakCheck unreachable: {e}.", partial=True)
            return []
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code != 200 or data.get("success") is False:
            err = str(data.get("error") or r.reason_phrase)
            if "not found" in err.lower():
                return []
            hint = {401: "API key rejected", 403: "your plan doesn't include API access (needs Pro)",
                    429: "rate limited or out of daily queries"}.get(r.status_code, "")
            res.note(f"LeakCheck {r.status_code}: {err}{' — ' + hint if hint else ''}.", partial=True)
            return []
        if data.get("quota") is not None:
            self._notes["leakcheck"] = f"{data['quota']} LeakCheck queries left."
        out = []
        for row in data.get("result") or []:
            src = row.get("source") or {}
            rec = blank_record(src.get("name") if isinstance(src, dict) else str(src), "LeakCheck",
                               year_of((src.get("breach_date") or src.get("collected")) if isinstance(src, dict) else None))
            rec["passwords"] = as_list(row.get("password"))
            rec["usernames"] = as_list(row.get("username"))
            rec["emails"] = as_list(row.get("email"))
            rec["dobs"] = as_list(row.get("dob"))
            rec["phones"] = as_list(row.get("phone"))
            rec["addresses"] = [a for a in (row.get("address"), row.get("zip")) if a][:1]
            rec["ips"] = as_list(row.get("ip"))
            name = " ".join(x for x in (row.get("first_name"), row.get("last_name")) if x)
            rec["names"] = [name] if name else []
            out.append(rec)
        return out

    def _breachdirectory(self, c: httpx.Client, kind: str, value: str, res: ScanResult) -> list[dict]:
        polite_sleep(1.1)   # 1 request/second on the cheaper plans
        try:
            r = c.get(BREACHDIR, params={"func": "auto", "term": value},
                      headers={"X-RapidAPI-Key": self.s.breachdirectory_api_key, "X-RapidAPI-Host": BREACHDIR_HOST})
        except httpx.HTTPError as e:
            res.note(f"BreachDirectory unreachable: {e}.", partial=True)
            return []
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code != 200 or data.get("success") is False:
            msg = data.get("message") or data.get("error") or r.reason_phrase
            hint = {401: "RapidAPI key rejected", 403: "not subscribed to BreachDirectory on RapidAPI",
                    429: "monthly request quota used up"}.get(r.status_code, "")
            if data.get("success") is False and r.status_code == 200 and not data.get("result"):
                return []   # 'not found'
            res.note(f"BreachDirectory {r.status_code}: {msg}{' — ' + hint if hint else ''}.", partial=True)
            return []
        out = []
        for e in data.get("result") or []:
            sources = e.get("sources")
            names = sources if isinstance(sources, list) else [sources or "Unknown"]
            for src in names:
                rec = blank_record(str(src), "BreachDirectory")
                if e.get("password") or e.get("sha1"):
                    rec["partials"].append({"masked": e.get("password"), "sha1": e.get("sha1")})
                out.append(rec)
        return out

    # ---------------------------------------------------------------- records → findings
    def _record(self, c: httpx.Client, rec: dict, res: ScanResult, seen: set, ident_value: str):
        source, via = rec["source"], rec["via"]

        def add(kind, group, value, sev, mask, title, extra=None, **kw):
            key = (kind, str(value).lower(), source.lower())
            if not value or key in seen:
                return
            seen.add(key)
            res.findings.append(Finding(kind=kind, group_key=group, value=str(value), severity=sev, mask=mask,
                                        title=title, source=source, source_year=rec.get("year"), identifier=ident_value,
                                        details={"via": via, "found_via": ident_value, **(extra or {})}, **kw))

        for pw in rec["passwords"]:
            n = pwned_password_count(pw, c)
            add("password", "password", pw, "critical" if n else "high", mask_password(pw), "Password",
                extra={"pwned_count": n}, in_circulation=bool(n), secret=True)
        for p in rec["partials"]:
            n = pwned_sha1_count(p["sha1"], c) if p.get("sha1") else None
            shown = p.get("masked") or (p["sha1"][:10] + "…" if p.get("sha1") else None)
            add("password", "password", shown, "critical" if n else "high", None, "Password (partial)",
                extra={"pwned_count": n, "sha1": p.get("sha1"), "note": "Provider only returns the first characters."},
                in_circulation=bool(n), secret=True)
        for h in rec["hashes"]:
            add("password_hash", "password", h, "medium", {"head": 6}, "Password hash", secret=True)
        for u in rec["usernames"]:
            add("username", "identity_data", u, "low", mask_username(str(u)), "Username")
        for ip in rec["ips"]:
            add("ip", "identity_data", ip, "low", None, "IP address")
        for d in rec["dobs"]:
            add("dob", "identity_data", d, "medium", mask_date(str(d)), "Date of birth")
        for a in rec["addresses"]:
            add("address", "identity_data", a, "medium", {"head": 6}, "Address")
        for p in rec["phones"]:
            add("phone", "identity_data", p, "medium", mask_phone(str(p)), "Phone number")
        for nm in rec["names"]:
            add("name", "identity_data", nm, "low", None, "Name")
        self._pivot(rec, ident_value, res)

    def _pivot(self, rec: dict, found_with: str, res: ScanResult):
        """Emails/usernames in the same record as a known identifier are likely the same person's other accounts."""
        cands = [("email", v) for v in rec["emails"]] + [("email" if "@" in str(u) else "username", u) for u in rec["usernames"]]
        for kind, v in cands:
            v = str(v).strip()
            if len(v) < 3 or v.lower() in self._known or len(v) > 120 or not safe_arg(v) or any(ch.isspace() for ch in v):
                continue
            res.suggestions.append({"kind": kind, "value": v, "source": rec["source"], "seen_with": found_with})
