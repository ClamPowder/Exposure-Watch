"""Phone Number Check — which services your phone number is registered with (ignorant, run locally).

Breach records for your phone numbers (DeHashed / LeakCheck Pro) are searched by Email Address Check,
which shares those providers' credits and weekly schedule.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from .accounts import parse_holehe
from .base import CANCEL, Cancelled, Finding, ScanResult, Scanner, mask_phone, tool_cmd

try:
    import phonenumbers
except ImportError:  # optional; NANP numbers still work without it
    phonenumbers = None


def normalize_phone(raw: str, default_region: str = "CA") -> dict | None:
    """'+1 (613) 555-0100' -> {'cc': '1', 'national': '6135550100', 'e164': '16135550100'}. None if unusable."""
    raw = (raw or "").strip()
    if not raw:
        return None
    if phonenumbers is not None:
        try:
            n = phonenumbers.parse(raw, None if raw.startswith("+") else default_region)
            if phonenumbers.is_possible_number(n):
                nat = str(n.national_number)
                return {"cc": str(n.country_code), "national": nat, "e164": f"{n.country_code}{nat}"}
        except phonenumbers.NumberParseException:
            pass
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("+") and not digits.startswith("1"):
        return None   # non-NANP needs the phonenumbers package to split the country code
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return None
    return {"cc": "1", "national": digits, "e164": "1" + digits}


def phone_key(raw: str) -> str:
    """Comparable form for matching an identifier against values: E.164 digits, else all digits."""
    p = normalize_phone(raw)
    return p["e164"] if p else re.sub(r"\D", "", raw or "")


class PhoneCheck(Scanner):
    id = "phone_check"
    name = "Phone Number Check"
    description = ("Finds services your phone number is registered with (ignorant). Breach records for the number "
                   "are searched by Email Address Check.")

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        only = {x.lower() for x in identity.get("_only", [])}
        phones = [p for p in identity.get("phones", []) if not only or p.lower() in only]
        res.subset = bool(only)
        if not phones:
            res.status, res.message = "skipped", ("No phone numbers on this identity." if not only
                                                  else "No phone numbers in this run.")
            return res
        cmd = tool_cmd("ignorant")
        if not cmd:
            res.status, res.message = "skipped", ("ignorant isn't installed (pip install ignorant). Phone numbers are "
                                                  "still searched in breach data by Email Address Check.")
            return res
        res.sources_run.append("ignorant")
        for raw in phones:
            p = normalize_phone(raw)
            if not p:
                res.note(f"Couldn't read {raw} as a phone number — use +<country code> format.", partial=True)
                continue
            try:
                proc = subprocess.Popen(cmd + [p["cc"], p["national"], "--only-used", "--no-color", "--no-clear"],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            except OSError as e:
                res.note(f"ignorant failed: {e}.", partial=True)
                continue
            waited = 0.0
            while proc.poll() is None:
                if CANCEL.wait(0.5):
                    proc.kill()
                    raise Cancelled()
                waited += 0.5
                if waited > 300:
                    proc.kill()
                    res.note("ignorant timed out.", partial=True)
                    break
            out = proc.stdout.read() if proc.stdout else ""
            if "[x]" in out:
                res.note("Some sites rate-limited the phone check; try again later.", partial=True)
            for site in parse_holehe(out):
                res.findings.append(Finding(
                    kind="account", group_key="account", severity="low", title=f"Phone registered on {site}",
                    value=raw, mask=mask_phone(raw), source=site, url=f"https://{site}", identifier=raw,
                    details={"via": "ignorant", "fp": f"{p['e164']}@{site}"},
                ))
        return res
