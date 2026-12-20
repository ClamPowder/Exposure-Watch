"""Home Wi-Fi Location — is your Wi-Fi network mapped on WiGLE (a public wardriving database)?

A distinctive network name (SSID), or your router's MAC address (BSSID), searched on WiGLE can return the
GPS location — often the street address — of your home. Free WiGLE accounts get API access with small daily limits.
"""
from __future__ import annotations

import base64
import re

import httpx

from .base import Finding, ScanResult, Scanner, check_cancel, polite_sleep

WIGLE = "https://api.wigle.net/api/v2/network/search"
MAC = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)
MAX_PER_SSID = 25


def parse_ssid_line(line: str) -> tuple[str | None, str | None]:
    """'MyWifi | AA:BB:CC:DD:EE:FF' -> ('MyWifi', 'aa:bb:cc:dd:ee:ff'); a bare MAC -> (None, mac)."""
    parts = [p.strip() for p in line.split("|")]
    ssid, mac = None, None
    for p in parts:
        if MAC.match(p):
            mac = p.lower().replace("-", ":")
        elif p:
            ssid = p
    return ssid, mac


def wigle_auth(key: str) -> str:
    """Accepts WiGLE's 'Encoded for use' token, or 'API name:API token'."""
    key = key.strip()
    if ":" in key:
        key = base64.b64encode(key.encode()).decode()
    return f"Basic {key}"


def place_of(r: dict) -> str:
    street = " ".join(str(x) for x in (r.get("housenumber"), r.get("road")) if x)
    parts = [street] + [str(r[k]) for k in ("city", "region", "postalcode") if r.get(k)]
    out = ", ".join(p for p in parts if p)
    if not out and r.get("trilat") is not None:
        out = f"{float(r['trilat']):.4f}, {float(r['trilong']):.4f}"
    return out


def near_home(r: dict, location: str | None) -> bool:
    if not location:
        return False
    loc = location.lower()
    return any(str(r.get(k) or "").lower() in loc for k in ("city", "postalcode") if r.get(k))


class WifiLocation(Scanner):
    id = "wifi_location"
    name = "Home Wi-Fi Location"
    description = "Checks whether your home Wi-Fi network is mapped on WiGLE, which can reveal your street address."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        entries = [parse_ssid_line(x) for x in identity.get("ssids", [])]
        entries = [e for e in entries if e[0] or e[1]]
        if identity.get("_only"):
            res.status, res.message = "skipped", "Runs on full scans only."
            return res
        if not entries:
            res.status, res.message = "skipped", "Add your home Wi-Fi name (and optionally the router MAC) on the identity."
            return res
        if not self.s.wigle_api_key:
            res.status, res.message = "skipped", "Needs a free WiGLE account's API token (WIGLE_API_KEY)."
            return res
        res.sources_run.append("wigle")
        headers = {"Authorization": wigle_auth(self.s.wigle_api_key), "Accept": "application/json"}
        with self.client() as c:
            for ssid, mac in entries:
                check_cancel()
                if mac:
                    rows = self._search(c, headers, {"netid": mac}, res)
                    if rows is None:
                        break
                    for r in rows:
                        self._add(res, r, ssid or r.get("ssid"), "high", f"Your router is mapped on WiGLE", exact=True)
                    if not rows:
                        res.note(f"Router {mac} isn't on WiGLE.")
                if ssid:
                    rows = self._search(c, headers, {"ssid": ssid}, res)
                    if rows is None:
                        break
                    total = getattr(self, "_total", len(rows))
                    seen = {f.details.get("netid") for f in res.findings}
                    rows = [r for r in rows if r.get("netid") not in seen]
                    if total > 10:
                        local = [r for r in rows if near_home(r, identity.get("location"))]
                        res.note(f"“{ssid}” is a common name ({total} networks on WiGLE)"
                                 f"{f'; {len(local)} near your location are listed' if local else ''}.")
                        rows = local
                    for r in rows[:MAX_PER_SSID]:
                        sev = "high" if total <= 3 or near_home(r, identity.get("location")) else "medium"
                        self._add(res, r, ssid, sev, f"Wi-Fi “{ssid}” is mapped on WiGLE")
                    if total == 0:
                        res.note(f"“{ssid}” isn't on WiGLE.")
        return res

    def _search(self, c: httpx.Client, headers: dict, params: dict, res: ScanResult) -> list[dict] | None:
        polite_sleep(1.0)
        try:
            r = c.get(WIGLE, params={**params, "resultsPerPage": 100}, headers=headers)
        except httpx.HTTPError as e:
            res.note(f"WiGLE unreachable: {e}.", partial=True)
            return None
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code != 200 or data.get("success") is False:
            msg = data.get("message") or r.reason_phrase
            hint = {401: "API token rejected — use the 'Encoded for use' value from wigle.net/account",
                    429: "daily query limit reached; it resets tomorrow"}.get(r.status_code, "")
            if "too many" in str(msg).lower():
                hint = "daily query limit reached; it resets tomorrow"
            res.note(f"WiGLE {r.status_code}: {msg}{' — ' + hint if hint else ''}.", partial=True)
            return None
        self._total = int(data.get("totalResults") or 0)
        return data.get("results") or []

    def _add(self, res: ScanResult, r: dict, ssid: str | None, sev: str, title: str, exact: bool = False):
        enc = str(r.get("encryption") or "").lower()
        if enc in ("none", "wep"):
            title += f" ({'open network' if enc == 'none' else 'WEP encryption'})"
        lat, lon = r.get("trilat"), r.get("trilong")
        res.findings.append(Finding(
            kind="wifi_location", group_key="location", severity=sev, title=title, value=place_of(r),
            mask={"head": 6}, source="WiGLE", source_year=_year(r.get("lasttime") or r.get("lastupdt")),
            url=f"https://wigle.net/map?maplat={lat}&maplon={lon}&mapzoom=18" if lat is not None else "https://wigle.net",
            details={"ssid": ssid or r.get("ssid"), "netid": r.get("netid"), "encryption": r.get("encryption"),
                     "lat": round(float(lat), 5) if lat is not None else None,
                     "lon": round(float(lon), 5) if lon is not None else None,
                     "first_seen": r.get("firsttime"), "last_seen": r.get("lasttime") or r.get("lastupdt"),
                     "router_match": exact, "fp": str(r.get("netid") or place_of(r)).lower(), "via": "WiGLE"},
        ))


def _year(s) -> int | None:
    m = re.match(r"(\d{4})", str(s or ""))
    return int(m.group(1)) if m else None
