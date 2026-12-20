"""Internet Exposure (your home connection) and Domain Exposure (your domains) — via Shodan.

Host lookups are free on every Shodan plan (they don't use query credits). Without a Shodan key the free,
keyless InternetDB endpoint is used instead (ports, CPEs, tags and CVEs, no banners).
"""
from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver
import httpx

from .base import Finding, ScanResult, Scanner, check_cancel

SHODAN = "https://api.shodan.io"
INTERNETDB = "https://internetdb.shodan.io"

# Services that should almost never face the internet from a home connection.
RISKY = {
    21: "FTP", 23: "Telnet", 69: "TFTP", 111: "rpcbind", 135: "MS-RPC", 137: "NetBIOS", 139: "NetBIOS", 161: "SNMP",
    445: "SMB", 548: "AFP", 1433: "MSSQL", 1521: "Oracle DB", 1900: "UPnP/SSDP", 2049: "NFS", 2375: "Docker API",
    2376: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5901: "VNC", 5985: "WinRM",
    5986: "WinRM", 6379: "Redis", 7547: "TR-069 (router management)", 8291: "MikroTik Winbox", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
NOTABLE = {22: "SSH", 53: "DNS", 25: "SMTP", 8080: "HTTP alt", 8443: "HTTPS alt", 5000: "NAS/admin UI", 5001: "NAS/admin UI",
           32400: "Plex", 51820: "WireGuard", 1194: "OpenVPN", 500: "IPsec", 4500: "IPsec"}
WEB = {80, 443}
BAD_TAGS = {"compromised", "malware", "c2", "botnet", "scanner", "tor"}


def port_label(port: int) -> str:
    return RISKY.get(port) or NOTABLE.get(port) or ("HTTP" if port == 80 else "HTTPS" if port == 443 else f"port {port}")


def cvss_severity(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "high"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


class HostLookup:
    """Shared host analysis for both checks."""

    def __init__(self, scanner: Scanner):
        self.sc = scanner

    def lookup(self, c: httpx.Client, ip: str, res: ScanResult) -> dict | None:
        """Normalised view of what Shodan knows: {ports: {port: banner-ish}, vulns: {cve: cvss}, tags, hostnames, org, last}."""
        key = self.sc.s.shodan_api_key
        try:
            if key:
                r = c.get(f"{SHODAN}/shodan/host/{ip}", params={"key": key})
                if r.status_code == 404:
                    return None
                if r.status_code in (401, 403):
                    res.note("Shodan rejected the API key.", partial=True)
                    return self._internetdb(c, ip, res)
                r.raise_for_status()
                d = r.json()
                ports, vulns = {}, {}
                for b in d.get("data") or []:
                    p = int(b.get("port", 0))
                    ports[p] = {"transport": b.get("transport", "tcp"), "product": b.get("product"), "version": b.get("version"),
                                "title": (b.get("http") or {}).get("title"), "module": (b.get("_shodan") or {}).get("module"),
                                "seen": b.get("timestamp")}
                    for cve, v in (b.get("vulns") or {}).items():
                        vulns[cve] = {"cvss": (v or {}).get("cvss"), "verified": (v or {}).get("verified"), "port": p,
                                      "summary": ((v or {}).get("summary") or "")[:300]}
                for p in d.get("ports") or []:
                    ports.setdefault(int(p), {"transport": "tcp"})
                for cve in d.get("vulns") or []:
                    vulns.setdefault(cve, {})
                return {"ports": ports, "vulns": vulns, "tags": d.get("tags") or [], "hostnames": d.get("hostnames") or [],
                        "org": d.get("org"), "isp": d.get("isp"), "last": d.get("last_update"), "via": "Shodan"}
            return self._internetdb(c, ip, res)
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"Shodan lookup failed for {ip}: {e}.", partial=True)
            return None

    def _internetdb(self, c: httpx.Client, ip: str, res: ScanResult) -> dict | None:
        try:
            r = c.get(f"{INTERNETDB}/{ip}")
            if r.status_code == 404:
                return None
            r.raise_for_status()
            d = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"InternetDB lookup failed for {ip}: {e}.", partial=True)
            return None
        return {"ports": {int(p): {"transport": "tcp"} for p in d.get("ports") or []},
                "vulns": {v: {} for v in d.get("vulns") or []}, "tags": d.get("tags") or [],
                "hostnames": d.get("hostnames") or [], "cpes": d.get("cpes") or [], "via": "InternetDB"}

    def findings(self, info: dict, ip: str, scope: str, label: str, web_ok: bool, identifier: str | None) -> list[Finding]:
        """scope keys the fingerprint: 'home' stays stable when your ISP rotates your IP."""
        out = []
        for port, b in sorted(info["ports"].items()):
            if port in RISKY:
                sev = "high"
            elif port in WEB and web_ok:
                sev = "info"
            elif port in NOTABLE or port in WEB:
                sev = "medium" if scope == "home" else "low"
            else:
                sev = "medium"
            product = " ".join(x for x in (b.get("product"), b.get("version")) if x)
            out.append(Finding(
                kind="open_port", group_key="infra", severity=sev,
                title=f"{label}: {port_label(port)} open ({port}/{b.get('transport', 'tcp')})",
                value=f"{ip}:{port}", source=info["via"], identifier=identifier,
                url=f"https://www.shodan.io/host/{ip}" if info["via"] == "Shodan" else None,
                details={"scope": scope, "ip": ip, "port": port, "service": port_label(port), "product": product or None,
                         "title": b.get("title"), "last_seen": b.get("seen") or info.get("last"),
                         "org": info.get("org") or info.get("isp"), "hostnames": info.get("hostnames"), "fp": f"{scope}:{port}"},
            ))
        for cve, v in sorted(info["vulns"].items()):
            out.append(Finding(
                kind="vuln", group_key="infra", severity=cvss_severity(v.get("cvss")),
                title=f"{label}: {cve}" + (f" (CVSS {v['cvss']})" if v.get("cvss") else ""),
                value=f"{ip} {cve}", source=info["via"], identifier=identifier,
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                details={"scope": scope, "ip": ip, "cve": cve, **v, "fp": f"{scope}:{cve}",
                         "note": None if v.get("verified") else "Inferred from the software version; confirm before acting."},
            ))
        bad = BAD_TAGS & {t.lower() for t in info.get("tags", [])}
        if bad:
            out.append(Finding(kind="ip_reputation", group_key="infra", severity="critical",
                               title=f"{label}: Shodan tags this IP as {', '.join(sorted(bad))}",
                               value=ip, source=info["via"], identifier=identifier,
                               details={"scope": scope, "ip": ip, "tags": info["tags"], "fp": f"{scope}:tags"}))
        return out


def detect_public_ips(c: httpx.Client, res: ScanResult) -> list[str]:
    ips = []
    for url in ("https://api.ipify.org?format=json", "https://api6.ipify.org?format=json"):
        try:
            ip = c.get(url, timeout=8).json().get("ip")
            if ip and ip not in ips:
                ipaddress.ip_address(ip)
                ips.append(ip)
        except (httpx.HTTPError, ValueError):
            continue  # no IPv6 is normal
    return ips


class InternetExposure(Scanner):
    id = "internet_exposure"
    name = "Internet Exposure"
    description = "What the internet can see on your home connection: open ports, services and known CVEs (Shodan)."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        if identity.get("_only"):
            res.status, res.message = "skipped", "Not identifier-specific."
            return res
        hl = HostLookup(self)
        with self.client() as c:
            ips = list(self.s.home_ips or []) or (detect_public_ips(c, res) if self.s.detect_public_ip else [])
            if not ips:
                res.status, res.message = "error", "Couldn't determine your public IP (set home_ips in config.yaml)."
                return res
            res.sources_run.append("shodan" if self.s.shodan_api_key else "internetdb")
            seen_any = False
            for ip in ips:
                check_cancel()
                info = hl.lookup(c, ip, res)
                if info is None:
                    continue
                seen_any = True
                fam = "IPv6" if ":" in ip else "IPv4"
                res.findings += hl.findings(info, ip, "home", f"Home {fam}", web_ok=False, identifier=None)
            if not seen_any and res.status == "ok":
                # A new/rotated IP often isn't indexed yet: don't treat "no data" as "everything closed".
                res.status = "partial"
            res.note(f"Checked {', '.join(ips)} via {'Shodan' if self.s.shodan_api_key else 'InternetDB (no key)'}"
                     + ("" if seen_any else " — no record yet; Shodan may not have scanned this IP") + ".")
        return res


class DomainExposure(Scanner):
    id = "domain_exposure"
    name = "Domain Exposure"
    description = "Subdomains of your domains (Shodan DNS + certificate transparency), what they point at, and what's open there."

    MAX_SUBDOMAINS = 60
    MAX_HOSTS = 20

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        domains = identity.get("domains") or []
        if identity.get("_only") or not domains:
            res.status, res.message = "skipped", "No domains on this identity." if not domains else "Not identifier-specific."
            return res
        hl = HostLookup(self)
        with self.client() as c:
            home = set(self.s.home_ips or []) or set(detect_public_ips(c, res))
            hosts: dict[str, set[str]] = {}
            for d in domains:
                check_cancel()
                d = d.lower().strip().strip(".")
                subs = {d} | self._shodan_subdomains(c, d, res) | self._crtsh(c, d, res)
                for fqdn in sorted(subs)[: self.MAX_SUBDOMAINS]:
                    check_cancel()
                    ips = resolve(fqdn)
                    points_home = bool(home & set(ips))
                    if fqdn != d or points_home:
                        res.findings.append(Finding(
                            kind="subdomain", group_key="infra", severity="high" if points_home else "info",
                            title=(f"{fqdn} points at your home IP" if points_home else f"Subdomain {fqdn}"),
                            value=fqdn, source=d, identifier=None,
                            details={"domain": d, "resolves_to": ips, "points_home": points_home},
                        ))
                    for ip in ips:
                        if ip not in home:
                            hosts.setdefault(ip, set()).add(fqdn)
            res.sources_run.append("dns")
            for ip, names in list(hosts.items())[: self.MAX_HOSTS]:
                check_cancel()
                info = hl.lookup(c, ip, res)
                if info:
                    label = sorted(names)[0]
                    res.findings += hl.findings(info, ip, f"host:{label}", label, web_ok=True, identifier=None)
        return res

    def _shodan_subdomains(self, c: httpx.Client, domain: str, res: ScanResult) -> set[str]:
        if not self.s.shodan_api_key:
            return set()
        try:
            r = c.get(f"{SHODAN}/dns/domain/{domain}", params={"key": self.s.shodan_api_key})  # 1 query credit
            if r.status_code == 404:
                return set()
            r.raise_for_status()
            subs = r.json().get("subdomains") or []
            res.sources_run.append("shodan_dns")
            return {f"{s}.{domain}".lower() for s in subs if s and "*" not in s}
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"Shodan DNS failed for {domain}: {e}.", partial=True)
            return set()

    def _crtsh(self, c: httpx.Client, domain: str, res: ScanResult) -> set[str]:
        try:
            r = c.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=45)
            r.raise_for_status()
            rows = r.json()
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"crt.sh unavailable ({type(e).__name__}); certificate subdomains skipped this run.", partial=True)
            return set()
        res.sources_run.append("crt.sh")
        out = set()
        for row in rows:
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain) and " " not in n:
                    out.add(n)
        return out


def resolve(name: str) -> list[str]:
    out = []
    for rtype in ("A", "AAAA"):
        try:
            out += [a.to_text() for a in dns.resolver.resolve(name, rtype, lifetime=6)]
        except (dns.exception.DNSException, OSError):
            pass
    return out
