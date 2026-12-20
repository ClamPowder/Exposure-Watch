"""Your Name Online — search-engine sweep for your name, plus targeted site: queries against the broker catalogue."""
from __future__ import annotations

from urllib.parse import urlparse

import httpx

from .base import Finding, ScanResult, Scanner, check_cancel, polite_sleep

BRAVE = "https://api.search.brave.com/res/v1/web/search"


def search_names(identity: dict) -> list[str]:
    """Full names to search: the explicit list, else the identity's name if it is a full name."""
    names = [n.strip() for n in identity.get("names") or [] if len(n.strip().split()) >= 2]
    if not names and len(identity["name"].strip().split()) >= 2:
        names = [identity["name"].strip()]
    seen, out = set(), []
    for n in names:
        if n.lower() not in seen:
            seen.add(n.lower())
            out.append(n)
    return out


def host_of(url: str) -> str:
    h = (urlparse(url).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


class NameOnline(Scanner):
    id = "name_online"
    name = "Your Name Online"
    description = "Searches the web and people-search sites for your name and what's attached to it."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        if not self.s.brave_api_key:
            res.status, res.message = "skipped", "Needs BRAVE_API_KEY (Brave Search API has a free tier)."
            return res
        names = search_names(identity)
        if not names:
            res.status, res.message = "skipped", (f"No full name to search. The identity is labelled “{identity['name']}” — add your "
                                                  "first and last name under Full names to search on the Identities page.")
            return res
        if identity.get("_only"):
            res.status, res.message = "skipped", "Not identifier-specific."
            return res
        city = (identity.get("location") or "").split(",")[0].strip()
        domain_to_broker = {}
        for b in self.brokers:
            for d in [b["domain"], *b.get("alt_domains", [])]:
                domain_to_broker[d.lower()] = b

        res.sources_run.append("brave")
        searches = 0
        with self.client() as c:
            for name in names:
                last = name.split()[-1].lower()
                # 1. General mentions
                check_cancel()
                q = f'"{name}"' + (f' "{city}"' if city else "")
                for item in self._search(c, q, res, count=20):
                    self._classify(item, name, last, domain_to_broker, res, general=True)
                searches += 1
                # 2. Broker-targeted queries (1 req/s on the free tier)
                for b in self.brokers:
                    if not b.get("searchable", True):
                        continue
                    polite_sleep(1.1)
                    for item in self._search(c, f'"{name}" site:{b["domain"]}', res, count=5):
                        self._classify(item, name, last, domain_to_broker, res, general=False)
                    searches += 1
        res.note(f"Searched {', '.join(names)} ({searches} Brave searches).")
        # de-duplicate brokers: keep one finding per broker (first listing URL), list the rest in details
        res.findings = _collapse_brokers(res.findings)
        return res

    def _search(self, c: httpx.Client, q: str, res: ScanResult, count: int) -> list[dict]:
        try:
            r = c.get(BRAVE, params={"q": q, "count": count},
                      headers={"X-Subscription-Token": self.s.brave_api_key, "Accept": "application/json"})
            if r.status_code == 429:
                res.note("Brave rate limit hit; some broker checks skipped.", partial=True)
                return []
            r.raise_for_status()
            return (r.json().get("web") or {}).get("results") or []
        except (httpx.HTTPError, ValueError) as e:
            res.note(f"Brave search failed: {e}.", partial=True)
            return []

    def _classify(self, item: dict, name: str, last: str, brokers: dict, res: ScanResult, general: bool):
        url = item.get("url") or ""
        text = f"{item.get('title', '')} {item.get('description', '')}".lower()
        if last not in text:
            return  # result doesn't actually mention the person
        host = host_of(url)
        broker = brokers.get(host) or next((b for d, b in brokers.items() if host.endswith("." + d)), None)
        if broker:
            res.findings.append(Finding(
                kind="broker", group_key="broker", severity="medium",
                title=f"Listed on {broker['name']}", value=name, source=broker["name"], url=url,
                details={"broker_id": broker["id"], "parent": broker.get("parent"),
                         "snippet": (item.get("description") or "")[:300]},
            ))
        elif general:
            res.findings.append(Finding(
                kind="mention", group_key="mention", severity="info",
                title=item.get("title") or host, value=name, source=host, url=url,
                details={"snippet": (item.get("description") or "")[:300]},
            ))


def _collapse_brokers(findings: list[Finding]) -> list[Finding]:
    out, by_broker = [], {}
    for f in findings:
        if f.kind != "broker":
            if not any(o.kind == f.kind and o.url == f.url for o in out):
                out.append(f)
            continue
        bid = f.details["broker_id"]
        if bid in by_broker:
            urls = by_broker[bid].details.setdefault("other_urls", [])
            if f.url != by_broker[bid].url and f.url not in urls:
                urls.append(f.url)
        else:
            by_broker[bid] = f
            out.append(f)
    return out
