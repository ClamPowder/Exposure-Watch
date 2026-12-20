"""Configuration: config.yaml + environment variables (env wins for secrets)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent

# Read .env automatically (no --env-file needed). Real environment variables still win.
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env", override=False)
except ImportError:
    pass
DATA_DIR = Path(os.environ.get("EW_DATA_DIR", BASE_DIR / "data"))
CONFIG_PATH = Path(os.environ.get("EW_CONFIG", BASE_DIR / "config.yaml"))
BROKERS_PATH = Path(os.environ.get("EW_BROKERS", BASE_DIR / "brokers.yaml"))
DELETIONS_PATH = Path(os.environ.get("EW_DELETIONS", BASE_DIR / "deletions.json"))   # Account Deletions dataset build
CA_BROKERS_PATH = Path(os.environ.get("EW_CA_BROKERS", BASE_DIR / "ca-brokers.json"))  # ca-broker-optouts dataset build


@dataclass
class Settings:
    db_path: Path = DATA_DIR / "exposurewatch.db"
    scan_interval_hours: int = 24
    store_secrets: bool = True          # keep full leaked passwords in the DB (masked in UI until revealed)
    mask_values: bool = True            # false = dashboard shows leaked values in full by default (report stays masked)
    user_agent: str = "ExposureWatch-selfhosted"

    # API keys (all optional; scanners without a key skip that source)
    hibp_api_key: str | None = None
    dehashed_api_key: str | None = None
    leakcheck_api_key: str | None = None        # LeakCheck Pro (paid) — the free public API needs no key
    breachdirectory_api_key: str | None = None  # RapidAPI key subscribed to BreachDirectory
    brave_api_key: str | None = None
    emailrep_api_key: str | None = None
    shodan_api_key: str | None = None
    intelx_api_key: str | None = None
    intelx_api_url: str = "https://free.intelx.io"   # paid accounts: https://2.intelx.io
    wigle_api_key: str | None = None    # WiGLE 'Encoded for use' token, or 'API name:API token'
    hibp_stealer_logs: bool = False     # HIBP stealer-log endpoints need a plan that includes them
    dehashed_interval_days: int = 7     # DeHashed charges 1 credit per query; don't burn them daily
    username_interval_days: int = 7     # ~700 sites per username; weekly is plenty
    domain_interval_days: int = 7       # Shodan DNS lookups cost 1 query credit per domain
    intelx_interval_days: int = 7       # free IntelX accounts have small daily credits
    wigle_interval_days: int = 30       # wardriving data changes slowly; free WiGLE limits are tight
    wmn_include_nsfw: bool = False      # include WhatsMyName's adult-site category
    detect_public_ip: bool = True       # find your home IP automatically (ipify)
    home_ips: list = field(default_factory=list)   # or list them explicitly

    # Alerts
    ntfy_url: str | None = None         # e.g. https://ntfy.sh/your-private-topic or self-hosted
    webhook_url: str | None = None      # generic JSON POST
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    alert_to: str | None = None

    # Auth
    app_user: str = "admin"
    app_password: str | None = None     # if unset, only localhost requests are allowed
    allowed_hosts: list = field(default_factory=list)   # extra host names the UI is reached by (LAN IP, Tailscale name)

    identities: list[dict] = field(default_factory=list)


ENV_MAP = {
    "hibp_api_key": "HIBP_API_KEY",
    "dehashed_api_key": "DEHASHED_API_KEY",
    "leakcheck_api_key": "LEAKCHECK_API_KEY",
    "breachdirectory_api_key": "BREACHDIRECTORY_API_KEY",
    "brave_api_key": "BRAVE_API_KEY",
    "emailrep_api_key": "EMAILREP_API_KEY",
    "shodan_api_key": "SHODAN_API_KEY",
    "intelx_api_key": "INTELX_API_KEY",
    "intelx_api_url": "INTELX_API_URL",
    "wigle_api_key": "WIGLE_API_KEY",
    "ntfy_url": "NTFY_URL",
    "webhook_url": "WEBHOOK_URL",
    "smtp_host": "SMTP_HOST",
    "smtp_user": "SMTP_USER",
    "smtp_password": "SMTP_PASSWORD",
    "smtp_from": "SMTP_FROM",
    "alert_to": "ALERT_TO",
    "app_user": "APP_USER",
    "app_password": "APP_PASSWORD",
    "allowed_hosts": "ALLOWED_HOSTS",
}


def load_settings() -> Settings:
    raw: dict = {}
    if CONFIG_PATH.exists():
        raw = yaml.safe_load(CONFIG_PATH.read_text()) or {}
    s = Settings()
    for key, val in raw.items():
        if hasattr(s, key) and val is not None:
            setattr(s, key, Path(val) if key == "db_path" else val)
    for attr, env in ENV_MAP.items():
        if os.environ.get(env, "").strip():
            setattr(s, attr, os.environ[env].strip())
    for attr in ("hibp_api_key", "dehashed_api_key", "brave_api_key", "emailrep_api_key", "shodan_api_key", "intelx_api_key",
                 "leakcheck_api_key", "breachdirectory_api_key", "wigle_api_key"):
        v = getattr(s, attr)
        if isinstance(v, str):
            v = v.strip().strip('"').strip("'")
            setattr(s, attr, v or None)
    if isinstance(s.allowed_hosts, str):
        s.allowed_hosts = [h.strip().lower() for h in s.allowed_hosts.split(",") if h.strip()]
    s.allowed_hosts = [str(h).lower() for h in (s.allowed_hosts or [])]
    if os.environ.get("EW_DB"):
        s.db_path = Path(os.environ["EW_DB"])
    s.db_path.parent.mkdir(parents=True, exist_ok=True)
    return s


CA_FIELDS = ("email", "phone", "requires", "timeline", "recurs", "category", "source", "verified", "link")


def _from_ca(b: dict) -> dict:
    """Map a ca-broker-optouts record onto Exposure Watch's broker fields."""
    domains = b.get("domains") or []
    out = {"id": b["id"], "name": b["name"], "domain": domains[0] if domains else "", "alt_domains": domains[1:],
           "optout_url": b.get("url"), "method": b.get("method", "form"), "regions": ["ca"],
           "searchable": b.get("category") == "people_search" and bool(domains), "notes": b.get("notes")}
    if b.get("parent"):
        out["parent"] = b["parent"]
    out.update({k: b[k] for k in CA_FIELDS if b.get(k) is not None})
    return out


def merge_brokers(local: list[dict], ca: list[dict]) -> list[dict]:
    """Local brokers.yaml entries win; a Canadian record for the same broker (same id or domain) only fills gaps."""
    merged = [dict(b) for b in local]
    by_key: dict[str, dict] = {}
    for b in merged:
        for k in (b["id"], b.get("domain"), *b.get("alt_domains", [])):
            if k:
                by_key[k.lower()] = b
    for raw in ca:
        c = _from_ca(raw)
        hit = next((by_key[k] for k in (c["id"], c["domain"], *c["alt_domains"]) if k and k.lower() in by_key), None)
        if hit is None:
            merged.append(c)
            for k in (c["id"], c["domain"], *c["alt_domains"]):
                if k:
                    by_key[k.lower()] = c
            continue
        hit["regions"] = sorted({*(hit.get("regions") or []), "ca"})
        hit["alt_domains"] = [d for d in dict.fromkeys([*hit.get("alt_domains", []), c["domain"], *c["alt_domains"]])
                              if d and d != hit.get("domain")]
        for k, v in c.items():
            if k not in ("id", "name", "domain", "alt_domains", "regions", "searchable") and v and not hit.get(k):
                hit[k] = v
    return merged


def load_brokers() -> list[dict]:
    local = (yaml.safe_load(BROKERS_PATH.read_text()) or {}).get("brokers", []) if BROKERS_PATH.exists() else []
    ca = []
    if CA_BROKERS_PATH.exists():
        try:
            ca = json.loads(CA_BROKERS_PATH.read_text(encoding="utf-8")).get("brokers", [])
        except (ValueError, OSError):
            ca = []
    return merge_brokers(local, ca)
