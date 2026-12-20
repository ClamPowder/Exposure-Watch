# Exposure Watch

A self-hosted personal exposure monitor. It watches your emails, usernames, phone numbers, home Wi-Fi and name across breach data, infostealer logs, people-search brokers and the open web; it ranks every finding from Critical to Info with fix steps, tracks broker opt-outs until they stick, walks you through deleting the accounts it finds, alerts on anything new, and produces a printable report.

## The checks

| Check | What it finds | Source | Key |
|---|---|---|---|
| **Breach Check** | Breaches and pastes containing your email | Have I Been Pwned + LeakCheck public API | `HIBP_API_KEY` (LeakCheck runs free) |
| **Darkweb Email Scan** | Infostealer infections (device, date, malware family) | Hudson Rock Cavalier free OSINT API; HIBP stealer logs if your plan has them | none |
| **Email Address Check** | Leaked passwords, usernames, IPs, DOB, addresses per breach, searched by email, username and phone number (phones on DeHashed and LeakCheck Pro). Every password is checked against Pwned Passwords and flagged *in circulation* | DeHashed, LeakCheck Pro and/or BreachDirectory (results merged) + Pwned Passwords | any of `DEHASHED_API_KEY`, `LEAKCHECK_API_KEY`, `BREACHDIRECTORY_API_KEY` |
| **Online Account Discovery** | Sites your email is registered on | holehe (runs locally) | none |
| **Phone Number Check** | Services your phone number is registered with | ignorant (runs locally) | none |
| **Email Safety Check** | SPF / DMARC / MX on domains you own, Spamhaus DBL listing, optional reputation | DNS + EmailRep | `EMAILREP_API_KEY` optional |
| **Your Name Online** | People-search listings and web mentions of your name | Brave Search API + broker catalogue | `BRAVE_API_KEY` |
| **Username Search** (weekly) | Where your usernames exist; Maigret also pulls profile data (names, locations) | WhatsMyName (built in, ~700 sites) + Maigret | none (`pip install -r requirements-extra.txt` for Maigret) |
| **Leak & Paste Search** (weekly) | Leak files, combolists, pastes and dark-web documents naming your emails or domains (metadata only, links to intelx.io) | Intelligence X | `INTELX_API_KEY` (free account works) |
| **Internet Exposure** | Open ports, services, CVEs and bad-reputation tags on your home IP (auto-detected; findings survive IP rotation) | Shodan host API (free lookups) or InternetDB without a key | `SHODAN_API_KEY` optional |
| **Home Wi-Fi Location** (every 30 days) | Whether your Wi-Fi name or router MAC is on the public wardriving map, and the address it maps to | WiGLE | `WIGLE_API_KEY` (free account) |
| **Domain Exposure** (weekly) | Subdomains of your domains, which ones point at your home IP, what's open on the rest | Shodan DNS (1 credit/domain) + crt.sh | `SHODAN_API_KEY` optional |

Expected services (e.g. Plex) → open the finding and **Accept risk**; it stays accepted across IP changes. After closing a port, **Rescan via Shodan** on the Scans page (1 scan credit) and run Internet Exposure again once Shodan has finished.

Plus **password patterns** (your leaked passwords grouped into the bases they're built on, with the habits a cracking rule set would learn; computed locally), a **footprint graph** of everything connected to you, a **protection score** with daily history, and the **removal tracker**.

Checks without a key are skipped and marked in the Scans view; the others still run.

## Run it

```bash
git clone https://github.com/ClamPowder/Exposure-Watch.git && cd exposure-watch
cp .env.example .env               # set APP_PASSWORD and whatever keys you have
cp config.example.yaml config.yaml # put your name, location, emails, usernames
docker compose up -d --build
```

Open http://127.0.0.1:8088. The first scan starts within a few seconds, then every `scan_interval_hours`.

To reach it from other devices, change the port binding in `docker-compose.yml` to your LAN or Tailscale address. **Don't expose it to the internet**: the database holds your leaked passwords.

Without Docker (Python 3.11+):

```bash
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements.txt     # optional: pip install -r requirements-extra.txt (Maigret)
uvicorn app.main:app --host 127.0.0.1 --port 8088
```

`.env` is read automatically; every key in it is optional and `.env.example` says where to get each one.

### Try it without keys

```bash
EW_DB=data/demo.db python -m app.demo
EW_DB=data/demo.db uvicorn app.main:app --port 8088
```

Loads a fictional identity with realistic findings.

## How findings behave

- **New**: first time a finding appears, it's `open` and you get an alert (titles and counts only, never values).
- **Auto-fixed**: if a *complete* scan (every source answered) no longer returns it, it's marked fixed. Partial or failed scans never auto-fix.
- **Reopened**: an auto-fixed finding that comes back reopens and alerts again.
- **You fixed it**: mark a leaked password *fixed* once you've changed it everywhere. It stays fixed even though the breach still contains it.
- **Accepted**: for things that are fine to be public (a professional profile). They stop counting against the score.

Masked values never leave the server in full. Clicking a value calls a separate reveal endpoint. Set `store_secrets: false` to keep only the masked form.

## Broker removals

Name scans add brokers automatically. For each one, open the broker's opt-out page (or generate a written PIPEDA/CCPA request), submit it, and set the status to *Sent*:

- **Sent** → next check in 30 days. If a complete scan no longer finds the listing, it's marked **Removed** automatically.
- **Removed** → re-checked for 90 days. If it reappears, it's flagged **Relisted** and the finding reopens.
- Brokers that share a parent company (e.g. PeopleConnect) are grouped, so one opt-out covers several sites.

The catalogue is `brokers.yaml` (mostly US people-search sites) merged with `ca-brokers.json`, a build of [Canadian Broker Opt-Outs](https://github.com/ClamPowder/ca-broker-optouts): Canadian directories, Canada Post and CMA mailing lists, the Do Not Call List, credit-bureau marketing, work-contact databases and voters lists. Only people-search sites are searched for; add the rest from **Track a broker manually**. Where both list the same broker, `brokers.yaml` wins and the Canadian entry fills in what it lacks. Point `EW_CA_BROKERS` at a newer build to override the shipped one.

**Opt-out URLs change often**, so confirm each one before you rely on it. Canadian directory listings (Canada411, 411.ca) come from your phone provider's directory feed, so ask the provider to unlist the number first.

## Account deletions

Online Account Discovery, Phone Number Check and Username Search add every account they find to the **Deletions** tab. Each one is matched against the [Account Deletions](https://github.com/ClamPowder/Account-Deletions) directory (2,700+ sites, built on [JustDeleteMe](https://github.com/jdm-contrib/jdm)), which gives the deletion link, how hard it is, and the steps. Easy ones are listed first.

- **Found** → open the deletion page and delete it, then click *I've started deleting it* (**Requested**).
- **Requested** → the next complete account scan that no longer finds it marks it **Deleted** automatically.
- **Deleted** → re-checked for 90 days. If it shows up again it's flagged **Reappeared** and the finding reopens. When you mark one deleted yourself, sightings in the next 30 days are ignored, since many services keep accounts for a grace period.
- **Kept** / **Not mine** → the finding is accepted and stops counting against the score. Use *Not mine* for username matches that belong to someone else.

For sites with no delete button, or that aren't in the directory, **Draft** writes a deletion request citing the privacy law for your identity's location: PIPEDA, Quebec's Law 25, GDPR, UK GDPR or CCPA. You can change which laws it cites. Marking it sent sets the reply deadline (30 days, or 45 under CCPA). Nothing is sent from Exposure Watch: copy it, or open it in your mail app, and send it from the address the account is under.

`deletions.json` is a build of the directory. A weekly workflow opens a pull request when Account Deletions or Canadian Broker Opt-Outs publish a newer build; you can also replace the file yourself or point `EW_DELETIONS` at one.

## Alerts

Set any of `NTFY_URL` (ntfy.sh or self-hosted), `WEBHOOK_URL` (generic JSON POST), or the SMTP variables. Settings → *Send test alert* confirms it works.

## Scope

Only add identities you own or that the person has agreed to have monitored. DeHashed and HIBP terms expect searches on your own data, and the app queries only the identifiers on your identities.

## Layout

```
app/
  main.py            API + auth + static
  engine.py          scan orchestration, auto-fix/reopen, removal sync, score, alerts
  scanners/          one module per check
  remediation.py     finding groups, severities, fix steps, score
  removals.py        opt-out request drafts
  deletions.py       account deletion matching + legal request drafts
  notify.py          ntfy / webhook / SMTP
  demo.py            fictional demo data
static/index.html    the whole UI (no build step, no external requests)
brokers.yaml         broker catalogue
ca-brokers.json      Canadian opt-outs (build of ClamPowder/ca-broker-optouts)
deletions.json       account deletion directory (build of ClamPowder/Account-Deletions)
tests/               offline tests (all APIs mocked)
```

## Development

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests are offline: every external API is mocked. GitHub Actions runs them on each push, plus a Docker build.

## Security

See [SECURITY.md](SECURITY.md). In short: the database holds leaked passwords, so keep the app off the internet, set `APP_PASSWORD`, and never commit `.env`, `config.yaml` or `data/`.

## License

[MIT](LICENSE)
