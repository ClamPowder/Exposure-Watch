# Security

Exposure Watch stores leaked credentials and personal details about the people it monitors. Treat a running instance and its `data/` folder like a password vault.

## Running it safely

- **Never expose it to the internet.** Bind it to `127.0.0.1`, your LAN, or a VPN/Tailscale address. Don't port-forward it.
- **Set `APP_PASSWORD`** in `.env` whenever anything other than localhost can reach it.
- **Keep secrets out of git.** `.env`, `config.yaml` and `data/` are in `.gitignore`. Run `git status` before every commit and never force-add them.
- **Back up `data/` encrypted**, or not at all. The SQLite file is created with `600` permissions; keep it that way.
- Set `store_secrets: false` in `config.yaml` if you'd rather keep only masked values.
- Only monitor identities you own or that the person has agreed to.

## Built-in protections

- **DNS rebinding:** without a password, only `localhost`, `127.0.0.1` and `[::1]` (plus anything in `ALLOWED_HOSTS`) are accepted as the Host, so a malicious web page can't re-point its domain at your machine and read your data.
- **CSRF:** every write must be a same-origin `application/json` request; anything another site could send from your browser is refused.
- **Login throttling:** 10 failed sign-ins from one address locks it out for 5 minutes. The example `APP_PASSWORD` is refused.
- **Untrusted data in the UI:** breach and site data is escaped for its context, links only open `http(s)` URLs, and a Content-Security-Policy stops the page talking to any other host.
- **Command-line tools:** holehe and ignorant run with their self-updating switched off (both otherwise `pip install --upgrade` themselves from PyPI on every run), and identifiers that look like command-line options are refused.
- **Logs:** request URLs (which can contain API keys, emails and phone numbers) aren't logged.
- **Files:** the database, its WAL files and caches are created owner-only.

Basic auth is sent with every request, so on anything other than localhost reach the app over an encrypted link: Tailscale/WireGuard, or a reverse proxy with HTTPS.

## If a key leaks

Rotate it at the provider straight away (every key in `.env.example` links to where it's managed), then update `.env` and restart. If a key was ever committed, rotating it is the fix: rewriting git history doesn't remove copies that were already cloned or cached.

## Reporting a vulnerability

Please open a private security advisory on this repository (Security → Advisories → Report a vulnerability) rather than a public issue.
