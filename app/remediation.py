"""Finding groups, severity policy and fix steps (the 'findings wizard')."""

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}
FIX_WITHIN = {"critical": "Today", "high": "7 days", "medium": "30 days", "low": "90 days", "info": "—"}

GROUPS = {
    "stealer": {
        "title": "Infostealer infection",
        "what": "A device you used was infected with infostealer malware, which captured saved passwords, cookies and autofill data.",
        "why": "Stealer logs are sold quickly and include live session cookies, so attackers can skip passwords and MFA entirely.",
        "steps": [
            "Identify the infected machine using the computer name, OS and date in the finding details.",
            "Wipe and reinstall that device (don't just run AV — stealers often drop other payloads).",
            "From a clean device, change every password saved in that browser, starting with email, banking and password manager.",
            "Sign out of all sessions everywhere (Google/Microsoft 'sign out of all devices') to kill stolen cookies.",
            "Rotate MFA backup codes and review recovery email/phone on your primary email account.",
        ],
    },
    "password": {
        "title": "Leaked passwords",
        "what": "Passwords tied to your identifiers appear in breach data or combolists.",
        "why": "Leaked passwords and their patterns are the first thing credential-stuffing tools try against every site.",
        "steps": [
            "Search your password manager for this password (and close variants) and change every account that uses it.",
            "Retire the base pattern, not just the exact string — 'Name2014!' → 'Name2015!' is guessed instantly.",
            "Turn on phishing-resistant MFA (passkeys or a hardware key) on email first, then financial accounts.",
            "Mark this finding fixed once no account uses it; it stays 'in circulation' but no longer works.",
        ],
    },
    "identity_data": {
        "title": "Personal details in breach data",
        "what": "Details like date of birth, IP addresses, addresses or phone numbers leaked alongside your accounts.",
        "why": "These are used to answer security questions, pass identity checks and make phishing convincing.",
        "steps": [
            "Change security-question answers anywhere they rely on these details (use random answers stored in your password manager).",
            "Ask your mobile carrier for a port-out PIN / SIM-swap protection if your phone number is exposed.",
            "Consider a credit freeze with Equifax and TransUnion Canada if DOB + address are both exposed.",
            "Be suspicious of calls or emails that quote these details back to you as 'proof'.",
        ],
    },
    "breach": {
        "title": "Breached accounts",
        "what": "Your email appears in known data breaches.",
        "why": "Each breach links your email to a service and often to a password, building the profile attackers use.",
        "steps": [
            "If you still use the breached service, change its password and enable MFA.",
            "If you don't use it, delete the account so it can't leak again.",
            "Make sure the breached password isn't reused anywhere (see 'Leaked passwords').",
        ],
    },
    "account": {
        "title": "Discovered online accounts",
        "what": "Sites where your email or username is registered. Username matches can belong to someone else with the same handle.",
        "why": "Forgotten accounts are unmonitored, often with old passwords, and expand what leaks next time.",
        "steps": [
            "Open the Deletions tab: each account has its deletion link, how hard it is, and the steps.",
            "Start with the easy ones; for sites with no delete button, send the drafted privacy-law request.",
            "Mark each one 'requested'. Exposure Watch marks it deleted once scans stop finding it, and flags it if it comes back.",
            "For ones you keep: mark them 'kept', then give them a unique password, MFA and a current recovery email.",
            "Username matches can be someone else's: mark those 'not mine'.",
        ],
    },
    "broker": {
        "title": "Data broker listings",
        "what": "People-search sites that publish your name, location, relatives or contact details.",
        "why": "Brokers give strangers your home address and family links in one search — the raw material for doxxing and targeted fraud.",
        "steps": [
            "Open the Removals tab — each listing has the broker's opt-out link and method.",
            "Submit one opt-out per parent company where possible; it covers sister sites.",
            "Use a forwarding/alias email for opt-out confirmations.",
            "Mark it 'sent'; Exposure Watch re-checks on the next-check date and flags relisting.",
        ],
    },
    "mention": {
        "title": "Your name online",
        "what": "Search-engine results that mention your name together with your location or identifiers.",
        "why": "Low impact alone, but these are what someone starts from when profiling you.",
        "steps": [
            "Review each result; request removal of anything you don't want public from the site owner.",
            "For outdated content, use Google's 'Results about you' / outdated content removal tools.",
            "Accept the ones that are fine to be public (e.g., professional profiles).",
        ],
    },
    "infra": {
        "title": "Internet exposure",
        "what": "Services on your home connection or your domains that anyone on the internet can reach, and known vulnerabilities in them.",
        "why": "Exposed admin interfaces, remote-access services and unpatched software are scanned for continuously; this is how home networks get compromised without any phishing.",
        "steps": [
            "For each open port, confirm what device and service it maps to (router port-forwards, UPnP mappings, NAS/Plex settings).",
            "Close anything you don't need from outside: remove the port-forward and disable UPnP on the router.",
            "For things you do need remotely, put them behind a VPN (WireGuard/Tailscale) instead of exposing them directly.",
            "Patch or upgrade anything with a CVE listed; Shodan infers some CVEs from version strings, so verify first.",
            "Use Rescan (Scans page) to have Shodan re-check your IP, then mark expected services (e.g. Plex) as accepted.",
            "For a subdomain that points at your home IP: remove the DNS record or move the service behind a VPN or tunnel.",
        ],
    },
    "location": {
        "title": "Physical location",
        "what": "Your home Wi-Fi network appears in WiGLE, a public map of Wi-Fi networks built by wardrivers, with GPS coordinates.",
        "why": "Anyone who learns your network name (it's broadcast to everyone nearby, and often shows up in photos and posts) can look up where it is. A unique name can lead straight to your street address.",
        "steps": [
            "Rename your Wi-Fi to something generic that doesn't identify you, your family or your address.",
            "Append _nomap to the new name (e.g. 'Home_nomap') to opt out of Google's and Apple's Wi-Fi location databases.",
            "The router's MAC address (BSSID) stays mapped until it changes: replacing the router, or the radio MAC where the router allows it, breaks the link.",
            "Make sure the network uses WPA2 or WPA3; open and WEP networks are flagged in the finding title.",
            "Once renamed, mark this finding fixed; the old record stays on WiGLE but no longer matches what you broadcast.",
        ],
    },
    "email_config": {
        "title": "Email safety",
        "what": "How trustworthy your email address and its domain look to the rest of the internet.",
        "why": "Missing SPF/DMARC on a domain you own lets anyone spoof email as you; blocklisting means your mail gets dropped.",
        "steps": [
            "For a custom domain: publish SPF, enable DKIM at your provider, then DMARC starting at p=none and moving to p=quarantine/reject.",
            "If the domain is blocklisted, check the listing reason and request delisting after fixing the cause.",
            "Webmail domains (gmail.com, outlook.com) are managed by the provider — nothing to do.",
        ],
    },
}


def score(open_findings: list[dict]) -> int:
    """Protection score 0-100 (higher is safer). Diminishing deductions per severity bucket."""
    total = 0.0
    by_sev: dict[str, int] = {}
    for f in open_findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    for sev, n in by_sev.items():
        w = SEVERITY_WEIGHT.get(sev, 0)
        # first finding of a severity costs full weight, later ones taper (n^0.6)
        total += w * (n ** 0.6)
    return max(0, min(100, round(100 - total)))
