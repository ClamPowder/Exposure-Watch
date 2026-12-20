"""Online account discovery — which sites your email is registered on (holehe, run locally)."""
from __future__ import annotations

import re
import shutil
import subprocess

from .base import CANCEL, Cancelled, Finding, ScanResult, Scanner, mask_email, safe_arg, tool_cmd

LINE = re.compile(r"^\[\+\]\s+([a-z0-9.-]+\.[a-z]{2,})\b", re.I)


class AccountDiscovery(Scanner):
    id = "account_discovery"
    name = "Online Account Discovery"
    description = "Finds sites where your email address is registered, using password-reset and signup probes (holehe)."

    def run(self, identity: dict) -> ScanResult:
        res = ScanResult()
        cmd = tool_cmd("holehe")
        if not cmd:
            res.status, res.message = "skipped", "holehe isn't installed (pip install holehe)."
            return res
        if not identity["emails"]:
            res.status, res.message = "skipped", "No email addresses on this identity."
            return res
        res.sources_run.append("holehe")
        for email in identity["emails"]:
            if not safe_arg(email):
                res.note(f"Skipped {email!r}: not a usable email address.", partial=True)
                continue
            try:
                proc = subprocess.Popen(cmd + [email, "--only-used", "--no-color", "--no-clear"],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            except OSError as e:
                res.note(f"holehe failed: {e}.", partial=True)
                continue
            waited = 0.0
            while proc.poll() is None:
                if CANCEL.wait(0.5):
                    proc.kill()
                    raise Cancelled()
                waited += 0.5
                if waited > 600:
                    proc.kill()
                    res.note("holehe timed out.", partial=True)
                    break
            out = proc.stdout.read() if proc.stdout else ""
            for site in parse_holehe(out):
                res.findings.append(Finding(
                    kind="account", group_key="account", severity="low",
                    title=f"Account on {site}", value=email, mask=mask_email(email), source=site,
                    url=f"https://{site}", details={"via": "holehe"},
                ))
        return res


def parse_holehe(output: str) -> list[str]:
    sites = []
    for line in output.splitlines():
        m = LINE.match(line.strip())
        if m and m.group(1).lower() not in sites:
            sites.append(m.group(1).lower())
    return sites
