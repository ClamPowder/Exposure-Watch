"""Opt-out request drafts (for brokers that take email, or as a written follow-up when a form stalls)."""
from __future__ import annotations


def draft_request(broker: dict, identity: dict, listing_url: str | None) -> dict:
    full = next((n for n in identity.get("names") or [] if len(n.split()) >= 2), identity["name"])
    identity = {**identity, "name": full}
    regions = set(broker.get("regions") or [])
    law = []
    if "ca" in regions or (identity.get("location") or "").lower().endswith(("canada", "ontario", "on", "quebec", "bc")):
        law.append("the Personal Information Protection and Electronic Documents Act (PIPEDA)")
    if "us" in regions:
        law.append("applicable US state privacy laws, including the right to delete under the CCPA where it applies")
    law_text = " and ".join(law) or "applicable privacy law"
    subject = f"Request to delete my personal information — {identity['name']}"
    lines = [
        f"To the {broker['name']} privacy team,",
        "",
        f"I am requesting that you delete all personal information you hold about me and suppress it from "
        f"{broker.get('domain') or 'your services'} and any affiliated sites"
        f"{(' operated by ' + broker['parent']) if broker.get('parent') else ''}, under {law_text}.",
        "",
        f"Name: {identity['name']}",
    ]
    if identity.get("location"):
        lines.append(f"Location shown: {identity['location']}")
    if listing_url:
        lines.append(f"Listing: {listing_url}")
    lines += [
        "",
        "Please also stop selling or sharing my information with third parties, and confirm in writing once "
        "the listing has been removed. I am not providing additional identifying documents; the listing above is "
        "sufficient to locate the record.",
        "",
        "Regards,",
        identity["name"],
    ]
    return {"to": broker.get("email"), "subject": subject, "body": "\n".join(lines),
            "optout_url": broker.get("optout_url"), "method": broker.get("method")}
