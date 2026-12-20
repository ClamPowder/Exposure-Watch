"""Password pattern analysis — runs locally over leaked passwords already stored for an identity.

Attackers don't just replay a leaked password; tools like hashcat apply rules (append digits/years/symbols,
capitalise, leetspeak) to it. So the thing to retire is the *base pattern*, not the exact string.
"""
from __future__ import annotations

import re
from collections import Counter

LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
YEAR = re.compile(r"(19[5-9]\d|20[0-4]\d)")


def core_of(pw: str) -> str:
    """Strip leading/trailing digits and symbols, undo leetspeak inside, lowercase: 'P@ssw0rd2014!' -> 'password'."""
    m = re.search(r"[A-Za-z@$].*[A-Za-z]|[A-Za-z]", pw)
    if not m:
        return ""
    return m.group(0).translate(LEET).lower()


def traits(pw: str) -> list[str]:
    out = []
    core_raw = re.search(r"[A-Za-z@$].*[A-Za-z]|[A-Za-z]", pw)
    tail = pw[core_raw.end():] if core_raw else pw
    head = pw[:core_raw.start()] if core_raw else ""
    if YEAR.search(tail):
        out.append("year at end")
    elif re.search(r"\d", tail):
        out.append("digits at end")
    if re.search(r"[^A-Za-z0-9]", tail):
        out.append("symbol at end")
    if head:
        out.append("prefix")
    if pw[:1].isupper() and pw[1:].lower() == pw[1:] and core_raw:
        out.append("capitalised")
    if core_raw and core_raw.group(0) != core_raw.group(0).translate(LEET) and re.search(r"[A-Za-z]", core_raw.group(0)):
        out.append("leetspeak")
    return out


def looks_generated(pw: str) -> bool:
    """Long, mixed character classes and no real word inside: probably from a password manager."""
    classes = sum(bool(re.search(c, pw)) for c in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    longest_letters = max((len(m) for m in re.findall(r"[A-Za-z]+", pw)), default=0)
    return len(pw) >= 14 and classes >= 3 and longest_letters <= 4


def _lev1(a: str, b: str) -> bool:
    """True if a and b differ by at most one edit."""
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = j = diffs = 0
    while i < len(a) and j < len(b):
        if a[i] != b[j]:
            diffs += 1
            if diffs > 1:
                return False
            if len(a) == len(b):
                i += 1
            j += 1
        else:
            i += 1
            j += 1
    return diffs + (len(b) - j) <= 1


def mask_base(base: str) -> str:
    return base[:2] + "•" * max(1, len(base) - 2) if len(base) > 2 else "•" * len(base)


def mask_pw(pw: str) -> str:
    return pw[:2] + "•" * max(1, len(pw) - 2) if len(pw) > 3 else "•" * len(pw)


def analyze(rows: list[dict], personal_tokens: list[str] | None = None, reveal: bool = False) -> dict:
    """rows: dicts with value, source, source_year, in_circulation, status (findings of kind 'password')."""
    full = [r for r in rows if r.get("value") and r.get("title", "Password") != "Password (partial)"]
    partial = len(rows) - len(full)
    by_pw: dict[str, dict] = {}
    for r in full:
        pw = str(r["value"])
        e = by_pw.setdefault(pw, {"sources": set(), "years": set(), "circ": False, "open": False})
        e["sources"].add(r.get("source") or "Unknown")
        if r.get("source_year"):
            e["years"].add(int(r["source_year"]))
        e["circ"] |= bool(r.get("in_circulation"))
        e["open"] |= r.get("status", "open") == "open"

    # base -> passwords, then merge near-identical bases (prefix of the other, or one edit apart)
    bases: dict[str, list[str]] = {}
    for pw in by_pw:
        b = core_of(pw)
        bases.setdefault(f"#{pw}" if len(b) < 3 or looks_generated(pw) else b, []).append(pw)
    keys = list(bases)
    parent = {k: k for k in keys}

    def find(k):
        while parent[k] != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    for i, a in enumerate(keys):
        for b in keys[i + 1:]:
            if a.startswith("#") or b.startswith("#"):
                continue
            short, long_ = sorted((a, b), key=len)
            if (len(short) >= 4 and long_.startswith(short)) or (len(short) >= 6 and _lev1(a, b)):
                parent[find(b)] = find(a)
    groups: dict[str, list[str]] = {}
    for k in keys:
        groups.setdefault(find(k), []).extend(bases[k])

    tokens = [t.lower() for t in (personal_tokens or []) if len(t) >= 4]
    patterns = []
    for root, pws in groups.items():
        generated = root.startswith("#") and looks_generated(pws[0])
        base_counts = Counter(p if root.startswith("#") else core_of(p) for p in pws)
        base = min(base_counts, key=lambda b: (-base_counts[b], len(b)))
        sources = set().union(*(by_pw[p]["sources"] for p in pws))
        years = sorted(set().union(*(by_pw[p]["years"] for p in pws)))
        circ = any(by_pw[p]["circ"] for p in pws)
        tr = Counter() if generated else Counter(t for p in pws for t in traits(p))
        personal = [t for t in tokens if t in base or (len(base) >= 4 and base in t)]
        if generated:
            risk = "high" if len(sources) >= 2 or circ else "medium"
        elif len(sources) >= 3 or (circ and len(pws) >= 2):
            risk = "critical"
        elif len(sources) >= 2 or circ or len(pws) >= 2:
            risk = "high"
        else:
            risk = "medium"
        patterns.append({
            "base": base if reveal else (mask_pw(base) if root.startswith("#") else mask_base(base)),
            "length": len(base),
            "variants": [{"value": p if reveal else mask_pw(p), "sources": sorted(by_pw[p]["sources"]),
                          "years": sorted(by_pw[p]["years"]), "in_circulation": by_pw[p]["circ"],
                          "open": by_pw[p]["open"]} for p in sorted(pws, key=lambda p: (-len(by_pw[p]["sources"]), p))],
            "sources": sorted(sources), "first_year": years[0] if years else None, "last_year": years[-1] if years else None,
            "in_circulation": circ, "traits": [t for t, _ in tr.most_common()], "personal": bool(personal),
            "numeric": root.startswith("#") and str(pws[0]).isdigit(), "generated": generated, "risk": risk,
        })
    rank = {"critical": 0, "high": 1, "medium": 2}
    patterns.sort(key=lambda p: (rank[p["risk"]], -len(p["sources"]), -len(p["variants"])))

    pw_list = list(by_pw)
    n = len(pw_list) or 1
    pct = lambda cond: round(100 * sum(1 for p in pw_list if cond(p)) / n)
    stats = {
        "records": len(full), "partial_records": partial, "unique": len(pw_list), "patterns": len(patterns),
        "reused": sum(1 for p in pw_list if len(by_pw[p]["sources"]) >= 2),
        "multi_variant_patterns": sum(1 for p in patterns if len(p["variants"]) >= 2),
        "in_circulation": sum(1 for p in pw_list if by_pw[p]["circ"]),
        "avg_length": round(sum(len(p) for p in pw_list) / n, 1) if pw_list else 0,
        "short": pct(lambda p: len(p) < 10),
        "ends_digits": pct(lambda p: bool(re.search(r"\d[^A-Za-z0-9]*$", p))),
        "ends_year": pct(lambda p: bool(YEAR.search(p[-6:]))),
        "capitalised": pct(lambda p: p[:1].isupper()),
        "has_symbol": pct(lambda p: bool(re.search(r"[^A-Za-z0-9]", p))),
        "personal_patterns": sum(1 for p in patterns if p["personal"]),
    }
    return {"stats": stats, "patterns": patterns}
