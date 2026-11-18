"""Build merged LLM-union-regex IOC candidate lists for the 5 priority reports.

Writes results/_cand_<stem>.json (full merged data, for programmatic GT build) and
prints a human-readable review focused on domain/url/email (where judgment is
needed); hash/cve/ipv4 are auto-accept and only summarized.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PRED = ROOT / "predictions"
PREDR = ROOT / "predictions_regex"
OUT = ROOT / "results"

STEMS = [
    "cisa_blackcat",
    "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR",
    "tracking-iran-apt-screening-serpens",
    "2026-VulnCheck-Exploit-Intelligence-Report",
    "Security Bulletin - february 2026",
]

HASH_SUB = {"md5", "sha1", "sha256"}
AUTO = {"hash", "cve", "ipv4"}          # auto-accept types
REVIEW = ["domain", "url", "email"]     # judgment types
OTHER = ["ipv6", "file_path", "registry"]


def canon(t):
    return "hash" if t in HASH_SUB else t


def load_iocs(path):
    """Return list of (type, value, context) from either prediction schema."""
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    docs = data if isinstance(data, list) else [data]
    out = []
    for d in docs:
        for i in d.get("iocs", []):
            out.append((canon(i.get("type")), i.get("value", ""), i.get("context", "")))
    return out


def main():
    OUT.mkdir(exist_ok=True)
    for stem in STEMS:
        llm = load_iocs(PRED / f"{stem}.json")
        rgx = load_iocs(PREDR / f"{stem}.json")

        # merge by (type, value-key). hashes case-sensitive; others lowercase.
        merged = {}
        def key(t, v):
            return (t, v if t == "hash" else v.lower())
        for src, items in (("llm", llm), ("regex", rgx)):
            for t, v, ctx in items:
                k = key(t, v)
                e = merged.setdefault(k, {"type": t, "value": v, "llm": False, "regex": False, "context": ""})
                e[src] = True
                if ctx and (not e["context"] or src == "llm"):
                    e["context"] = ctx

        # save full merged json
        (OUT / f"_cand_{stem}.json").write_text(
            json.dumps(list(merged.values()), indent=2, ensure_ascii=False), encoding="utf-8"
        )

        # readable review
        by_type = {}
        for e in merged.values():
            by_type.setdefault(e["type"], []).append(e)

        print(f"\n{'='*90}\n### {stem}\n{'='*90}")
        for t in AUTO:
            items = by_type.get(t, [])
            both = sum(1 for e in items if e["llm"] and e["regex"])
            lonly = sum(1 for e in items if e["llm"] and not e["regex"])
            ronly = sum(1 for e in items if e["regex"] and not e["llm"])
            print(f"[{t.upper()}] total={len(items)}  (both={both}, llm-only={lonly}, regex-only={ronly})  -> AUTO-ACCEPT")
        for t in OTHER:
            items = by_type.get(t, [])
            if items:
                print(f"[{t.upper()}] total={len(items)}: " + ", ".join(e["value"] for e in items[:20]))
        for t in REVIEW:
            items = sorted(by_type.get(t, []), key=lambda e: e["value"].lower())
            print(f"\n--- [{t.upper()}] total={len(items)} (REVIEW) ---")
            for e in items:
                flag = ("L" if e["llm"] else "-") + ("R" if e["regex"] else "-")
                ctx = " ".join(e["context"].split())[:130]
                print(f"  [{flag}] {e['value']}")
                if t in ("domain", "email"):
                    print(f"        ctx: {ctx}")


if __name__ == "__main__":
    main()
