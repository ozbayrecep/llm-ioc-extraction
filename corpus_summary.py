"""Combine all LLM prediction JSON files in predictions/ and print a corpus summary.

Handles both on-disk shapes: a single DocumentResult dict (batch_extract.py) and
a one-element list (cli.py extract). Scan-pipeline files (DocumentScanResult,
identified by `iocs_by_type` / `file_name`) are not LLM output and are excluded
from this "LLM" summary.
"""

import json
from pathlib import Path

PRED = Path(__file__).resolve().parent / "predictions"
TYPES = ["ipv4", "domain", "url", "hash", "cve", "email", "registry"]


def main() -> None:
    docs = []        # (filename, total_iocs, {type: count})
    skipped_files = []  # non-LLM files found in the folder

    for path in sorted(PRED.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        records = data if isinstance(data, list) else [data]
        for d in records:
            if not isinstance(d, dict):
                continue
            # Scan-format (DocumentScanResult) is not an LLM result — skip it.
            if "iocs_by_type" in d or "file_name" in d:
                skipped_files.append(path.name)
                continue
            iocs = d.get("iocs", [])
            counts = {t: 0 for t in TYPES}
            for ioc in iocs:
                t = ioc.get("type")
                if t in counts:
                    counts[t] += 1
            docs.append((d.get("filename", path.stem), len(iocs), counts))

    total_iocs = sum(n for _, n, _ in docs)
    totals = {t: sum(c[t] for _, _, c in docs) for t in TYPES}
    top5 = sorted(docs, key=lambda x: (-x[1], x[0]))[:5]
    zero = sorted(name for name, n, _ in docs if n == 0)

    print("FINAL CORPUS SUMMARY")
    print("====================")
    print(f"Total documents: {len(docs)}")
    print(f"Total IOCs (LLM): {total_iocs}")
    print()
    print("Per-type breakdown:")
    for t in TYPES:
        print(f"{t + ':':<9} {totals[t]}")
    print()
    print("Top 5 documents by IOC count:")
    for rank, (name, n, _) in enumerate(top5, start=1):
        print(f"{rank}. {name} — {n} iocs")
    print()
    print("Documents with 0 IOCs (skipped):")
    if zero:
        for name in zero:
            print(f"- {name}")
    else:
        print("- (none)")

    if skipped_files:
        print()
        print(f"[note] Non-LLM files excluded from this summary: {', '.join(sorted(set(skipped_files)))}")


if __name__ == "__main__":
    main()
