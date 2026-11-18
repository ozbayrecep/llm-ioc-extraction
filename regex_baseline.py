"""Run the deterministic regex (text-layer) baseline over every reports/ PDF.

Saves each DocumentScanResult to predictions_regex/<stem>.json (no OCR — this is
the text-layer baseline), then prints a corpus summary in the same format as the
LLM summary, mapping md5+sha1+sha256 -> a single `hash` row for comparability.
"""

import json
from pathlib import Path

from ioc_extractor.page_extractor import PDFScanner

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
OUT_DIR = ROOT / "predictions_regex"

# 7-row view (LLM-comparable). Regex hashes are summed into `hash`.
TYPES = ["ipv4", "domain", "url", "hash", "cve", "email", "registry"]
HASH_SUBTYPES = {"md5", "sha1", "sha256"}


def main() -> None:
    OUT_DIR.mkdir(exist_ok=True)
    scanner = PDFScanner()

    docs = []                       # (filename, total_iocs, {7-type counts})
    extra = {"ipv6": 0, "file_path": 0}  # types outside the 7-row view

    for pdf in sorted(REPORTS.glob("*.pdf")):
        result = scanner.scan(str(pdf), use_ocr=False)
        (OUT_DIR / f"{pdf.stem}.json").write_text(
            json.dumps(result.model_dump(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        counts = {t: 0 for t in TYPES}
        for ioc in result.iocs:
            t = ioc.type
            if t in HASH_SUBTYPES:
                counts["hash"] += 1
            elif t in counts:
                counts[t] += 1
            elif t in extra:
                extra[t] += 1
        docs.append((pdf.name, result.total_iocs, counts))

    total_iocs = sum(n for _, n, _ in docs)
    totals = {t: sum(c[t] for _, _, c in docs) for t in TYPES}
    top5 = sorted(docs, key=lambda x: (-x[1], x[0]))[:5]
    zero = sorted(name for name, n, _ in docs if n == 0)

    print("FINAL CORPUS SUMMARY (REGEX BASELINE)")
    print("=====================================")
    print(f"Total documents: {len(docs)}")
    print(f"Total IOCs (regex): {total_iocs}")
    print()
    print("Per-type breakdown:")
    for t in TYPES:
        print(f"{t + ':':<9} {totals[t]}")
    print()
    print(f"(other types not in the 7-row view: ipv6={extra['ipv6']}, file_path={extra['file_path']})")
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


if __name__ == "__main__":
    main()
