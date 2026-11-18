"""Batch-run the LLM (few-shot) IOC extractor over every PDF in reports/.

For each PDF (except an explicit skip list) this runs the Claude-API extraction
pipeline using the existing system_prompt.txt, writes the per-document result to
predictions/<stem>.json, and finally prints a fixed summary table.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from dotenv import load_dotenv

from ioc_extractor.extractor import IOCExtractor

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
OUT_DIR = ROOT / "predictions"

# Files to skip (matched by exact filename).
SKIP = {
    "disrupting-malicious-uses-of-our-models-february-2025-update.pdf",
    "ctap-sample-report-email-risk-assessment.pdf",
}

# The 7 LLM-pipeline IOC types, in the order required by the summary table.
TYPES = ["ipv4", "domain", "url", "hash", "cve", "email", "registry"]


def main() -> int:
    # Load the API key (.env lives one level up, in app1/).
    load_dotenv(ROOT.parent / ".env")
    load_dotenv()  # also honor a local .env / real environment

    OUT_DIR.mkdir(exist_ok=True)
    extractor = IOCExtractor()

    pdfs = sorted(p for p in REPORTS.glob("*.pdf") if p.name not in SKIP)
    skipped = sorted(p.name for p in REPORTS.glob("*.pdf") if p.name in SKIP)
    if skipped:
        print(f"Skipping: {', '.join(skipped)}", flush=True)
    print(f"Processing {len(pdfs)} PDF(s)...\n", flush=True)

    rows = []
    for index, pdf in enumerate(pdfs, start=1):
        print(f"[{index}/{len(pdfs)}] {pdf.name} ...", flush=True)
        try:
            result = extractor.extract_from_document(str(pdf))
        except Exception as exc:
            print(f"    ERROR: {exc}", flush=True)
            continue

        out_path = OUT_DIR / f"{pdf.stem}.json"
        out_path.write_text(
            json.dumps(result.model_dump(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        counts = {t: 0 for t in TYPES}
        for ioc in result.iocs:
            counts[ioc.type] = counts.get(ioc.type, 0) + 1
        rows.append((pdf.name, len(result.iocs), counts, result.processing_time_seconds))
        print(
            f"    {len(result.iocs)} IOCs in {result.processing_time_seconds}s "
            f"-> predictions/{out_path.name}",
            flush=True,
        )

    # ---- Summary table (exact header) ----
    print("\nfilename | total_iocs | ipv4 | domain | url | hash | cve | email | registry | time_sec")
    for name, total, counts, secs in rows:
        print(
            f"{name} | {total} | {counts['ipv4']} | {counts['domain']} | "
            f"{counts['url']} | {counts['hash']} | {counts['cve']} | "
            f"{counts['email']} | {counts['registry']} | {secs}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
