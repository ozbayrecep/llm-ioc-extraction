"""Evaluation runner: score a set of predictions against ground-truth annotations.

Accepts either a single predictions JSON file or a DIRECTORY of per-document
prediction files, in either schema:
  - LLM DocumentResult  ({"filename", "iocs":[{type,value,...}]})  -- or a list of them
  - regex DocumentScanResult ({"file_name", "iocs":[...], "iocs_by_type", ...})

Hash subtypes (md5/sha1/sha256) are canonicalized to "hash" by the evaluator so
both pipelines compare against the same ground truth. Types outside the shared
7-type taxonomy (ipv6, file_path) are dropped. Only documents that have a
matching ground-truth file are scored.

Usage:
    python evaluate.py <predictions_dir_or_file> <ground_truth_dir> [--output results.json]
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

from ioc_extractor.evaluator import evaluate_corpus, print_evaluation_report

# Types we evaluate (the shared taxonomy). md5/sha1/sha256 fold to "hash" later.
_KEEP_TYPES = {
    "ipv4", "domain", "url", "cve", "email", "registry",
    "hash", "md5", "sha1", "sha256",
}


def _docs_from_json(data, fallback_name):
    """Yield (filename, iocs) tuples from one parsed JSON file (either schema)."""
    records = data if isinstance(data, list) else [data]
    for d in records:
        if not isinstance(d, dict):
            continue
        filename = d.get("filename") or d.get("file_name") or fallback_name
        iocs = [
            SimpleNamespace(type=i.get("type"), value=i.get("value", ""))
            for i in d.get("iocs", [])
            if i.get("type") in _KEEP_TYPES
        ]
        yield SimpleNamespace(filename=filename, iocs=iocs)


def load_predictions(path: Path):
    """Load predictions from a file or a directory of per-document files."""
    files = []
    if path.is_dir():
        # Skip the regex-scan side-file that shares the LLM predictions folder.
        files = [p for p in sorted(path.glob("*.json")) if not p.name.endswith("_scan.json")]
    else:
        files = [path]

    docs = []
    for p in files:
        data = json.loads(p.read_text(encoding="utf-8"))
        docs.extend(_docs_from_json(data, p.stem))
    return docs


def main(argv) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Evaluate IOC predictions against ground truth.")
    parser.add_argument("predictions", help="Predictions JSON file or directory.")
    parser.add_argument("ground_truth_dir", help="Directory of ground-truth JSON files.")
    parser.add_argument("--output", help="Write the results dict to this JSON file.")
    args = parser.parse_args(argv)

    pred_path = Path(args.predictions)
    gt_dir = Path(args.ground_truth_dir)
    if not pred_path.exists():
        print(f"Predictions path not found: {pred_path}", file=sys.stderr)
        return 1
    if not gt_dir.is_dir():
        print(f"Ground-truth directory not found: {gt_dir}", file=sys.stderr)
        return 1

    predictions = load_predictions(pred_path)
    results = evaluate_corpus(predictions, str(gt_dir))

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Saved results -> {out}")

    print_evaluation_report(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
