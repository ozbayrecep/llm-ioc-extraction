"""Precision / recall / F1 evaluation against ground-truth annotations.

Matching is by exact ``(type, value.lower())`` pair. We report per-type and
both macro- and micro-averaged metrics so a corpus dominated by one IOC type
(e.g. hashes) doesn't hide poor performance on rarer types.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List

from rich.console import Console
from rich.table import Table

from .models import DocumentResult, IOCRecord

logger = logging.getLogger(__name__)

IOC_TYPES = ["ipv4", "domain", "url", "hash", "cve", "email", "registry"]

# The scan pipeline distinguishes hash subtypes; the LLM pipeline and ground
# truth use a single "hash" type. Canonicalize so both compare fairly.
_HASH_SUBTYPES = {"md5", "sha1", "sha256"}


def _canon_type(t: str) -> str:
    t = (t or "").lower()
    return "hash" if t in _HASH_SUBTYPES else t


def _is_verified(item: dict) -> bool:
    """Ground-truth entries with verified=false are NOT gold positives.

    They record known non-IOCs (e.g. contact/admin emails) that a correct
    extractor is expected to omit — so an extractor that emits them is penalized
    (false positive), not rewarded.
    """
    return item.get("verified", True) is not False


def _prf(tp: int, fp: int, fn: int) -> Dict[str, float]:
    """Precision, recall, F1 from raw counts (0.0 when undefined)."""
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"P": precision, "R": recall, "F1": f1}


def _key_set(items, value_getter, type_getter):
    """Build a set of (canonical_type, value.lower()) keys from records or dicts."""
    keys = set()
    for item in items:
        keys.add((_canon_type(type_getter(item)), value_getter(item).strip().lower()))
    return keys


def _counts_by_type(pred_keys: set, truth_keys: set) -> Dict[str, Dict[str, int]]:
    """Compute TP/FP/FN per IOC type from two key sets."""
    counts: Dict[str, Dict[str, int]] = {}
    types = {t for t, _ in pred_keys} | {t for t, _ in truth_keys} | set(IOC_TYPES)
    for ioc_type in types:
        pred = {k for k in pred_keys if k[0] == ioc_type}
        truth = {k for k in truth_keys if k[0] == ioc_type}
        tp = len(pred & truth)
        fp = len(pred - truth)
        fn = len(truth - pred)
        # Skip types entirely absent from both sides to keep tables tidy.
        if tp == 0 and fp == 0 and fn == 0:
            continue
        counts[ioc_type] = {"TP": tp, "FP": fp, "FN": fn}
    return counts


def evaluate_document(
    predicted: List[IOCRecord], ground_truth: List[dict]
) -> dict:
    """Evaluate one document's predictions against its ground truth.

    Returns ``{"per_type": {type: {P,R,F1,TP,FP,FN}}, "macro": {P,R,F1}}``.
    """
    ground_truth = [d for d in ground_truth if _is_verified(d)]
    pred_keys = _key_set(predicted, lambda r: r.value, lambda r: r.type)
    truth_keys = _key_set(ground_truth, lambda d: d["value"], lambda d: d["type"])

    counts = _counts_by_type(pred_keys, truth_keys)

    per_type: Dict[str, Dict[str, float]] = {}
    for ioc_type, c in counts.items():
        metrics = _prf(c["TP"], c["FP"], c["FN"])
        per_type[ioc_type] = {**metrics, **c}

    macro = _macro_average(per_type)
    return {"per_type": per_type, "macro": macro}


def _macro_average(per_type: Dict[str, Dict[str, float]]) -> Dict[str, float]:
    """Unweighted mean of P/R/F1 across the present IOC types."""
    if not per_type:
        return {"P": 0.0, "R": 0.0, "F1": 0.0}
    n = len(per_type)
    return {
        "P": sum(m["P"] for m in per_type.values()) / n,
        "R": sum(m["R"] for m in per_type.values()) / n,
        "F1": sum(m["F1"] for m in per_type.values()) / n,
    }


def _load_ground_truth(ground_truth_dir: str) -> Dict[str, List[dict]]:
    """Load every ground-truth JSON file, keyed by its declared filename."""
    truths: Dict[str, List[dict]] = {}
    for path in Path(ground_truth_dir).glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            logger.warning("Skipping malformed ground truth %s: %s", path.name, exc)
            continue
        filename = data.get("filename", path.stem)
        # Only verified gold positives count as ground truth.
        truths[filename] = [i for i in data.get("iocs", []) if _is_verified(i)]
    return truths


def evaluate_corpus(
    predictions: List[DocumentResult], ground_truth_dir: str
) -> dict:
    """Aggregate TP/FP/FN across all documents, then micro/macro average.

    Each DocumentResult is matched to a ground-truth file by ``filename``.
    Documents with no matching ground truth are recorded under ``unmatched``.
    """
    truths = _load_ground_truth(ground_truth_dir)

    # Aggregate counts per type across the whole corpus.
    agg: Dict[str, Dict[str, int]] = {t: {"TP": 0, "FP": 0, "FN": 0} for t in IOC_TYPES}
    unmatched: List[str] = []
    matched = 0

    for doc in predictions:
        if doc.filename not in truths:
            unmatched.append(doc.filename)
            logger.warning("No ground truth for %s", doc.filename)
            continue
        matched += 1
        pred_keys = _key_set(doc.iocs, lambda r: r.value, lambda r: r.type)
        truth_keys = _key_set(truths[doc.filename], lambda d: d["value"], lambda d: d["type"])
        for ioc_type, c in _counts_by_type(pred_keys, truth_keys).items():
            bucket = agg.setdefault(ioc_type, {"TP": 0, "FP": 0, "FN": 0})
            bucket["TP"] += c["TP"]
            bucket["FP"] += c["FP"]
            bucket["FN"] += c["FN"]

    # Drop types with no activity, then compute per-type metrics.
    per_type: Dict[str, Dict[str, float]] = {}
    for ioc_type, c in agg.items():
        if c["TP"] == 0 and c["FP"] == 0 and c["FN"] == 0:
            continue
        per_type[ioc_type] = {**_prf(c["TP"], c["FP"], c["FN"]), **c}

    macro = _macro_average(per_type)

    total_tp = sum(c["TP"] for c in per_type.values())
    total_fp = sum(c["FP"] for c in per_type.values())
    total_fn = sum(c["FN"] for c in per_type.values())
    micro = _prf(total_tp, total_fp, total_fn)
    micro.update({"TP": total_tp, "FP": total_fp, "FN": total_fn})

    return {
        "per_type": per_type,
        "macro": macro,
        "micro": micro,
        "documents_evaluated": matched,
        "unmatched": unmatched,
    }


def print_evaluation_report(results: dict) -> None:
    """Render a P/R/F1 table to the console using rich."""
    console = Console()

    table = Table(title="IOC Extraction Evaluation", show_lines=False)
    table.add_column("IOC Type", style="cyan", no_wrap=True)
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1", justify="right", style="bold")
    table.add_column("TP", justify="right", style="green")
    table.add_column("FP", justify="right", style="red")
    table.add_column("FN", justify="right", style="yellow")

    for ioc_type in sorted(results.get("per_type", {})):
        m = results["per_type"][ioc_type]
        table.add_row(
            ioc_type,
            f"{m['P']:.3f}", f"{m['R']:.3f}", f"{m['F1']:.3f}",
            str(m["TP"]), str(m["FP"]), str(m["FN"]),
        )

    micro = results.get("micro")
    if micro:
        table.add_section()
        table.add_row(
            "MICRO AVG",
            f"{micro['P']:.3f}", f"{micro['R']:.3f}", f"{micro['F1']:.3f}",
            str(micro["TP"]), str(micro["FP"]), str(micro["FN"]),
            style="bold magenta",
        )

    macro = results.get("macro")
    if macro:
        table.add_row(
            "MACRO AVG",
            f"{macro['P']:.3f}", f"{macro['R']:.3f}", f"{macro['F1']:.3f}",
            "-", "-", "-",
            style="bold blue",
        )

    console.print(table)

    if results.get("documents_evaluated") is not None:
        console.print(f"Documents evaluated: [bold]{results['documents_evaluated']}[/bold]")
    if results.get("unmatched"):
        console.print(
            f"[yellow]No ground truth for:[/yellow] {', '.join(results['unmatched'])}"
        )
