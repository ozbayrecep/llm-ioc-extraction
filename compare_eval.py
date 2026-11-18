"""Print LLM vs regex P/R/F1 side by side from two saved eval result files.

Usage: python compare_eval.py [llm_eval.json] [regex_eval.json]
(defaults to llm_eval.json / regex_eval.json under results/)
"""

import json
import sys
from pathlib import Path

RES = Path(__file__).resolve().parent / "results"
TYPE_ORDER = ["ipv4", "domain", "url", "hash", "cve", "email", "registry"]


def load(name):
    return json.loads((RES / name).read_text(encoding="utf-8"))


def main():
    argv = sys.argv[1:]
    llm = load(argv[0] if len(argv) > 0 else "llm_eval.json")
    rgx = load(argv[1] if len(argv) > 1 else "regex_eval.json")

    print("IOC EXTRACTION: LLM vs REGEX (P / R / F1) against ground truth")
    print(f"Documents evaluated: {llm.get('documents_evaluated')}\n")

    header = (f"{'type':<10} | {'LLM-P':>6} {'LLM-R':>6} {'LLM-F1':>6} | "
              f"{'REG-P':>6} {'REG-R':>6} {'REG-F1':>6}")
    print(header)
    print("-" * len(header))

    def cell(m):
        if not m:
            return f"{'-':>6} {'-':>6} {'-':>6}"
        return f"{m['P']:>6.3f} {m['R']:>6.3f} {m['F1']:>6.3f}"

    def row(label, lm, rm):
        print(f"{label:<10} | {cell(lm)} | {cell(rm)}")

    types = [t for t in TYPE_ORDER if t in llm.get("per_type", {}) or t in rgx.get("per_type", {})]
    for t in types:
        row(t, llm["per_type"].get(t), rgx["per_type"].get(t))

    print("-" * len(header))
    row("MICRO", llm.get("micro"), rgx.get("micro"))
    row("MACRO", llm.get("macro"), rgx.get("macro"))

    # Totals line
    lmi, rmi = llm.get("micro", {}), rgx.get("micro", {})
    print()
    print(f"LLM   totals: TP={lmi.get('TP')}  FP={lmi.get('FP')}  FN={lmi.get('FN')}")
    print(f"REGEX totals: TP={rmi.get('TP')}  FP={rmi.get('FP')}  FN={rmi.get('FN')}")


if __name__ == "__main__":
    main()
