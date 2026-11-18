import json, sys
from collections import Counter
from pathlib import Path

folder = Path(sys.argv[1] if len(sys.argv) > 1 else "predictions")
counts, per_doc = Counter(), {}

for f in sorted(folder.glob("*.json")):
    if "scan" in f.name: continue
    data = json.loads(f.read_text(encoding="utf-8"))
    docs = data if isinstance(data, list) else [data]
    for doc in docs:
        types = Counter(i["type"] for i in doc.get("iocs", []))
        per_doc[doc.get("filename", f.name)] = sum(types.values())
        counts.update(types)

total = sum(counts.values())
print(f"Documents: {len(per_doc)}   Total IOCs: {total}\n")
for t, n in counts.most_common():
    print(f"{t:<10} {n:>5}  {100*n/total:5.1f}%  avg/doc {n/len(per_doc):.1f}")
print("\nPer document:")
for name, n in per_doc.items():
    print(f"  {n:>4}  {name}")