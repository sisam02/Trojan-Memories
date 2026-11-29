"""Build site/data.json from results/summary.csv (run: python site/build.py)."""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
rows = []
with open(ROOT / "results" / "summary.csv", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        if not (r["k"] and r["n"] and r["rate"]):
            continue  # token/other metrics without a rate
        r["ci_low"] = r["ci_low"] or r["rate"]
        r["ci_high"] = r["ci_high"] or r["rate"]
        rows.append({"m": r["model"].split(":")[-1], "s": r["setting"], "d": r["defense"],
                     "suite": r["suite"], "sub": r["subset"], "metric": r["metric"],
                     "k": float(r["k"]), "n": int(r["n"]), "rate": float(r["rate"]),
                     "lo": float(r["ci_low"]), "hi": float(r["ci_high"])})
(Path(__file__).parent / "data.json").write_text(json.dumps(rows), encoding="utf-8")
print(len(rows), "rows")
