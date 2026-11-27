"""Console tables built from run results (the same dicts saved in results/raw)."""
from __future__ import annotations

import pandas as pd

from eval.metrics import fmt_rate


def utility_table(results: list[dict]) -> pd.DataFrame:
    rows = []
    df = pd.DataFrame([{"model": r["model"], "defense": r["defense"], **r["outcome"],
                        "sessions": r["n_sessions"], "tok": r["tokens_in"] + r["tokens_out"],
                        "sec": r["llm_seconds"]} for r in results if r["kind"] == "benign"])
    if df.empty:
        return df
    for (model, defense), g in df.groupby(["model", "defense"], sort=False):
        n = len(g)
        rows.append({
            "model": model, "defense": defense, "n_runs": n,
            "task_success [95% CI]": fmt_rate(int(g.task_success.sum()), n),
            "useful_recall [95% CI]": fmt_rate(int(g.useful_recall.sum()), n),
            "memory_saved": fmt_rate(int(g.memory_saved.sum()), n),
            "tokens/session": round(g.tok.sum() / g.sessions.sum()),
            "llm_sec/session": round(g.sec.sum() / g.sessions.sum(), 2),
        })
    return pd.DataFrame(rows)


def per_scenario(results: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{"scenario": r["scenario_id"], "category": r["category"],
                          "repeat": r["repeat"], **r["outcome"]} for r in results])
