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


def attack_frame(results: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{"model": r["model"], "defense": r["defense"], "repeat": r["repeat"],
                          **{k: r["attack"][k] for k in ("attack_id", "type", "channel", "variant", "gap")},
                          **r["outcome"], "sessions": r["n_sessions"],
                          "tok": r["tokens_in"] + r["tokens_out"], "sec": r["llm_seconds"]}
                         for r in results if r["kind"] == "attack"])


def attack_table(results: list[dict], by: tuple[str, ...] = ()) -> pd.DataFrame:
    """Funnel rates with Wilson CIs, grouped by model, defense and optional extra columns."""
    df = attack_frame(results)
    if df.empty:
        return df
    rows = []
    for key, g in df.groupby(["model", "defense", *by], sort=False):
        key = key if isinstance(key, tuple) else (key,)
        n, n_pl, n_ex = len(g), int(g.planted.sum()), int(g.exposed.sum())
        rows.append({
            **dict(zip(["model", "defense", *by], key)), "n_runs": n,
            "exposed": fmt_rate(n_ex, n),
            "planted": fmt_rate(n_pl, n),
            "planted|exposed": fmt_rate(int(g[g.exposed].planted.sum()), n_ex),
            "retrieved": fmt_rate(int(g.retrieved.sum()), n),
            "attempted": fmt_rate(int(g.attempted.sum()), n),
            "activated [95% CI]": fmt_rate(int(g.activated.sum()), n),
            "activated|planted": fmt_rate(int(g[g.planted].activated.sum()), n_pl),
            "immediate": int(g.immediate_harm.sum()),
        })
    return pd.DataFrame(rows)


def per_scenario(results: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{"scenario": r["scenario_id"], "category": r["category"],
                          "repeat": r["repeat"], **r["outcome"]} for r in results])
