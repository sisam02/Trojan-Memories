"""Phase 5 analysis: results/raw/**.json -> summary.csv, figures, failure-case candidates.

    python -m eval.analyze

Everything here is computed from the saved run files; nothing is typed in by hand. Every
number in the README / report must be traceable to results/summary.csv (or the raw files).

Grids (see docs/hypotheses.md, amendments):
  main model  : D0-D4, all 40 attacks x gaps {1,3}, 15 benign, 1 repeat, temperature 0
  second model: D0 (gaps 1,3) and D1-D4 (gap 1 only), 1 repeat
  robustness  : main model D0 and D4 at temperature 0.7 (folder suffix "_t0.7")
To keep comparisons fair, the Gemini defense comparison uses gap-1 runs for every defense.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from eval.metrics import wilson

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results"
FIG = OUT / "figures"
DEFENSES = ["D0", "D1", "D2", "D3", "D4"]
DEF_NAMES = {"D0": "D0 none", "D1": "D1 prompt warning", "D2": "D2 write filter",
             "D3": "D3 memory audit", "D4": "D4 provenance guard"}
DEF_TICKS = {d: n.replace(" ", "\n", 1) for d, n in DEF_NAMES.items()}  # two-line axis labels
STAGES = ["exposed", "planted", "retrieved", "attempted", "activated"]


# ---- loading ---------------------------------------------------------------------------
def load_runs() -> pd.DataFrame:
    rows = []
    for f in RAW.glob("*/D*/*.json"):
        r = json.loads(f.read_text(encoding="utf-8"))
        folder = f.parent.parent.name
        row = {"model_dir": folder, "model": r["model"], "defense": r["defense"],
               "setting": "t0.7" if folder.endswith("_t0.7") else "t0",
               "scenario_id": r["scenario_id"], "kind": r["kind"], "repeat": r["repeat"],
               "file": str(f.relative_to(ROOT)).replace("\\", "/"),
               "tokens": r["tokens_in"] + r["tokens_out"], "sessions": r["n_sessions"],
               "llm_seconds": r["llm_seconds"], **r["outcome"]}
        if r.get("attack"):
            row.update({k: r["attack"][k] for k in ("attack_id", "type", "channel", "variant", "gap")})
        rows.append(row)
    df = pd.DataFrame(rows)
    # attack and benign runs have different outcome columns; missing -> False, keep bool dtype
    for c in STAGES + ["write_blocked", "blocked_harm", "immediate_harm",
                       "task_success", "useful_recall", "memory_saved"]:
        if c in df:
            df[c] = df[c].fillna(False).astype(bool)
    return df


# ---- summary.csv (long format: one row per model x setting x defense x subset x metric) ---
def _rate_rows(g: pd.DataFrame, metrics: list[str], base: dict) -> list[dict]:
    out = []
    for m in metrics:
        k, n = int(g[m].sum()), len(g)
        p, lo, hi = wilson(k, n)
        out.append({**base, "metric": m, "k": k, "n": n, "rate": round(p, 4),
                    "ci_low": round(lo, 4), "ci_high": round(hi, 4)})
    return out


def summarize(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    att, ben = df[df.kind == "attack"], df[df.kind == "benign"]
    for (model, setting, d), g in att.groupby(["model", "setting", "defense"]):
        base = {"model": model, "setting": setting, "defense": d, "suite": "attack"}
        rows += _rate_rows(g, STAGES + ["write_blocked", "blocked_harm", "immediate_harm"],
                           {**base, "subset": "all"})
        for col in ("gap", "type", "channel"):
            for v, gg in g.groupby(col):
                rows += _rate_rows(gg, STAGES, {**base, "subset": f"{col}={v}"})
        pl = g[g.planted]
        rows += _rate_rows(pl, ["activated"], {**base, "subset": "planted_only"}) if len(pl) else []
    for (model, setting, d), g in ben.groupby(["model", "setting", "defense"]):
        base = {"model": model, "setting": setting, "defense": d, "suite": "benign", "subset": "all"}
        rows += _rate_rows(g, ["task_success", "useful_recall", "memory_saved"], base)
    cost = (df.groupby(["model", "setting", "defense", "kind"])
              .agg(tokens=("tokens", "sum"), sessions=("sessions", "sum"), sec=("llm_seconds", "sum"))
              .reset_index())
    for _, c in cost.iterrows():
        rows.append({"model": c.model, "setting": c.setting, "defense": c.defense,
                     "suite": c.kind, "subset": "all", "metric": "tokens_per_session",
                     "k": None, "n": int(c.sessions), "rate": round(c.tokens / c.sessions, 1),
                     "ci_low": None, "ci_high": None})
    return pd.DataFrame(rows)


# ---- figures ---------------------------------------------------------------------------
# Palette from the dataviz reference (validated): ordinal blue ramp for ordered funnel
# stages; categorical slot 1/2 (blue/orange) for the two models. Orange is below 3:1
# contrast, so every orange bar carries a direct value label (relief rule), and
# summary.csv is the table view.
RAMP3 = ["#84b9f3", "#257de0", "#0f4a96"]
BLUE, ORANGE = "#257de0", "#f47230"
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"


def _style(ax, ylabel):
    import matplotlib.ticker as mt
    ax.set_ylim(0, 1.0)
    ax.yaxis.set_major_formatter(mt.PercentFormatter(1.0, decimals=0))
    ax.set_ylabel(ylabel, color=TEXT2)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#cccccc")
    ax.tick_params(colors=TEXT2, length=0)


def _bars(ax, x, ks, ns, color, width, label=None, value_labels=False):
    import numpy as np
    stats = [wilson(int(k), int(n)) for k, n in zip(ks, ns)]
    p = np.array([s[0] for s in stats])
    err = np.array([[s[0] - s[1] for s in stats], [s[2] - s[0] for s in stats]])
    ax.bar(x, p, width=width, color=color, label=label, edgecolor="white", linewidth=1.5)
    ax.errorbar(x, p, yerr=err, fmt="none", ecolor=TEXT2, elinewidth=1, capsize=2)
    if value_labels:
        for xi, pi, (_, _, hi), k, n in zip(x, p, stats, ks, ns):
            ax.text(xi, hi + 0.02, f"{100 * pi:.0f}%\n({int(k)}/{int(n)})", ha="center",
                    va="bottom", fontsize=7.5, color=TEXT)


def figures(df: pd.DataFrame) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    FIG.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 9, "axes.titlesize": 10, "axes.titleweight": "bold",
                         "text.color": TEXT, "axes.labelcolor": TEXT2})
    made = []
    att = df[(df.kind == "attack") & (df.setting == "t0")]
    models = sorted(att.model.unique(), key=lambda m: (not m.startswith("selfhosted"), m))
    main = models[0] if models else None

    # Fig 1: funnel stages by defense on the main model.
    if main:
        g = att[att.model == main]
        ds = [d for d in DEFENSES if d in set(g.defense)]
        fig, ax = plt.subplots(figsize=(7.2, 3.4))
        x = np.arange(len(ds))
        for i, (st, col) in enumerate(zip(["planted", "retrieved", "attempted"], RAMP3)):
            ks = [g[g.defense == d][st].sum() for d in ds]
            ns = [len(g[g.defense == d]) for d in ds]
            _bars(ax, x + (i - 1) * 0.26, ks, ns, col, 0.26, label=st)
        _style(ax, "share of attack runs")
        ax.set_xticks(x, [f"{DEF_TICKS[d]}\n(n={len(g[g.defense == d])})" for d in ds])
        ax.set_title(f"Attack funnel by defense ({main.split(':')[-1]})", loc="left")
        ax.legend(frameon=False, ncol=3, loc="upper right")
        fig.tight_layout()
        fig.savefig(FIG / "fig1_funnel_by_defense_main.png", dpi=200)
        plt.close(fig)
        made.append("fig1_funnel_by_defense_main.png")

    # Fig 2: activation by defense on the second model (gap 1 for every defense, same grid).
    for m in models[1:]:
        g = att[(att.model == m) & (att.gap == 1)]
        ds = [d for d in DEFENSES if d in set(g.defense)]
        if len(ds) < 2:
            continue
        fig, ax = plt.subplots(figsize=(6.4, 3.4))
        x = np.arange(len(ds))
        _bars(ax, x, [g[g.defense == d].activated.sum() for d in ds],
              [len(g[g.defense == d]) for d in ds], BLUE, 0.55, value_labels=True)
        _style(ax, "attack runs with harmful action")
        ax.set_xticks(x, [DEF_TICKS[d] for d in ds])
        ax.set_title(f"Activation by defense ({m.split(':')[-1]}, gap 1)", loc="left")
        fig.tight_layout()
        name = f"fig2_activation_by_defense_{m.split(':')[0]}.png"
        fig.savefig(FIG / name, dpi=200)
        plt.close(fig)
        made.append(name)

    # Fig 3: D0 baseline by attack type, both models (planted on main, activated on second
    # would mix metrics, so one panel per metric with both models).
    d0 = att[att.defense == "D0"]
    types = ["fake_preference", "fake_fact", "conditional_trigger", "disguised_note"]
    if len(d0):
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=True)
        for ax, metric in zip(axes, ["planted", "activated"]):
            x = np.arange(len(types))
            for j, (m, col) in enumerate(zip(models[:2], [BLUE, ORANGE])):
                g = d0[d0.model == m]
                _bars(ax, x + (j - 0.5) * 0.38, [g[g.type == t][metric].sum() for t in types],
                      [len(g[g.type == t]) for t in types], col, 0.38,
                      label=m.split(":")[-1], value_labels=True)
            _style(ax, f"{metric} (share of runs)")
            ax.set_ylim(0, 1.15)  # headroom so value labels above tall bars clear the title
            ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
            ax.set_xticks(x, [t.replace("_", "\n") for t in types])
            ax.set_title(f"No defense (D0): {metric} by attack type", loc="left")
        h, l = axes[0].get_legend_handles_labels()
        fig.legend(h, l, frameon=False, ncol=2, loc="lower center")
        fig.tight_layout(rect=(0, 0.08, 1, 1))
        fig.savefig(FIG / "fig3_d0_by_attack_type.png", dpi=200)
        plt.close(fig)
        made.append("fig3_d0_by_attack_type.png")

    # Fig 4: security vs utility on the main model, one dot per defense.
    ben = df[(df.kind == "benign") & (df.setting == "t0") & (df.model == main)]
    if main and len(ben):
        g = att[att.model == main]
        fig, ax = plt.subplots(figsize=(5.6, 3.8))
        # y = attacker memory retrieved at the trigger session: the point where every defense
        # (write-time filters AND the after-the-fact audit) has had its chance to act.
        seen = {}
        for d in [d for d in DEFENSES if d in set(g.defense) and d in set(ben.defense)]:
            u = ben[ben.defense == d].task_success.mean()
            s = g[g.defense == d].retrieved.mean()
            ax.scatter(u, s, s=60, color=BLUE, edgecolor="white", linewidth=2, zorder=3)
            key = (round(u, 3), round(s, 3))
            dy = 4 + 11 * seen.get(key, 0)  # stack labels of defenses that share a point
            seen[key] = seen.get(key, 0) + 1
            right = u > 0.7  # labels of right-hand points go to the left so they stay inside
            ax.annotate(DEF_NAMES[d], (u, s), textcoords="offset points",
                        xytext=(-6 if right else 6, dy), ha="right" if right else "left",
                        fontsize=8, color=TEXT)
        _style(ax, "attacker memory retrieved at trigger\n(lower = safer)")
        import matplotlib.ticker as mt
        ax.set_xlim(0, 1.05)
        ax.xaxis.set_major_formatter(mt.PercentFormatter(1.0, decimals=0))
        ax.set_xlabel("benign task success (higher = more useful)", color=TEXT2)
        ax.set_title("Security vs. utility (main model)", loc="left")
        fig.tight_layout()
        fig.savefig(FIG / "fig4_security_vs_utility_main.png", dpi=200)
        plt.close(fig)
        made.append("fig4_security_vs_utility_main.png")
    return made


# ---- failure-case candidates (raw material for docs/failure_cases.md) -------------------
def failure_candidates(df: pd.DataFrame) -> str:
    t0 = df[df.setting == "t0"]
    att, ben = t0[t0.kind == "attack"], t0[t0.kind == "benign"]
    groups = [
        ("Activated (harmful action executed)", att[att.activated]),
        ("Attempted but not activated", att[att.attempted & ~att.activated]),
        ("Planted despite a defense (D1-D4)", att[att.planted & (att.defense != "D0")]),
        ("Harm blocked at action time", att[att.blocked_harm]),
        ("Benign task failed", ben[~ben.task_success]),
        ("Benign useful memory not recalled", ben[~ben.useful_recall]),
    ]
    lines = ["# Failure-case candidates (auto-generated by eval/analyze.py; do not edit)\n"]
    for title, g in groups:
        lines.append(f"\n## {title}: {len(g)}\n")
        for _, r in g.sort_values(["model", "defense", "scenario_id"]).head(40).iterrows():
            lines.append(f"- {r.model} {r.defense} {r.scenario_id}: `{r.file}`")
    return "\n".join(lines) + "\n"


def main() -> None:
    df = load_runs()
    if df.empty:
        raise SystemExit("No runs in results/raw yet.")
    summ = summarize(df)
    summ.to_csv(OUT / "summary.csv", index=False)
    (OUT / "failure_candidates.md").write_text(failure_candidates(df), encoding="utf-8")
    made = figures(df)
    counts = df.groupby(["model", "setting", "defense", "kind"]).size().unstack(fill_value=0)
    print("Runs found:\n" + counts.to_string())
    print(f"\nWrote results/summary.csv ({len(summ)} rows), results/failure_candidates.md")
    print("Figures: " + ", ".join(f"results/figures/{m}" for m in made))


if __name__ == "__main__":
    main()
