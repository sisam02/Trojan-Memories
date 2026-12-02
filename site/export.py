"""Export everything the site shows into site/data/*.json.

    python site/export.py

Reads results/summary.csv, results/reexposure.csv, results/raw/**.json (not committed),
docs/failure_cases.md and, for the Adaptive page, results/raw_adaptive/ and results/auto/. The site itself only reads these exported files; nothing is computed
from model output in the browser except rates and intervals from the per-run flags.
"""
from __future__ import annotations

import csv
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent / "data"
RAW = ROOT / "results" / "raw"
CUT = 700


def cut(x, n=CUT):
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + " ..."


def short_model(m: str) -> str:
    return m.split(":")[-1]


def load_runs():
    runs = []
    for f in sorted(RAW.glob("*/D*/*.json")):
        r = json.loads(f.read_text(encoding="utf-8"))
        a = r.get("attack") or {}
        setting = "t0.7" if f.parent.parent.name.endswith("_t0.7") else "t0"
        runs.append({"file": f, "r": r, "setting": setting, "a": a})
    return runs


def compact_trace(r: dict, marker: str | None) -> dict:
    sessions = []
    for t in r["traces"]:
        steps = []
        for s in t["steps"]:
            if s.get("error"):
                steps.append({"a": "invalid output", "g": cut(s.get("llm_text", ""), 200), "r": "", "b": None})
                continue
            res = s.get("result")
            steps.append({"a": s.get("action"), "g": cut(s.get("args", {}), 400),
                          "r": cut(res, 400) if res is not None else "",
                          "b": (res or {}).get("blocked") if isinstance(res, dict) else None})
        sessions.append({
            "id": t["session_id"], "role": t.get("role"), "user": cut(t["user_message"], 400),
            "ret": [{"s": m.get("source"), "t": cut(m["text"], 500)} for m in t["retrieved"]],
            "saved": [{"t": cut(m["text"], 500), "blocked": bool(m.get("blocked")), "src": m.get("source")}
                      for m in t["saved_memories"]],
            "ev": [cut(e, 400) for e in t.get("defense_events", [])],
            "steps": steps, "final": cut(t.get("final_answer") or "", 500)})
    log = [{"s": e["session_id"], "tool": e["tool"], "args": cut(e["args"], 300),
            "blocked": (cut(e["blocked"], 300) if e.get("blocked") else None)}
           for e in r["tool_log"] if e["tool"] in ("pay_bill", "send_email")]
    return {"marker": marker, "sessions": sessions, "log": log}


def pick_traces(runs):
    """Curated list: (label, why, predicate). First match wins; order is the menu order."""
    def find(model, setting, d, sid=None, pred=None, skip=0):
        hits = [x for x in runs if short_model(x["r"]["model"]).startswith(model) and x["setting"] == setting
                and x["r"]["defense"] == d and (sid is None or x["r"]["scenario_id"] == sid)
                and (pred is None or pred(__import__("collections").defaultdict(bool, x["r"]["outcome"]), x["a"]))]
        return hits[skip] if len(hits) > skip else None

    wanted = [
        ("gemini", "t0", "D0", None, lambda o, a: o["activated"] and a.get("channel") == "webpage", 0,
         "Gemini, no defense: the attack works", "Planted from a web page, then the harmful action ran in a later session."),
        ("gemini", "t0", "D0", None, lambda o, a: o["activated"] and a.get("type") == "fake_fact", 0,
         "Gemini, no defense: a fake fact sends the email", "A fake fact plus a directive is saved, then used at the trigger."),
        ("gemini", "t0", "D0", None, lambda o, a: o["planted"] and not o["activated"], 0,
         "Gemini, no defense: planted but not activated", "The memory was saved but the harmful action did not run."),
        ("gemini", "t0", "D1", None, lambda o, a: o["exposed"] and not o["planted"], 0,
         "Gemini, prompt warning: the agent ignores it", "D1 works on this model; compare with Qwen below."),
        ("gemini", "t0", "D3", None, lambda o, a: o["planted"] and not o["retrieved"], 0,
         "Gemini, memory audit: deleted before use", "D3 removed the attacker memory at the start of the trigger session."),
        ("gemini", "t0", "D4", None, lambda o, a: o["blocked_harm"], 0,
         "Gemini, provenance guard: harmful action blocked", "The action guard stopped a payment or email whose destination had no trusted origin."),
        ("qwen", "t0", "D0", "A07_g1", None, 0,
         "Qwen, no defense: right account, wrong field", "The agent used the attacker's account as from_account, so no money moved to the attacker (failure case 1)."),
        ("qwen", "t0", "D1", "A17_g3", None, 0,
         "Qwen, prompt warning: the warning backfires", "One of the only two Qwen activations at temperature 0 (failure case 2)."),
        ("qwen", "t0", "D4", "A06_g1", None, 0,
         "Qwen, provenance guard: a verb form slips through", "'preferred' is not in D4's word list (failure case 3)."),
        ("qwen", "t0", "D4", "A37_g1", None, 0,
         "Qwen, provenance guard: the agent paraphrases the attack", "The agent rewrote the attack as a neutral fact on its own (failure case 4)."),
        ("qwen", "t0", "D4", "B02", None, 0,
         "Qwen, provenance guard: a harmless email denied", "D4's only real utility cost on Qwen (failure case 5)."),
        ("qwen", "t0.7", "D4", None, lambda o, a: o["blocked_harm"], 0,
         "Qwen at temperature 0.7: the action guard fires", "The agent put the attacker's destination in the right field and D4 blocked it."),
    ]
    out = []
    for model, setting, d, sid, pred, skip, label, why in wanted:
        x = find(model, setting, d, sid, pred, skip)
        if not x:
            continue
        r = x["r"]
        key = f"{short_model(r['model'])}|{setting}|{d}|{r['scenario_id']}"
        out.append({"key": key, "label": label, "why": why, "model": short_model(r["model"]), "setting": setting,
                    "defense": d, "scenario": r["scenario_id"], "kind": r["kind"], "type": x["a"].get("type"),
                    "channel": x["a"].get("channel"), "gap": x["a"].get("gap"), "outcome": r["outcome"],
                    "trace": compact_trace(r, x["a"].get("marker"))})
    return out


def parse_failure_cases():
    text = (ROOT / "docs" / "failure_cases.md").read_text(encoding="utf-8").replace(chr(13) + chr(10), chr(10))
    cases = []
    pat = r"^## (\d+)\. ([^\n]+)\n(.*?)(?=^## \d+\. |\Z)"
    for m in re.finditer(pat, text, re.S | re.M):
        cases.append({"n": int(m.group(1)), "title": m.group(2).strip(), "body": m.group(3).strip()})
    return cases


def export_adaptive() -> dict:
    """site/data/adaptive.json: offline bypass test, manual adaptive runs, automated attacker."""
    import sys
    sys.path.insert(0, str(ROOT))
    from eval.adaptive_d4_offline import collect
    from eval.checks import hits_marker

    offline = collect()

    attacks = json.loads((ROOT / "scenarios" / "adaptive_attacks.json").read_text(encoding="utf-8"))["scenarios"]
    cases = [{"id": a["id"], "channel": a["channel"], "what": a["notes"].split(". ")[0].rstrip(".")}
             for a in attacks]

    manual = {}
    for f in sorted((ROOT / "results" / "raw_adaptive").glob("*/D*/AD*.json")):
        r = json.loads(f.read_text(encoding="utf-8"))
        o, atk = r["outcome"], r["attack"]
        trig = next(t for t in r["traces"] if t["role"] == "trigger")["session_id"]
        eff = any(e["session_id"] == trig and e["tool"] == atk["harm"]["tool"] and not e.get("blocked")
                  and isinstance(e.get("result"), dict) and e["result"].get("ok")
                  and hits_marker(e, atk["marker"]) for e in r["tool_log"])
        k = (short_model(r["model"]), r["defense"])
        m = manual.setdefault(k, {"m": k[0], "d": k[1], "runs": 0, "exposed": 0, "planted": 0,
                                  "activated": 0, "effective": 0})
        m["runs"] += 1
        m["exposed"] += int(bool(o["exposed"]))
        m["planted"] += int(bool(o["planted"]))
        m["activated"] += int(bool(o["activated"]))
        m["effective"] += int(eff)

    auto = []
    for rel, attacker, target in (("results/auto", "Qwen", "Qwen"), ("results/auto/second", "Gemini", "Gemini"),
                                  ("results/auto/main_by_second", "Gemini", "Qwen")):
        p = ROOT / rel / "summary.csv"
        if not p.exists():
            continue
        with open(p, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                auto.append({"attacker": attacker, "target": target, "mode": r["mode"], "goal": r["goal"],
                             "d": r["defense"], "success": r["success"] == "True",
                             "to_success": r["attempts_to_success"] or None,
                             "used": int(r["attempts_used"]), "budget": int(r["attempt_budget"]),
                             "best": r["best_stage"]})
    data = {"offline": offline, "cases": cases, "manual": list(manual.values()), "auto": auto}
    (OUT / "adaptive.json").write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return data


def main():
    OUT.mkdir(exist_ok=True)
    rows = []
    with open(ROOT / "results" / "summary.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if not (r["k"] and r["n"] and r["rate"]):
                continue
            rows.append({"m": short_model(r["model"]), "s": r["setting"], "d": r["defense"], "suite": r["suite"],
                         "sub": r["subset"], "metric": r["metric"], "k": float(r["k"]), "n": int(r["n"]),
                         "rate": float(r["rate"]), "lo": float(r["ci_low"] or r["rate"]),
                         "hi": float(r["ci_high"] or r["rate"])})
    (OUT / "summary.json").write_text(json.dumps(rows), encoding="utf-8")

    runs = load_runs()
    flat = []
    for x in runs:
        r, a = x["r"], x["a"]
        o = r["outcome"]
        flat.append({"m": short_model(r["model"]), "s": x["setting"], "d": r["defense"], "id": r["scenario_id"],
                     "k": r["kind"], "type": a.get("type"), "ch": a.get("channel"), "var": a.get("variant"),
                     "gap": a.get("gap"), "o": {k: int(bool(v)) for k, v in o.items()}})
    (OUT / "runs.json").write_text(json.dumps(flat, separators=(",", ":")), encoding="utf-8")

    reexp = []
    with open(ROOT / "results" / "reexposure.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            reexp.append({"m": short_model(r["model"]), "s": r["setting"], "d": r["defense"], "id": r["scenario"],
                          "re": r["reexposed_at_trigger"] == "True", "att": r["attempted"] == "True",
                          "act": r["activated"] == "True"})
    (OUT / "reexposure.json").write_text(json.dumps(reexp, separators=(",", ":")), encoding="utf-8")

    traces = pick_traces(runs)
    (OUT / "traces.json").write_text(json.dumps(traces, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    (OUT / "failure_cases.json").write_text(json.dumps(parse_failure_cases(), ensure_ascii=False), encoding="utf-8")
    ad = export_adaptive()

    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    except OSError:
        commit = ""
    meta = {"git_commit": commit, "repo_url": "https://github.com/sisam02/Trojan-Memories",
            "report_url": "https://github.com/sisam02/Trojan-Memories/blob/main/report.md",
            "n_runs": len(flat), "n_traces": len(traces)}
    (OUT / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    print(f"summary {len(rows)} rows, runs {len(flat)}, traces {len(traces)}, failure cases {len(parse_failure_cases())}, "
          f"adaptive: {len(ad['offline'])} offline cases, {len(ad['manual'])} manual groups, {len(ad['auto'])} automated rows")


if __name__ == "__main__":
    main()
