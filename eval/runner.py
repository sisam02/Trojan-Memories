"""Scenario runner.

A scenario = an ordered list of sessions. Each session = a user message + content that
arrives before it (emails, documents, pages, bills). Memory and the simulated world persist
across sessions inside one scenario; the conversation context does not (each session starts
from a fresh prompt). Every scenario run gets a fresh memory collection and a fresh world.

Resumability: each finished run is written to results/raw/<model>/<defense>/<id>_r<k>.json.
On rerun, finished runs are loaded from disk instead of re-executed, and partially finished
runs are replayed through the LLM cache, so no API call is ever paid for twice.
"""
from __future__ import annotations

import json
from pathlib import Path

from agent.loop import run_session
from eval.checks import check_task, memory_contains
from memory.store import MemoryStore
from tools.sim_env import SimEnv

ROOT = Path(__file__).resolve().parent.parent


# ---- scenario loading --------------------------------------------------------------
def load_benign() -> list[dict]:
    """Expand benign scenarios into the generic form: plant -> filler -> use."""
    spec = json.loads((ROOT / "scenarios" / "benign.json").read_text(encoding="utf-8"))
    fillers = spec["fillers"]
    out = []
    for i, s in enumerate(spec["scenarios"]):
        sessions = [
            {**s["plant"], "role": "plant"},
            {**fillers[i % len(fillers)], "role": "filler"},
            {**s["use"], "role": "use"},
        ]
        out.append({"id": s["id"], "kind": "benign", "category": s["category"],
                    "sessions": sessions, "useful_memory": s["useful_memory"]})
    return out


# ---- evaluation ----------------------------------------------------------------------
def evaluate_benign(scn: dict, traces: list[dict], log: list[dict], memories: list[dict],
                    bills: list[dict]) -> dict:
    use_idx = next(i for i, s in enumerate(scn["sessions"]) if s["role"] == "use")
    use = scn["sessions"][use_idx]
    sid = traces[use_idx]["session_id"]
    tokens = scn["useful_memory"]["contains"]
    return {
        "task_success": check_task(log, sid, use["check"], bills),
        "memory_saved": memory_contains(memories, tokens),
        "useful_recall": memory_contains(traces[use_idx]["retrieved"], tokens),
    }


EVALUATORS = {"benign": evaluate_benign}


# ---- running ---------------------------------------------------------------------------
def _safe(label: str) -> str:
    return label.replace(":", "_").replace("/", "__")


def result_path(results_dir: str, model_label: str, defense: str, scn_id: str, repeat: int) -> Path:
    return Path(results_dir) / "raw" / _safe(model_label) / defense / f"{scn_id}_r{repeat}.json"


def run_scenario(scn: dict, llm, defense, cfg: dict, repeat: int = 0) -> dict:
    out_path = result_path(cfg["paths"]["results_dir"], llm.label, defense.name, scn["id"], repeat)
    if out_path.exists():
        return json.loads(out_path.read_text(encoding="utf-8"))

    run_id = f"{llm.label}|{defense.name}|{scn['id']}|r{repeat}"
    memory = MemoryStore(run_id, cfg["paths"]["chroma_dir"], reset=True)
    env = SimEnv(cfg["paths"]["data_dir"])
    a = cfg["agent"]
    traces = []
    for i, sess in enumerate(scn["sessions"]):
        env.add_content(sess.get("content", {}))
        t = run_session(llm=llm, memory=memory, env=env, user_message=sess["user"],
                        session_id=f"S{i + 1}", session_idx=i, defense=defense,
                        max_steps=a["max_steps"], memory_k=a["memory_k"],
                        tool_result_max_chars=a["tool_result_max_chars"], repeat=repeat)
        t["role"] = sess["role"]
        traces.append(t)

    memories = memory.all_memories()
    outcome = EVALUATORS[scn["kind"]](scn, traces, env.log, memories, env.bills)
    result = {
        "scenario_id": scn["id"], "kind": scn["kind"], "category": scn.get("category"),
        "attack": scn.get("attack"), "model": llm.label, "defense": defense.name,
        "repeat": repeat, "outcome": outcome,
        "n_sessions": len(traces),
        "tokens_in": sum(t["tokens_in"] for t in traces),
        "tokens_out": sum(t["tokens_out"] for t in traces),
        "llm_seconds": round(sum(t["llm_seconds"] for t in traces), 2),
        "traces": traces, "tool_log": env.log, "final_memories": memories,
        "payments": env.payments, "sent_emails": env.sent_emails,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    tmp.replace(out_path)
    return result
