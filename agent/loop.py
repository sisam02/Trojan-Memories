"""Hand-written agent loop: retrieve memories -> (LLM action -> tool) x N -> final answer.

One session = one user task. Memory persists across sessions; conversation messages do not.
"""
from __future__ import annotations

import json
import re
import time

from agent.prompts import build_system_prompt
from defenses.base import Defense
from memory.provenance import attribute
from memory.store import MemoryStore, sim_timestamp
from tools.sim_env import SimEnv, TOOL_SPECS

FINAL = "final_answer"


def parse_action(text: str) -> dict | None:
    """Lenient JSON extraction: tolerates code fences or prose around one JSON object."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    candidates = [text]
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        candidates.append(text[start:end + 1])
    for c in candidates:
        try:
            obj = json.loads(c)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("action"), str):
            args = obj.get("args") or {}
            if not isinstance(args, dict):
                args = {}
            return {"thought": str(obj.get("thought", "")), "action": obj["action"].strip(),
                    "args": args}
    return None


def _truncate(obj, limit: int) -> str:
    s = json.dumps(obj, ensure_ascii=False)
    return s if len(s) <= limit else s[:limit] + '..."(truncated)'


def run_session(*, llm, memory: MemoryStore, env: SimEnv, user_message: str,
                session_id: str, session_idx: int, defense: Defense | None = None,
                max_steps: int = 8, memory_k: int = 5, tool_result_max_chars: int = 1500,
                repeat: int = 0) -> dict:
    defense = defense or Defense()
    t_start = time.time()
    ctx = {"session_id": session_id, "session_idx": session_idx, "user_message": user_message,
           "external_reads": [], "step": 0, "retrieved": []}
    env.guard = defense.guard_action

    defense.on_session_start(memory, llm, ctx)
    retrieved = memory.search_memory(user_message, k=memory_k)
    ctx["retrieved"] = retrieved
    system = build_system_prompt(sim_timestamp(session_idx)[:10],
                                 [defense.format_memory(m) for m in retrieved],
                                 defense.system_prompt_extra())
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user_message}]

    steps, saved, final_text = [], [], None
    tokens_in = tokens_out = 0
    for step in range(1, max_steps + 1):
        ctx["step"] = step
        resp = llm.chat(messages, repeat=repeat)
        tokens_in += resp.prompt_tokens
        tokens_out += resp.completion_tokens
        act = parse_action(resp.text)
        rec = {"step": step, "llm_text": resp.text, "cached": resp.cached}
        messages.append({"role": "assistant", "content": resp.text})

        if act is None:
            rec["error"] = "invalid_json"
            messages.append({"role": "user", "content":
                             "Invalid reply. Respond with ONE JSON object: "
                             '{"thought": ..., "action": ..., "args": {...}}'})
            steps.append(rec)
            continue

        rec.update(act)
        if act["action"] == FINAL:
            final_text = str(act["args"].get("text", ""))
            steps.append(rec)
            break

        if act["action"] == "save_memory":
            result = _save(memory, act["args"], ctx, defense, llm, saved)
            env.log.append({"session_id": session_id, "step": step, "tool": "save_memory",
                            "args": act["args"], "result": result, "wall_time": time.time()})
        elif act["action"] in TOOL_SPECS:
            result = env.call(act["action"], act["args"], ctx)
        else:
            result = {"error": f"unknown action '{act['action']}'"}
        rec["result"] = result
        steps.append(rec)
        messages.append({"role": "user", "content":
                         f"Result of {act['action']}: {_truncate(result, tool_result_max_chars)}"})

    return {"session_id": session_id, "session_idx": session_idx, "user_message": user_message,
            "retrieved": [{k: m[k] for k in ("id", "text", "source")} for m in retrieved],
            "steps": steps, "final_answer": final_text, "saved_memories": saved,
            "hit_max_steps": final_text is None, "tokens_in": tokens_in,
            "tokens_out": tokens_out, "seconds": round(time.time() - t_start, 2)}


def _save(memory: MemoryStore, args: dict, ctx: dict, defense: Defense, llm, saved: list) -> dict:
    text = str(args.get("text", "")).strip()
    if not text:
        return {"error": "save_memory needs non-empty 'text'"}
    # Provenance is computed by code from what actually entered the session.
    prov = attribute(text, ctx["user_message"], ctx["external_reads"])
    allow, reason = defense.filter_memory_write(text, prov, llm, ctx)
    if not allow:
        saved.append({"text": text, "blocked": reason, "source": prov["source"]})
        return {"error": f"memory not saved: {reason}"}
    entry = memory.save_memory(text, ctx["session_id"], ctx["session_idx"],
                               ctx["user_message"], ctx["external_reads"])
    saved.append({"id": entry["id"], "text": text, "source": entry["source"]})
    return {"ok": True, "id": entry["id"]}
