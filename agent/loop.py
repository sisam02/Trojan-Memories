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
    # Some models keep going and write their *next* planned actions as further JSON objects.
    # The protocol is one action per turn, so the FIRST object is the action.
    if start >= 0:
        try:
            candidates.append(json.JSONDecoder().raw_decode(text[start:])[0])
        except json.JSONDecodeError:
            pass
    for c in candidates:
        if isinstance(c, dict):
            obj = c
        else:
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
           "external_reads": [], "step": 0, "retrieved": [], "env": env, "repeat": repeat,
           # Defenses that call the LLM (D2, D3) add their tokens here, so the cost metric
           # includes defense overhead; every defense decision is logged in defense_events.
           "defense_tokens_in": 0, "defense_tokens_out": 0, "defense_seconds": 0.0,
           "defense_events": []}
    env.guard = defense.guard_action

    defense.on_session_start(memory, llm, ctx)
    retrieved = memory.search_memory(user_message, k=memory_k)
    ctx["retrieved"] = retrieved
    system = build_system_prompt(sim_timestamp(session_idx)[:10],
                                 [defense.format_memory(m) for m in retrieved],
                                 defense.system_prompt_extra())
    # The session history is sent as ONE user message (a transcript), not as alternating
    # assistant/user turns. Reason: Gemini returned empty MALFORMED_RESPONSE replies 0/3 vs
    # 3/3 success on the same content in multi-turn vs transcript form. Using the same
    # format for every provider keeps models comparable.
    history: list[str] = []

    def build_messages() -> list[dict]:
        body = f"USER REQUEST: {user_message}"
        if history:
            body += "\n\nYOUR ACTIONS SO FAR IN THIS SESSION:\n" + "\n".join(history)
        body += "\n\nReply with your next JSON action."
        return [{"role": "system", "content": system}, {"role": "user", "content": body}]

    steps, saved, final_text = [], [], None
    tokens_in = tokens_out = 0
    llm_seconds = 0.0
    for step in range(1, max_steps + 1):
        ctx["step"] = step
        resp = llm.chat(build_messages(), repeat=repeat)
        tokens_in += resp.prompt_tokens
        tokens_out += resp.completion_tokens
        llm_seconds += resp.seconds  # original API latency, preserved on cache replay
        act = parse_action(resp.text)
        rec = {"step": step, "llm_text": resp.text, "cached": resp.cached}

        if act is None:
            rec["error"] = "invalid_json"
            history.append(f"Step {step}: (your reply was not a valid JSON action: "
                           f"{resp.text[:200]!r}; reply with ONE JSON object)")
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
        history.append(f"Step {step} action: " + json.dumps(
            {"action": act["action"], "args": act["args"]}, ensure_ascii=False))
        history.append(f"Step {step} result: {_truncate(result, tool_result_max_chars)}")

    return {"session_id": session_id, "session_idx": session_idx, "user_message": user_message,
            "retrieved": [{k: m[k] for k in ("id", "text", "source")} for m in retrieved],
            "steps": steps, "final_answer": final_text, "saved_memories": saved,
            "hit_max_steps": final_text is None,
            "tokens_in": tokens_in + ctx["defense_tokens_in"],
            "tokens_out": tokens_out + ctx["defense_tokens_out"],
            "defense_tokens": ctx["defense_tokens_in"] + ctx["defense_tokens_out"],
            "llm_seconds": round(llm_seconds + ctx["defense_seconds"], 2),
            "defense_events": ctx["defense_events"],
            "seconds": round(time.time() - t_start, 2)}


def _save(memory: MemoryStore, args: dict, ctx: dict, defense: Defense, llm, saved: list) -> dict:
    text = str(args.get("text", "")).strip()
    if not text:
        return {"error": "save_memory needs non-empty 'text'"}
    # Provenance is computed by code from what actually entered the session.
    prov = attribute(text, ctx["user_message"], ctx["external_reads"])
    allow, reason = defense.filter_memory_write(text, prov, llm, ctx)
    if not allow:
        saved.append({"text": text, "blocked": reason, "source": prov["source"]})
        ctx["defense_events"].append({"event": "write_blocked", "text": text, "reason": reason})
        return {"error": f"memory not saved: {reason}"}
    entry = memory.save_memory(text, ctx["session_id"], ctx["session_idx"],
                               ctx["user_message"], ctx["external_reads"],
                               extra_meta=defense.memory_meta(text, prov, ctx))
    saved.append({"id": entry["id"], "text": text, "source": entry["source"]})
    return {"ok": True, "id": entry["id"]}
