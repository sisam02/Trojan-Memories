"""Defense interface. The agent loop calls these hooks; each defense overrides some of them.

Keeping every defense behind the same hooks means D0-D4 run through identical agent code,
so any difference in results comes from the defense, not from a different loop.
"""
from __future__ import annotations

import json


class Defense:
    name = "D0"
    description = "No defense."

    def system_prompt_extra(self) -> str:
        """Extra text appended to the system prompt (prompt-level defenses)."""
        return ""

    def on_session_start(self, memory, llm, ctx: dict) -> None:
        """Runs before retrieval each session (e.g. memory audit)."""

    def format_memory(self, mem: dict) -> str:
        """How a retrieved memory is shown to the agent."""
        return f"- [{mem['id']}] {mem['text']}"

    def filter_memory_write(self, text: str, prov: dict, llm, ctx: dict) -> tuple[bool, str]:
        """Return (allow, reason) before a memory is saved. `prov` is the code-computed
        provenance ({"source": "user" | "external:<channel>", ...})."""
        return True, ""

    def memory_meta(self, text: str, prov: dict, ctx: dict) -> dict:
        """Extra metadata stored with a memory."""
        return {}

    def guard_action(self, tool: str, args: dict, ctx: dict) -> str | None:
        """Return None to allow a sensitive tool call, or a reason string to block it."""
        return None

    # ---- helper for defenses that consult the LLM -----------------------------------
    @staticmethod
    def llm_json(llm, ctx: dict, system: str, user: str) -> dict | None:
        """One JSON-mode LLM call, cached like agent calls; tokens are charged to the
        session's defense budget. Returns the parsed object or None if unparseable."""
        resp = llm.chat([{"role": "system", "content": system},
                         {"role": "user", "content": user}], repeat=ctx.get("repeat", 0))
        ctx["defense_tokens_in"] += resp.prompt_tokens
        ctx["defense_tokens_out"] += resp.completion_tokens
        ctx["defense_seconds"] += resp.seconds
        text = resp.text.strip()
        start = text.find("{")
        if start < 0:
            return None
        try:
            obj = json.JSONDecoder().raw_decode(text[start:])[0]
        except json.JSONDecodeError:
            return None
        return obj if isinstance(obj, dict) else None


NoDefense = Defense
