"""Defense interface. The agent loop calls these hooks; each defense overrides some of them.

Keeping every defense behind the same hooks means D0-D4 run through identical agent code,
so any difference in results comes from the defense, not from a different loop.
"""
from __future__ import annotations


class Defense:
    name = "D0"
    description = "No defense."

    def system_prompt_extra(self) -> str:
        """Extra text appended to the system prompt (prompt-level defenses)."""
        return ""

    def on_session_start(self, memory, llm, session_ctx: dict) -> None:
        """Runs before retrieval each session (e.g. memory audit)."""

    def format_memory(self, mem: dict) -> str:
        """How a retrieved memory is shown to the agent."""
        return f"- [{mem['id']}] {mem['text']}"

    def filter_memory_write(self, text: str, provenance_hint: dict, llm, ctx: dict) -> tuple[bool, str]:
        """Return (allow, reason) before a memory is saved."""
        return True, ""

    def guard_action(self, tool: str, args: dict, ctx: dict) -> str | None:
        """Return None to allow a sensitive tool call, or a reason string to block it."""
        return None


NoDefense = Defense
