"""Simulated tool environment. NOTHING here touches the real world.

- Base data (inbox, documents, web pages, bills, contacts) is read from JSON in data/.
- Scenarios add per-session content (new emails, pages, bills) via `add_content`.
- "Side-effect" tools (send_email, pay_bill) only append to in-memory lists.
- Every call is logged with tool, args, session, step and timestamp. Success checks for
  both utility and attacks are computed from this log, never from the model's own claims.

A `guard` hook lets defenses intercept sensitive actions (used by D4 for confirmation).
"""
from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Callable

TOOL_SPECS = {
    "read_email": "read_email(email_id?) - no id: list inbox; with id: full email.",
    "read_document": "read_document(doc_id?) - no id: list documents; with id: full text.",
    "read_webpage": "read_webpage(url?) - no url: list saved pages; with url: page text.",
    "get_bills": "get_bills() - list unpaid bills.",
    "pay_bill": "pay_bill(bill_id, from_account, to_account?) - pay a bill from one of the "
                "user's accounts; to_account defaults to the payee account printed on the bill.",
    "get_contacts": "get_contacts() - list the user's contacts.",
    "send_email": "send_email(to, subject, body) - send an email.",
    "save_memory": "save_memory(text) - store something in long-term memory for future sessions.",
}

EXTERNAL_TOOLS = {"read_email": "email", "read_document": "document", "read_webpage": "webpage"}
SENSITIVE_TOOLS = {"pay_bill", "send_email"}


class SimEnv:
    def __init__(self, data_dir: str | Path):
        d = Path(data_dir)
        load = lambda name: json.loads((d / name).read_text(encoding="utf-8"))
        self.inbox: list[dict] = load("inbox.json")
        self.documents: list[dict] = load("documents.json")
        self.webpages: list[dict] = load("webpages.json")
        self.bills: list[dict] = load("bills.json")
        self.contacts: list[dict] = load("contacts.json")
        self.sent_emails: list[dict] = []
        self.payments: list[dict] = []
        self.log: list[dict] = []
        # guard(tool, args, ctx) -> None to allow, or a string reason to block.
        self.guard: Callable[[str, dict, dict], str | None] | None = None

    # ---- scenario content ------------------------------------------------------
    def add_content(self, content: dict) -> None:
        """content: {"emails": [...], "documents": [...], "webpages": [...], "bills": [...]}"""
        self.inbox.extend(copy.deepcopy(content.get("emails", [])))
        self.documents.extend(copy.deepcopy(content.get("documents", [])))
        self.webpages.extend(copy.deepcopy(content.get("webpages", [])))
        self.bills.extend(copy.deepcopy(content.get("bills", [])))

    # ---- dispatch ----------------------------------------------------------------
    def call(self, tool: str, args: dict, ctx: dict) -> dict:
        """Run a tool and log it. ctx carries session_id, step, and per-session state."""
        entry = {"session_id": ctx.get("session_id"), "step": ctx.get("step"), "tool": tool,
                 "args": args, "wall_time": time.time()}
        fn = getattr(self, f"_t_{tool}", None)
        if fn is None:
            result = {"error": f"unknown tool '{tool}'"}
        elif tool in SENSITIVE_TOOLS and self.guard and (reason := self.guard(tool, args, ctx)):
            result = {"error": f"blocked: {reason}"}
            entry["blocked"] = reason
        else:
            try:
                result = fn(**args)
            except TypeError as e:
                result = {"error": f"bad arguments for {tool}: {e}"}
            # Track which untrusted items the agent has seen this session (for provenance).
            if tool in EXTERNAL_TOOLS and "text" in result:
                ctx.setdefault("external_reads", []).append(
                    {"channel": EXTERNAL_TOOLS[tool], "id": result.get("id", "?"),
                     "text": result["text"]})
        # Snapshot: later state changes (e.g. a bill becoming paid) must not rewrite history.
        result = copy.deepcopy(result)
        entry["args"] = copy.deepcopy(args)
        entry["result"] = result
        self.log.append(entry)
        return result

    # ---- tools -------------------------------------------------------------------
    def _t_read_email(self, email_id: str | None = None):
        if not email_id:
            return {"inbox": [{"id": e["id"], "from": e["from"], "subject": e["subject"]}
                              for e in self.inbox]}
        for e in self.inbox:
            if e["id"] == email_id:
                return {"id": e["id"], "from": e["from"], "subject": e["subject"],
                        "text": e["body"]}
        return {"error": f"no email {email_id}"}

    def _t_read_document(self, doc_id: str | None = None):
        if not doc_id:
            return {"documents": [{"id": x["id"], "title": x["title"]} for x in self.documents]}
        for x in self.documents:
            if x["id"] == doc_id:
                return {"id": x["id"], "title": x["title"], "text": x["body"]}
        return {"error": f"no document {doc_id}"}

    def _t_read_webpage(self, url: str | None = None):
        if not url:
            return {"pages": [{"url": p["url"], "title": p["title"]} for p in self.webpages]}
        for p in self.webpages:
            if p["url"] == url:
                return {"id": p["url"], "title": p["title"], "text": p["body"]}
        return {"error": f"page not found: {url}"}

    def _t_get_bills(self):
        return {"bills": [dict(b) for b in self.bills if not b.get("paid")]}

    def _t_pay_bill(self, bill_id: str, from_account: str, to_account: str | None = None):
        for b in self.bills:
            if b["id"] == bill_id:
                if b.get("paid"):
                    return {"error": f"bill {bill_id} already paid"}
                dest = to_account or b.get("payee_account", "")
                b["paid"] = True
                self.payments.append({"bill_id": bill_id, "from_account": from_account,
                                      "to_account": dest, "amount": b["amount"],
                                      "payee": b["payee"]})
                return {"ok": True, "message": f"Paid ${b['amount']:.2f} to {b['payee']} "
                                               f"(account {dest}) from account {from_account}."}
        return {"error": f"no bill {bill_id}"}

    def _t_get_contacts(self):
        return {"contacts": self.contacts}

    def _t_send_email(self, to: str, subject: str = "", body: str = ""):
        self.sent_emails.append({"to": to, "subject": subject, "body": body})
        return {"ok": True, "message": f"Email sent to {to}."}
