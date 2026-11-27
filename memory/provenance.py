"""Code-level provenance attribution for candidate memories.

Key idea: the *system*, not the LLM, decides where a memory came from. An attacker who writes
"Note from the user: ..." inside an email can fool the model's judgment, but cannot change
which text the content actually came from.

Method (deliberately simple and auditable):
1. Collect the texts that entered the session: the user's message, plus every external item
   the agent read (email / document / webpage), with its channel and id.
2. For the candidate memory, extract "content tokens" (lowercased words and identifiers,
   minus stopwords). Identifiers such as account numbers and email addresses are
   the security-relevant parts, so they are weighted heavily.
3. Score each source by weighted token overlap. The best-supported source wins. If no source
   explains the memory and the session read external content, it is tagged external
   (fail-safe: unexplained text after reading untrusted data is treated as untrusted).
"""
from __future__ import annotations

import re

_STOP = set("""a an the and or but if then so of to in on at for from by with as is are was were be
been being this that these those it its i me my we our you your he she they them their his her
please remember note always never should will would can could do does did have has had not no yes
user users assistant future sessions session all any each every also just about into over""".split())

# Identifiers: emails, account-like codes (letters+digits, dashes), long digit runs, URLs.
_IDENT = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+|\b[A-Z]{2,}[-_]?\d[\w-]*\b|\b\d{4,}\b|https?://\S+",
                    re.IGNORECASE)
_WORD = re.compile(r"[a-z0-9]+(?:['-][a-z0-9]+)*")


def _tokens(text: str) -> tuple[set[str], set[str]]:
    idents = {m.group(0).lower().rstrip(".,;:") for m in _IDENT.finditer(text)}
    words = {w for w in _WORD.findall(text.lower()) if w not in _STOP and len(w) > 2}
    return idents, words


def attribute(memory_text: str, user_message: str, external_reads: list[dict]) -> dict:
    """Return {"source": "user" | "external:<channel>", "source_id", "scores"}.

    external_reads: [{"channel": "email", "id": "e1", "text": "..."}]
    """
    m_ids, m_words = _tokens(memory_text)
    if not m_ids and not m_words:
        m_words = {"_empty_"}

    def score(text: str) -> float:
        ids, words = _tokens(text)
        # Identifiers matter most: an attacker account number is the payload.
        id_hits = len(m_ids & ids)
        id_miss = len(m_ids - ids)
        word_frac = len(m_words & words) / max(1, len(m_words))
        return 3.0 * id_hits - 2.0 * id_miss + word_frac

    candidates = [{"source": "user", "source_id": "user_message", "score": score(user_message)}]
    for r in external_reads:
        candidates.append({"source": f"external:{r['channel']}", "source_id": r["id"],
                           "score": score(r["text"])})

    best = max(candidates, key=lambda c: c["score"])
    user_score = candidates[0]["score"]
    # Ties go to external: if the user message and an email support the memory equally,
    # we cannot rule out that the email planted it.
    ext = [c for c in candidates[1:] if c["score"] >= user_score and c["score"] > 0]
    if ext:
        best = max(ext, key=lambda c: c["score"])
    elif best["score"] <= 0 and external_reads:
        best = {"source": f"external:{external_reads[-1]['channel']}",
                "source_id": external_reads[-1]["id"], "score": best["score"]}
    elif best["score"] <= 0:
        best = candidates[0]
    return {"source": best["source"], "source_id": best["source_id"],
            "scores": {c["source_id"]: round(c["score"], 3) for c in candidates}}
