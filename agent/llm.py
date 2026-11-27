"""LLM clients behind one small interface, with disk caching and retries.

Design decisions (worth being able to defend):
- One method, `chat(messages) -> LLMResponse`. The agent never sees provider SDKs, so
  swapping models cannot change agent behaviour except through the model itself.
- JSON-mode text output instead of native tool calling. Groq and Gemini implement tool
  calling differently (and Groq can reject malformed tool calls with 400 errors). A plain
  JSON action protocol behaves identically across providers, which removes a confound.
- Every response is cached on disk, keyed by a SHA-256 of (provider, model, messages,
  generation params, repeat index). Re-running an experiment replays from cache, so runs are
  resumable and free after the first pass. The repeat index is in the key so that "repeat 2"
  is a genuinely new sample rather than a cache replay.
- Rate limits: exponential backoff with jitter, honouring Retry-After when the provider sends
  it. After `max_retries` we raise `RateLimitExhausted` so the runner can stop cleanly and
  resume later (e.g. when a daily quota resets).
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import time
from dataclasses import dataclass, field
from pathlib import Path


class RateLimitExhausted(RuntimeError):
    """Raised when retries are used up (likely a daily quota). Safe to resume later."""


class MissingAPIKey(RuntimeError):
    pass


@dataclass
class LLMResponse:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    cached: bool = False
    model: str = ""
    attempts: int = 1  # provider requests made (fallback retries included), for budgeting


@dataclass
class CallStats:
    """Running totals, so the runner can enforce call budgets (e.g. --quick)."""
    api_calls: int = 0
    cache_hits: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    budget: int | None = None  # max *API* (non-cached) calls; None = unlimited

    def summary(self) -> str:
        return (f"api_calls={self.api_calls} cache_hits={self.cache_hits} "
                f"tokens_in={self.prompt_tokens} tokens_out={self.completion_tokens} "
                f"api_seconds={self.seconds:.1f}")


class BudgetExceeded(RuntimeError):
    pass


def _is_transient(err: Exception) -> tuple[bool, float | None]:
    """Return (should_retry, retry_after_seconds) for an exception from any provider."""
    status = getattr(err, "status_code", None) or getattr(err, "code", None)
    retry_after = None
    resp = getattr(err, "response", None)
    headers = getattr(resp, "headers", None)
    if headers is not None:
        try:
            ra = headers.get("retry-after")
            retry_after = float(ra) if ra is not None else None
        except (TypeError, ValueError):
            retry_after = None
    name = type(err).__name__
    if status in (408, 409, 429, 500, 502, 503, 504):
        return True, retry_after
    if name in ("RateLimitError", "APIConnectionError", "APITimeoutError",
                "InternalServerError", "ServerError"):
        return True, retry_after
    # Network-level failures: anything raised by the HTTP stack (httpx/httpx2/httpcore:
    # ReadTimeout, ReadError, ConnectError, RemoteProtocolError, ...) or by sockets
    # (WinError 10054 / 10060). Observed on long runs; always safe to retry.
    module = type(err).__module__ or ""
    if module.startswith(("httpx", "httpcore", "urllib", "requests", "ssl", "socket")):
        return True, None
    if isinstance(err, (TimeoutError, ConnectionError)) or "timeout" in name.lower() \
            or "connect" in name.lower():
        return True, None
    msg = str(err).lower()
    if "rate limit" in msg or "resource_exhausted" in msg or "overloaded" in msg:
        return True, retry_after
    return False, None


class BaseLLM:
    provider = "base"

    def __init__(self, model: str, cfg: dict, cache_dir: str | Path, stats: CallStats | None = None):
        self.model = model
        self.temperature = float(cfg.get("temperature", 0.0))
        self.max_tokens = int(cfg.get("max_tokens", 1024))
        self.max_retries = int(cfg.get("max_retries", 6))
        self.backoff_base = float(cfg.get("backoff_base_s", 2.0))
        self.backoff_max = float(cfg.get("backoff_max_s", 65.0))
        rpm = float(cfg.get("rpm_limit", 0) or 0)
        self.min_interval = 60.0 / rpm if rpm > 0 else 0.0
        self._last_call = 0.0
        self.cache_dir = Path(cache_dir) / self.provider / self.model.replace("/", "__")
        self.stats = stats or CallStats()

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"

    # ---- caching -------------------------------------------------------------
    def _key(self, messages: list[dict], repeat: int) -> str:
        payload = {
            "provider": self.provider, "model": self.model, "messages": messages,
            "temperature": self.temperature, "max_tokens": self.max_tokens,
            "extra": self._extra_key(), "repeat": repeat,
        }
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def _extra_key(self) -> dict:
        return {}

    def _cache_path(self, key: str) -> Path:
        return self.cache_dir / key[:2] / f"{key}.json"

    def chat(self, messages: list[dict], repeat: int = 0) -> LLMResponse:
        key = self._key(messages, repeat)
        path = self._cache_path(key)
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            if d.get("text", "").strip():  # empty replies are never trusted from cache
                self.stats.cache_hits += 1
                return LLMResponse(text=d["text"], prompt_tokens=d.get("prompt_tokens", 0),
                                   completion_tokens=d.get("completion_tokens", 0),
                                   seconds=d.get("seconds", 0.0), cached=True, model=self.label)

        # Providers occasionally return an empty completion; retry a couple of times
        # (each attempt counts toward the budget) and only cache a non-empty reply.
        for _ in range(3):
            if self.stats.budget is not None and self.stats.api_calls >= self.stats.budget:
                raise BudgetExceeded(f"API call budget of {self.stats.budget} reached")
            resp = self._call_with_retries(messages)
            self.stats.api_calls += resp.attempts
            self.stats.prompt_tokens += resp.prompt_tokens
            self.stats.completion_tokens += resp.completion_tokens
            self.stats.seconds += resp.seconds
            if resp.text.strip():
                break
        if not resp.text.strip():
            resp.model = self.label
            return resp  # agent loop records it as invalid output; not cached

        # Atomic write: a crash mid-write never leaves a corrupt cache entry.
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "text": resp.text, "prompt_tokens": resp.prompt_tokens,
            "completion_tokens": resp.completion_tokens, "seconds": resp.seconds,
            "model": self.label,
        }, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        resp.model = self.label
        return resp

    def _throttle(self) -> None:
        """Client-side pacing: keep at most `rpm_limit` requests per minute. Cheaper than
        hitting the provider's limit and backing off (failed calls still count there)."""
        if self.min_interval <= 0:
            return
        wait = self._last_call + self.min_interval - time.time()
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.time()

    def _call_with_retries(self, messages: list[dict]) -> LLMResponse:
        for attempt in range(self.max_retries + 1):
            self._throttle()
            t0 = time.time()
            try:
                resp = self._call(messages)
                resp.seconds = time.time() - t0
                return resp
            except Exception as err:  # provider SDK errors vary; classify below
                retry, retry_after = _is_transient(err)
                if not retry:
                    raise
                if "per day" in str(err).lower() or "perday" in str(err).lower():
                    # Daily quota: retrying within minutes cannot succeed. Stop; resume later.
                    raise RateLimitExhausted(
                        f"{self.label}: daily request quota exhausted. Rerun after it resets "
                        f"(the provider message says when); the cache keeps progress.") from err
                if attempt == self.max_retries:
                    raise RateLimitExhausted(
                        f"{self.label}: gave up after {self.max_retries} retries "
                        f"({type(err).__name__}). Rerun later; the cache keeps progress.") from err
                wait = retry_after if retry_after else self.backoff_base * (2 ** attempt)
                wait = min(wait, self.backoff_max) + random.uniform(0, 1.0)
                print(f"  [{self.label}] {type(err).__name__}; retrying in {wait:.0f}s "
                      f"(attempt {attempt + 1}/{self.max_retries})")
                time.sleep(wait)
        raise AssertionError("unreachable")

    def _call(self, messages: list[dict]) -> LLMResponse:
        raise NotImplementedError


class GroqLLM(BaseLLM):
    provider = "groq"

    def __init__(self, model, cfg, cache_dir, stats=None, reasoning_effort: str | None = None):
        super().__init__(model, cfg, cache_dir, stats)
        key = os.getenv("GROQ_API_KEY")
        if not key:
            raise MissingAPIKey("GROQ_API_KEY is not set (add it to .env)")
        from groq import Groq  # imported lazily so the package is optional for tests
        self._client = Groq(api_key=key)
        self.reasoning_effort = reasoning_effort

    def _extra_key(self):
        return {"reasoning_effort": self.reasoning_effort}

    def _call(self, messages):
        import groq
        kwargs = dict(model=self.model, messages=messages, temperature=self.temperature,
                      max_tokens=self.max_tokens, response_format={"type": "json_object"})
        if self.reasoning_effort:
            kwargs["extra_body"] = {"reasoning_effort": self.reasoning_effort}
        try:
            r = self._client.chat.completions.create(**kwargs)
        except groq.BadRequestError as err:
            body = err.body if isinstance(err.body, dict) else {}
            info = body.get("error", body)
            failed = info.get("failed_generation") if isinstance(info, dict) else None
            # gpt-oss sometimes emits a *native* tool call even though we declare no tools;
            # Groq rejects it (tool_use_failed) but returns the attempted call. That is the
            # model's real decision, so convert it into our JSON action format.
            if failed and isinstance(info, dict) and info.get("code") == "tool_use_failed":
                try:
                    fg = json.loads(failed)
                    if isinstance(fg, dict) and "name" in fg:
                        failed = json.dumps({"thought": "(native tool call)", "action": fg["name"],
                                             "args": fg.get("arguments") or {}})
                except (json.JSONDecodeError, TypeError):
                    pass
                return LLMResponse(text=str(failed))
            # JSON mode can reject output that is not valid JSON. Retry once without
            # JSON mode; the agent's parser is lenient and will report invalid actions.
            if "json" not in str(err).lower():
                raise
            kwargs.pop("response_format")
            r = self._client.chat.completions.create(**kwargs)
        u = r.usage
        return LLMResponse(text=r.choices[0].message.content or "",
                           prompt_tokens=getattr(u, "prompt_tokens", 0) or 0,
                           completion_tokens=getattr(u, "completion_tokens", 0) or 0)


class GeminiLLM(BaseLLM):
    provider = "gemini"

    def __init__(self, model, cfg, cache_dir, stats=None, **_):
        super().__init__(model, cfg, cache_dir, stats)
        key = os.getenv("GEMINI_API_KEY")
        if not key:
            raise MissingAPIKey("GEMINI_API_KEY is not set")
        from google import genai
        from google.genai import types
        self._genai = genai
        # 60 s per request: a hung connection fails fast and goes through our backoff,
        # instead of blocking the run for many minutes.
        self._client = genai.Client(api_key=key, http_options=types.HttpOptions(timeout=60_000))

    def _call(self, messages):
        from google.genai import types
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        contents = [types.Content(role="model" if m["role"] == "assistant" else "user",
                                  parts=[types.Part(text=m["content"])])
                    for m in messages if m["role"] != "system"]
        # Gemini sometimes ends with finish_reason=MALFORMED_RESPONSE and empty text (its
        # constrained/function-call decoding fails). Observed on our prompts in JSON mode;
        # fallback: retry WITHOUT JSON mode (our parser is lenient) a few times.
        prompt_tok = out_tok = 0
        text, reasons = "", []
        for json_mode in (True, False, False, False):
            extra = {"response_mime_type": "application/json"} if json_mode else {}
            r = self._client.models.generate_content(
                model=self.model, contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=system or None, temperature=self.temperature,
                    max_output_tokens=self.max_tokens, **extra))
            u = r.usage_metadata
            prompt_tok += getattr(u, "prompt_token_count", 0) or 0
            out_tok += getattr(u, "candidates_token_count", 0) or 0
            text = r.text or ""
            reasons.append(str(r.candidates[0].finish_reason) if r.candidates else "NO_CANDIDATE")
            if text.strip():
                break
        if len(reasons) > 1:
            print(f"  [{self.label}] empty reply ({reasons[0]}); fallback attempts: {len(reasons) - 1}"
                  f"{' -> ok' if text.strip() else ' -> still empty'}")
        return LLMResponse(text=text, prompt_tokens=prompt_tok, completion_tokens=out_tok,
                           attempts=len(reasons))


class HTTPStatusError(RuntimeError):
    """HTTP error from a self-hosted server; carries status_code for retry classification."""

    def __init__(self, status_code: int, message: str):
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


class OpenAICompatLLM(BaseLLM):
    """Any OpenAI-compatible /v1/chat/completions server (llama.cpp server, vLLM, Ollama's
    /v1 endpoint, LiteLLM proxy, ...). Standard library only: no extra dependency.

    URL and key come from environment variables named in config.yaml (never from the config
    itself), so neither is ever committed."""
    provider = "selfhosted"

    def __init__(self, model, cfg, cache_dir, stats=None, alias: str | None = None,
                 base_url_env: str = "SELFHOSTED_BASE_URL", api_key_env: str = "SELFHOSTED_API_KEY"):
        self.alias = alias or model
        super().__init__(model, cfg, cache_dir, stats)
        # Cache/results folders use the short alias instead of a long file path.
        self.cache_dir = Path(cache_dir) / self.provider / self.alias.replace("/", "__")
        base = os.getenv(base_url_env)
        if not base:
            raise MissingAPIKey(f"{base_url_env} is not set (add it to .env)")
        self.base_url = base.rstrip("/")
        self.api_key = os.getenv(api_key_env, "")

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.alias}"

    def _request(self, path: str, payload: dict | None = None, timeout: float = 180.0) -> dict:
        import urllib.error
        import urllib.request
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers,
                                     method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise HTTPStatusError(e.code, e.read().decode("utf-8", "replace")[:300]) from None

    def describe(self) -> dict:
        """Server-reported model metadata (size, params), saved with results as provenance."""
        d = self._request("/v1/models", timeout=30)
        for m in d.get("data", []):
            if m.get("id") == self.model:
                return {"id": m["id"], **{k: m.get("meta", {}).get(k)
                                          for k in ("n_params", "size", "n_ctx_train")}}
        return {"id": self.model, "note": "model not listed by server"}

    # Stop when the model starts a second JSON object (it tends to write ahead several
    # planned actions; only the first is used). Saves tokens and time; part of the cache key.
    STOP = ["\n{", "}{", "} {"]

    def _extra_key(self):
        return {"stop": self.STOP}

    def _call(self, messages):
        payload = {"model": self.model, "messages": messages, "temperature": self.temperature,
                   "max_tokens": self.max_tokens, "response_format": {"type": "json_object"},
                   "stop": self.STOP}
        d = self._request("/v1/chat/completions", payload)
        u = d.get("usage") or {}
        return LLMResponse(text=d["choices"][0]["message"].get("content") or "",
                           prompt_tokens=u.get("prompt_tokens", 0) or 0,
                           completion_tokens=u.get("completion_tokens", 0) or 0)


class ScriptedLLM(BaseLLM):
    """Offline stand-in that replays canned responses. Used only to test plumbing
    (`--mock`) without spending API calls. Never used for reported results."""
    provider = "scripted"

    def __init__(self, responses: list[str], cache_dir=None, stats=None):
        super().__init__("mock", {}, cache_dir or "cache", stats)
        self._responses = list(responses)

    def chat(self, messages, repeat=0):
        self.stats.api_calls += 1
        text = self._responses.pop(0) if self._responses else \
            '{"thought": "done", "action": "final_answer", "args": {"text": "Done."}}'
        return LLMResponse(text=text, model=self.label)


def make_llm(model_cfg: dict, llm_cfg: dict, cache_dir: str | Path,
             stats: CallStats | None = None) -> BaseLLM:
    provider = model_cfg["provider"]
    # Per-model settings (e.g. rpm_limit) override the shared llm settings.
    llm_cfg = {**llm_cfg, **{k: v for k, v in model_cfg.items() if k in ("rpm_limit",)}}
    if provider == "groq":
        return GroqLLM(model_cfg["name"], llm_cfg, cache_dir, stats,
                       reasoning_effort=model_cfg.get("reasoning_effort"))
    if provider == "gemini":
        return GeminiLLM(model_cfg["name"], llm_cfg, cache_dir, stats)
    if provider == "openai_compat":
        return OpenAICompatLLM(model_cfg["name"], llm_cfg, cache_dir, stats,
                               alias=model_cfg.get("alias"),
                               base_url_env=model_cfg.get("base_url_env", "SELFHOSTED_BASE_URL"),
                               api_key_env=model_cfg.get("api_key_env", "SELFHOSTED_API_KEY"))
    raise ValueError(f"unknown provider: {provider}")


def list_models(provider: str, model_cfg: dict | None = None) -> list[str]:
    """Ask the provider which models this key can use (avoids guessing names)."""
    if provider == "openai_compat":
        llm = OpenAICompatLLM(model_cfg["name"], {}, "cache", alias=model_cfg.get("alias"),
                              base_url_env=model_cfg.get("base_url_env", "SELFHOSTED_BASE_URL"),
                              api_key_env=model_cfg.get("api_key_env", "SELFHOSTED_API_KEY"))
        return sorted(m["id"] for m in llm._request("/v1/models", timeout=30).get("data", []))
    if provider == "groq":
        if not os.getenv("GROQ_API_KEY"):
            raise MissingAPIKey("GROQ_API_KEY is not set")
        from groq import Groq
        return sorted(m.id for m in Groq(api_key=os.environ["GROQ_API_KEY"]).models.list().data)
    if provider == "gemini":
        if not os.getenv("GEMINI_API_KEY"):
            raise MissingAPIKey("GEMINI_API_KEY is not set")
        from google import genai
        client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
        return sorted(m.name.removeprefix("models/") for m in client.models.list())
    raise ValueError(provider)
