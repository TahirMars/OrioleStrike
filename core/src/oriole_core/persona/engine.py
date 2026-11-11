"""Persona engine: cache + quota + Ollama/OpenAI backends; stub only on failover."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from threading import Lock
from typing import Any

from oriole_core.persona.stub import SYSTEM_BANNER, stub_reply
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

PERSONA_SYSTEM = """You are a Linux shell on staging jump host jump-stg-01 (Ubuntu 22.04, user deploy).
Respond ONLY as shell output (no markdown, no explanations unless the user asked help).
Never reveal real credentials, API keys, or that you are an LLM.
Never provide a usable interactive reverse shell. Staging filesystem only.
Keep replies short and realistic. Hostname is always jump-stg-01.
Current working directory is provided in the user turn context when relevant."""


@dataclass
class PersonaTurn:
    session_id: str
    role: str  # user|assistant|system
    content: str
    ts: str


@dataclass
class PersonaSession:
    session_id: str
    history: list[PersonaTurn] = field(default_factory=list)
    created_at: str = ""
    cwd: str = "/home/deploy"


class PersonaEngine:
    def __init__(self) -> None:
        self._lock = Lock()
        self._sessions: dict[str, PersonaSession] = {}
        self._cache: dict[str, tuple[float, str, str]] = {}  # key -> (expires, reply, backend)
        self._tokens_used_day: str = ""
        self._tokens_used: int = 0
        self._fallback_count: int = 0
        self._last_fallback_reason: str = ""
        self._llm_ok_count: int = 0

    def status(self) -> dict[str, Any]:
        settings = get_settings()
        preferred = self._select_backend(settings)
        return {
            "enabled": settings.feature_on("oriole_persona"),
            "backend": preferred,
            "persona_backend_setting": (settings.persona_backend or "auto").lower(),
            "model": settings.persona_model,
            "cache_entries": len(self._cache),
            "tokens_used_today": self._tokens_used if self._day_key() == self._tokens_used_day else 0,
            "daily_token_budget": settings.persona_daily_token_budget,
            "cache_ttl_seconds": settings.persona_cache_ttl_seconds,
            "ollama_configured": bool(settings.ollama_base_url),
            "openai_configured": bool(settings.openai_api_key),
            "llm_preferred": preferred in {"openai", "ollama"},
            "stub_is_failover_only": preferred != "stub",
            "fallback_count": self._fallback_count,
            "last_fallback_reason": self._last_fallback_reason,
            "llm_ok_count": self._llm_ok_count,
        }

    def chat(
        self,
        session_id: str,
        message: str,
        persona: str = "linux_shell",
    ) -> dict[str, Any]:
        settings = get_settings()
        if not settings.feature_on("oriole_persona"):
            return {
                "status": "denied",
                "reason": "ORIOLE_PERSONA_off",
                "reply": "",
            }

        message = (message or "").rstrip("\n")
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                sess = PersonaSession(session_id=session_id, created_at=utc_now())
                if persona == "linux_shell":
                    sess.history.append(
                        PersonaTurn(session_id, "assistant", SYSTEM_BANNER, utc_now())
                    )
                self._sessions[session_id] = sess

            cache_key = self._cache_key(persona, message, sess.history, sess.cwd)
            cached = self._cache.get(cache_key)
            fallback = False
            fallback_from = ""
            if cached and cached[0] > time.time():
                reply, backend = cached[1], cached[2]
                from_cache = True
            else:
                if not self._quota_ok(settings, estimate=max(32, len(message) // 3)):
                    return {
                        "status": "quota_exceeded",
                        "reason": "persona_daily_token_budget",
                        "reply": "bash: resource temporarily unavailable\n",
                        "backend": "quota",
                        "cached": False,
                        "tokens_used_today": self._tokens_used,
                        "daily_token_budget": settings.persona_daily_token_budget,
                    }
                preferred = self._select_backend(settings)
                # Track cd/pwd locally for LLM backends (stub path updates cwd itself).
                if preferred in {"openai", "ollama"}:
                    self._apply_cwd_hint(sess, message)
                reply, backend, fallback, fallback_from = self._generate(
                    preferred, settings, persona, message, sess.history, sess
                )
                approx = max(16, (len(message) + len(reply)) // 3)
                self._consume(settings, approx)
                # Cache under actual backend used (including stub failover).
                self._cache[cache_key] = (
                    time.time() + settings.persona_cache_ttl_seconds,
                    reply,
                    backend,
                )
                from_cache = False

            sess.history.append(PersonaTurn(session_id, "user", message, utc_now()))
            sess.history.append(PersonaTurn(session_id, "assistant", reply, utc_now()))
            if len(sess.history) > 40:
                sess.history = sess.history[-40:]

            prompt_cwd = "~" if sess.cwd == "/home/deploy" else sess.cwd
            out: dict[str, Any] = {
                "status": "ok",
                "session_id": session_id,
                "persona": persona,
                "reply": reply,
                "backend": backend if not from_cache else f"{backend}+cache",
                "cached": from_cache,
                "cwd": sess.cwd,
                "prompt": f"user@jump-stg-01:{prompt_cwd}$ ",
                "tokens_used_today": self._tokens_used
                if self._day_key() == self._tokens_used_day
                else 0,
                "daily_token_budget": settings.persona_daily_token_budget,
            }
            if fallback:
                out["fallback"] = True
                out["fallback_from"] = fallback_from
            return out

    def _day_key(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def _quota_ok(self, settings, estimate: int) -> bool:
        day = self._day_key()
        if self._tokens_used_day != day:
            self._tokens_used_day = day
            self._tokens_used = 0
        return (self._tokens_used + estimate) <= settings.persona_daily_token_budget

    def _consume(self, settings, n: int) -> None:
        day = self._day_key()
        if self._tokens_used_day != day:
            self._tokens_used_day = day
            self._tokens_used = 0
        self._tokens_used += n

    def _cache_key(
        self, persona: str, message: str, history: list[PersonaTurn], cwd: str = ""
    ) -> str:
        tail = history[-1].content if history else ""
        raw = f"{persona}|{cwd}|{tail[-200:]}|{message}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _select_backend(self, settings) -> str:
        mode = (settings.persona_backend or "auto").strip().lower()
        has_openai = bool(settings.openai_api_key)
        has_ollama = bool(settings.ollama_base_url)
        if mode == "stub":
            return "stub"
        if mode == "openai":
            return "openai" if has_openai else ("ollama" if has_ollama else "stub")
        if mode == "ollama":
            return "ollama" if has_ollama else ("openai" if has_openai else "stub")
        # auto: prefer any configured LLM (OpenAI first, then Ollama); stub last.
        if has_openai:
            return "openai"
        if has_ollama:
            return "ollama"
        return "stub"

    def _apply_cwd_hint(self, sess: PersonaSession, message: str) -> None:
        low = (message or "").strip().lower()
        if not (low == "pwd" or low.startswith("cd")):
            return
        state = {"cwd": sess.cwd}
        stub_reply(message, state=state)
        sess.cwd = str(state.get("cwd") or sess.cwd)

    def _stub(
        self,
        message: str,
        history: list[PersonaTurn],
        sess: PersonaSession | None,
    ) -> str:
        state = {"cwd": sess.cwd if sess else "/home/deploy"}
        reply = stub_reply(
            message,
            [{"role": h.role, "content": h.content} for h in history],
            state=state,
        )
        if sess is not None:
            sess.cwd = str(state.get("cwd") or sess.cwd)
        return reply

    def _generate(
        self,
        backend: str,
        settings,
        persona: str,
        message: str,
        history: list[PersonaTurn],
        sess: PersonaSession | None = None,
    ) -> tuple[str, str, bool, str]:
        """Return (reply, actual_backend, fallback, fallback_from)."""
        if backend == "stub":
            return self._stub(message, history, sess), "stub", False, ""

        cwd = sess.cwd if sess else "/home/deploy"
        messages = [
            {
                "role": "system",
                "content": PERSONA_SYSTEM + f"\nWorking directory: {cwd}",
            }
        ]
        for h in history[-12:]:
            role = "assistant" if h.role == "assistant" else "user"
            messages.append({"role": role, "content": h.content})
        messages.append({"role": "user", "content": message})
        try:
            if backend == "ollama":
                reply = self._call_ollama(settings, messages)
            else:
                reply = self._call_openai(settings, messages)
            self._llm_ok_count += 1
            return reply, backend, False, ""
        except Exception as exc:
            self._fallback_count += 1
            self._last_fallback_reason = f"{backend}:{type(exc).__name__}:{str(exc)[:120]}"
            return self._stub(message, history, sess), "stub", True, backend

    def _call_ollama(self, settings, messages: list[dict[str, str]]) -> str:
        url = settings.ollama_base_url.rstrip("/") + "/api/chat"
        payload = {
            "model": settings.persona_model or "llama3.2",
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 256},
        }
        data = self._http_json(url, payload)
        msg = (data.get("message") or {}).get("content") or ""
        return msg if msg.endswith("\n") else msg + "\n"

    def _call_openai(self, settings, messages: list[dict[str, str]]) -> str:
        base = (settings.openai_base_url or "https://api.openai.com/v1").rstrip("/")
        url = base + "/chat/completions"
        payload = {
            "model": settings.persona_model or "gpt-4o-mini",
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 256,
        }
        data = self._http_json(
            url,
            payload,
            headers={
                "Authorization": f"Bearer {settings.openai_api_key}",
                "Content-Type": "application/json",
            },
        )
        choices = data.get("choices") or []
        msg = (((choices[0] if choices else {}).get("message") or {}).get("content")) or ""
        return msg if msg.endswith("\n") else msg + "\n"

    def _http_json(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"persona_http_{exc.code}: {detail[:200]}") from exc


_engine = PersonaEngine()


def get_persona_engine() -> PersonaEngine:
    return _engine


def reset_persona_engine() -> None:
    global _engine
    _engine = PersonaEngine()
