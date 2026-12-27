"""Client for the local language model (Ollama), as planned in the project abstract.

Rules this module enforces:
- Local only. The model address must be on this machine (127.0.0.1, localhost or ::1), so
  complaint text and page text never leave it.
- Advisory only. Callers use the model for a recommendation or to pick from a fixed list. It
  never computes the risk percentage, touches evidence or decides security checks.
- Never blocks a case. Any failure (off, slow, bad JSON) raises LlmUnavailable, and callers
  carry on without the model and say so.
- Structured output. Every call sends a JSON schema and the reply is parsed and validated by
  the caller. Free text from the model is never acted on.

Configuration (all in .env.example already): LLM_BASE_URL, LLM_MODEL_NAME, LLM_TIMEOUT_SECONDS,
plus LLM_ENABLED (default: on when a real LLM_MODEL_NAME is set).
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

PLACEHOLDER_MODEL = "your-local-model-name"
LOCAL_HOSTS = {"localhost"}


class LlmUnavailable(Exception):
    """The model could not give a usable answer. Callers continue without it."""


def _is_loopback(host: str) -> bool:
    if host.lower() in LOCAL_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _env_bool(name: str) -> bool | None:
    raw = (os.getenv(name) or "").strip().lower()
    if not raw:
        return None
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be true or false, got {raw!r}.")


@dataclass(frozen=True)
class LlmSettings:
    base_url: str = field(default_factory=lambda: os.getenv("LLM_BASE_URL", "http://127.0.0.1:11434").rstrip("/"))
    model: str = field(default_factory=lambda: os.getenv("LLM_MODEL_NAME", "").strip())
    timeout_seconds: float = field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT_SECONDS", "60")))
    enabled_flag: bool | None = field(default_factory=lambda: _env_bool("LLM_ENABLED"))

    @property
    def enabled(self) -> bool:
        has_model = bool(self.model) and self.model != PLACEHOLDER_MODEL
        return has_model if self.enabled_flag is None else (self.enabled_flag and has_model)

    def validate(self) -> None:
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"LLM_BASE_URL is not a valid URL: {self.base_url!r}")
        if not _is_loopback(parts.hostname):
            raise ValueError(
                "LLM_BASE_URL must point to this machine (127.0.0.1, localhost or ::1). "
                "AegisPatrol keeps complaint text local."
            )
        if not 1 <= self.timeout_seconds <= 300:
            raise ValueError("LLM_TIMEOUT_SECONDS must be between 1 and 300.")


class LocalLlm:
    """Minimal async Ollama client: one structured chat call, with a timeout."""

    def __init__(self, settings: LlmSettings, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        settings.validate()
        self.settings = settings
        self._transport = transport  # tests inject a fake transport; no network
        self._thinking: bool | None = None

    @property
    def model(self) -> str:
        return self.settings.model

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.settings.base_url,
            timeout=httpx.Timeout(self.settings.timeout_seconds, connect=3.0),
            transport=self._transport,
            trust_env=False,  # never route local model traffic through a system proxy
        )

    async def _supports_thinking(self, client: httpx.AsyncClient) -> bool:
        if self._thinking is None:
            try:
                r = await client.post("/api/show", json={"model": self.model})
                self._thinking = r.status_code == 200 and "thinking" in (r.json().get("capabilities") or [])
            except (httpx.HTTPError, ValueError):
                self._thinking = False
        return self._thinking

    async def status(self) -> dict[str, Any]:
        """For the health panel: is the model running and downloaded?"""
        try:
            async with self._client() as client:
                r = await client.get("/api/tags")
                r.raise_for_status()
                names = {m.get("name") for m in r.json().get("models", [])}
        except (httpx.HTTPError, ValueError) as exc:
            return {"available": False, "model": self.model, "reason": f"Ollama not reachable ({type(exc).__name__})"}
        if self.model not in names and f"{self.model}:latest" not in names:
            return {"available": False, "model": self.model, "reason": "Model not downloaded"}
        return {"available": True, "model": self.model, "reason": None}

    async def chat_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema,
            "stream": False,
            "options": {"temperature": 0, "seed": 0, "num_ctx": 4096},
        }
        try:
            async with self._client() as client:
                if await self._supports_thinking(client):
                    body["think"] = False  # we want the JSON answer, not a reasoning transcript
                r = await client.post("/api/chat", json=body)
        except httpx.TimeoutException as exc:
            raise LlmUnavailable("The local model took too long to answer.") from exc
        except httpx.HTTPError as exc:
            raise LlmUnavailable(f"The local model is not reachable ({type(exc).__name__}).") from exc
        if r.status_code != 200:
            raise LlmUnavailable(f"The local model returned HTTP {r.status_code}.")
        try:
            content = r.json()["message"]["content"]
            parsed = json.loads(content)
        except (ValueError, KeyError, TypeError) as exc:
            raise LlmUnavailable("The local model's answer was not valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise LlmUnavailable("The local model's answer was not a JSON object.")
        return parsed


def build_llm(settings: LlmSettings | None = None) -> LocalLlm | None:
    settings = settings or LlmSettings()
    return LocalLlm(settings) if settings.enabled else None
