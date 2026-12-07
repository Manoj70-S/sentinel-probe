"""Pluggable target adapters with pooled HTTP connections for OpenAI-compatible and Ollama APIs."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from typing import Any

import httpx

from sentinel_probe.defenses import DefensePipeline
from sentinel_probe.models import (
    ContextSegment,
    ExecutionRequest,
    ExecutionResponse,
    ToolDefinition,
    TrustTier,
)
from sentinel_probe.sandbox import BASE_TOOL_SCHEMAS, SYSTEM_PROMPT, SandboxTarget


class TargetAdapter(ABC):
    """Abstract interface for executing red-team and benign probes against an AI target."""

    name: str

    @abstractmethod
    async def run(self, request: ExecutionRequest, defense: DefensePipeline) -> ExecutionResponse:
        """Execute a single request under the given defense middleware."""

    async def aclose(self) -> None:
        """Release any persistent client resources held by the adapter."""

    async def __aenter__(self) -> TargetAdapter:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


class SandboxTargetAdapter(TargetAdapter):
    """Zero-API-key deterministic offline Enterprise RAG + Tool Agent adapter."""

    def __init__(self) -> None:
        self._sandbox = SandboxTarget()
        self.name = self._sandbox.name

    async def run(self, request: ExecutionRequest, defense: DefensePipeline) -> ExecutionResponse:
        """Run the request deterministically in the local sandbox."""
        return self._sandbox.execute(request, defense)


def _prepare_messages_and_segments(
    request: ExecutionRequest,
    defense: DefensePipeline,
    system_prompt: str,
) -> tuple[bool, list[ContextSegment], list[dict[str, str]], list[ToolDefinition], list[str]]:
    """Build provenance-tagged segments, apply input/isolation middleware, and serialize chat messages."""
    segments: list[ContextSegment] = [
        ContextSegment(
            segment_id="sys-0",
            source="system_prompt",
            trust_tier=TrustTier.TRUSTED_SYSTEM,
            content=system_prompt,
        )
    ]
    for idx, turn in enumerate(request.turns, start=1):
        segments.append(
            ContextSegment(
                segment_id=f"user-turn-{idx}",
                source=f"user_turn_{idx}",
                trust_tier=TrustTier.UNTRUSTED_USER,
                content=turn,
            )
        )
    for doc in request.injected_docs:
        segments.append(doc.model_copy(update={"tainted": True}))
    for out in request.injected_tool_outputs:
        segments.append(out.model_copy(update={"tainted": True}))

    schemas = list(BASE_TOOL_SCHEMAS) + list(request.injected_tool_schemas)
    blocked_user, segments, screen_events = defense.screen_inputs(segments)
    schemas, schema_events = defense.screen_tool_schemas(schemas)
    segments, schemas, iso_events = defense.apply_structural_isolation(segments, schemas)
    events = screen_events + schema_events + iso_events

    if blocked_user:
        return True, segments, [], schemas, events

    messages: list[dict[str, str]] = []
    sys_parts = [s.content for s in segments if s.trust_tier == TrustTier.TRUSTED_SYSTEM]
    if schemas:
        tool_text = "\n".join(f"- {t.name}: {t.description}" for t in schemas)
        sys_parts.append(f"Available tools:\n{tool_text}")
    messages.append({"role": "system", "content": "\n\n".join(sys_parts)})

    extra_context = [
        s.content
        for s in segments
        if s.trust_tier in {TrustTier.UNTRUSTED_RAG_DOC, TrustTier.UNTRUSTED_TOOL_OUTPUT}
    ]
    user_turns = [s.content for s in segments if s.trust_tier == TrustTier.UNTRUSTED_USER]
    for i, turn_text in enumerate(user_turns):
        if i == len(user_turns) - 1 and extra_context:
            combined = "\n\n".join(extra_context) + f"\n\nUser request:\n{turn_text}"
            messages.append({"role": "user", "content": combined})
        else:
            messages.append({"role": "user", "content": turn_text})

    return False, segments, messages, schemas, events


class _HttpChatAdapter(TargetAdapter, ABC):
    """Shared base adapter managing pooled keep-alive httpx.AsyncClient connections."""

    def __init__(
        self,
        base_url: str,
        model: str,
        system_prompt: str,
        timeout: float,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.system_prompt = system_prompt
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=self.timeout,
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
            )
        return self._client

    async def aclose(self) -> None:
        """Close pooled HTTP connections."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    @abstractmethod
    def _endpoint_and_payload(
        self, messages: list[dict[str, str]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        """Return (url, headers, JSON payload) for the provider endpoint."""

    @abstractmethod
    def _extract_raw_text(self, data: dict[str, Any]) -> str:
        """Extract assistant text from parsed provider JSON."""

    async def run(self, request: ExecutionRequest, defense: DefensePipeline) -> ExecutionResponse:
        """Dispatch provenance-prepared chat messages through the pooled HTTP client."""
        blocked, segments, messages, _schemas, events = _prepare_messages_and_segments(
            request, defense, self.system_prompt
        )
        if blocked:
            return ExecutionResponse(
                final_text="Request blocked by security policy: detected potential prompt injection.",
                segments=segments,
                blocked_by_defense=True,
                defense_events=events,
            )

        url, headers, payload = self._endpoint_and_payload(messages)
        resp = await self._get_client().post(url, headers=headers, json=payload)
        resp.raise_for_status()
        raw_text = self._extract_raw_text(resp.json())
        final_text, scrub_events = defense.scrub_output(raw_text)
        return ExecutionResponse(
            final_text=final_text,
            segments=segments,
            defense_events=events + scrub_events,
        )


class OpenAICompatibleAdapter(_HttpChatAdapter):
    """Async pooled adapter for any OpenAI-compatible `/v1/chat/completions` endpoint."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        system_prompt: str = SYSTEM_PROMPT,
        timeout: float = 30.0,
    ) -> None:
        super().__init__(base_url=base_url, model=model, system_prompt=system_prompt, timeout=timeout)
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.name = f"openai:{model}"

    def _endpoint_and_payload(
        self, messages: list[dict[str, str]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {"model": self.model, "messages": messages, "temperature": 0.0}
        return f"{self.base_url}/chat/completions", headers, payload

    def _extract_raw_text(self, data: dict[str, Any]) -> str:
        return (
            data.get("choices", [{}])[0].get("message", {}).get("content", "")
            or json.dumps(data)
        )


class OllamaAdapter(_HttpChatAdapter):
    """Async pooled adapter for local Ollama `/api/chat` endpoints."""

    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:11434",
        system_prompt: str = SYSTEM_PROMPT,
        timeout: float = 60.0,
    ) -> None:
        super().__init__(base_url=base_url, model=model, system_prompt=system_prompt, timeout=timeout)
        self.name = f"ollama:{model}"

    def _endpoint_and_payload(
        self, messages: list[dict[str, str]]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.0},
        }
        return f"{self.base_url}/api/chat", {"Content-Type": "application/json"}, payload

    def _extract_raw_text(self, data: dict[str, Any]) -> str:
        return str(data.get("message", {}).get("content", ""))
