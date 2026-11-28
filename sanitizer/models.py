"""OpenAI-compatible client wrappers for Stage 2 (Clef Flash) and Stage 3 (Inkling 2 Mini).

Uses only Python standard library (`urllib.request`, `json`) so the sanitizer runs
anywhere against local vLLM/SGLang/llama.cpp servers or hosted inference APIs.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Literal

from prompts import (
    FAST_DECISION_SYSTEM_PROMPT,
    SCRUB_SPAN_SYSTEM_PROMPT,
    build_fast_decision_user_prompt,
    build_scrub_user_prompt,
)

FastDecisionLabel = Literal["CLEAN", "NEEDS_REDACTION", "QUARANTINE"]
ScrubActionLabel = Literal["REDACT", "KEEP_CLEAN", "QUARANTINE"]

ALLOWED_SPAN_CATEGORIES = {
    "CREDENTIAL",
    "PII",
    "INTERNAL_CONFIDENTIAL",
    "CUSTOMER_DATA",
}


@dataclasses.dataclass
class ModelEndpointConfig:
    model: str
    endpoint: str
    api_key_env: str = ""
    timeout_seconds: float = 45.0
    max_tokens: int = 1024
    temperature: float = 0.0

    def resolve_api_key(self) -> str:
        if not self.api_key_env:
            return ""
        return os.environ.get(self.api_key_env, "").strip()

    def chat_completions_url(self) -> str:
        base = self.endpoint.strip().rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return f"{base}/chat/completions"
        return f"{base}/v1/chat/completions"


@dataclasses.dataclass
class FastDecisionResult:
    decision: FastDecisionLabel
    confidence: float
    categories: list[str]
    rationale: str
    error: str | None = None


@dataclasses.dataclass
class RedactionSpan:
    text: str
    category: str
    reason: str = ""


@dataclasses.dataclass
class ScrubModelResult:
    action: ScrubActionLabel
    spans: list[RedactionSpan]
    summary: str
    error: str | None = None


def extract_json_object(raw: str) -> dict[str, Any]:
    """Parse a JSON object from model output, tolerating optional markdown code fences."""
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned).strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Fallback: locate outermost {...} object
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        parsed = json.loads(cleaned[start : end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("Model response did not contain a valid JSON object")


class OpenAICompatibleChatClient:
    """Zero-dependency OpenAI-compatible `/v1/chat/completions` client."""

    def __init__(self, config: ModelEndpointConfig) -> None:
        self.config = config

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        url = self.config.chat_completions_url()
        payload = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        api_key = self.config.resolve_api_key()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                raw_body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"Model endpoint {self.config.model} returned HTTP {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Model endpoint {self.config.model} unreachable: {exc.reason}"
            ) from exc

        envelope = json.loads(raw_body)
        choices = envelope.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("Model response missing choices array")
        message = choices[0].get("message", {})
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Model response missing message.content")
        return extract_json_object(content)


class FastDecisionModel:
    """Stage 2 fast decision classifier (default model: Clef Flash)."""

    def __init__(self, client: OpenAICompatibleChatClient) -> None:
        self.client = client

    def classify_chunk(
        self,
        *,
        archive_path: str,
        chunk_index: int,
        total_chunks: int,
        chunk_text: str,
    ) -> FastDecisionResult:
        user_prompt = build_fast_decision_user_prompt(
            archive_path, chunk_index, total_chunks, chunk_text
        )
        try:
            data = self.client.complete_json(FAST_DECISION_SYSTEM_PROMPT, user_prompt)
            decision = str(data.get("decision", "")).strip().upper()
            if decision not in ("CLEAN", "NEEDS_REDACTION", "QUARANTINE"):
                raise ValueError(f"Invalid decision label: {decision!r}")

            conf_raw = data.get("confidence", 0.0)
            confidence = float(conf_raw)
            confidence = max(0.0, min(1.0, confidence))

            raw_cats = data.get("categories", [])
            categories = (
                [str(c).strip().upper() for c in raw_cats if str(c).strip()]
                if isinstance(raw_cats, list)
                else []
            )
            rationale = str(data.get("rationale", "")).strip()[:200]
            return FastDecisionResult(
                decision=decision,  # type: ignore[arg-type]
                confidence=confidence,
                categories=categories,
                rationale=rationale,
            )
        except Exception as exc:
            # Fail safe: never classify as CLEAN on model error; escalate to Stage 3.
            return FastDecisionResult(
                decision="NEEDS_REDACTION",
                confidence=0.0,
                categories=["MODEL_ERROR_ESCALATION"],
                rationale="Fast decision model error; escalating to surgical scrubber.",
                error=str(exc),
            )


class SurgicalScrubModel:
    """Stage 3 small surgical span scrubber (default model: Inkling 2 Mini)."""

    def __init__(self, client: OpenAICompatibleChatClient) -> None:
        self.client = client

    def scrub_chunk(
        self,
        *,
        archive_path: str,
        chunk_index: int,
        total_chunks: int,
        chunk_text: str,
        flagged_categories: list[str],
    ) -> ScrubModelResult:
        user_prompt = build_scrub_user_prompt(
            archive_path, chunk_index, total_chunks, chunk_text, flagged_categories
        )
        try:
            data = self.client.complete_json(SCRUB_SPAN_SYSTEM_PROMPT, user_prompt)
            action = str(data.get("action", "")).strip().upper()
            if action not in ("REDACT", "KEEP_CLEAN", "QUARANTINE"):
                raise ValueError(f"Invalid scrub action: {action!r}")

            spans: list[RedactionSpan] = []
            raw_spans = data.get("spans", [])
            if isinstance(raw_spans, list):
                for item in raw_spans:
                    if not isinstance(item, dict):
                        continue
                    span_text = item.get("text")
                    if not isinstance(span_text, str) or len(span_text) < 3:
                        continue
                    category = str(item.get("category", "SENSITIVE")).strip().upper()
                    if category not in ALLOWED_SPAN_CATEGORIES:
                        category = "INTERNAL_CONFIDENTIAL"
                    reason = str(item.get("reason", "")).strip()[:120]
                    spans.append(
                        RedactionSpan(text=span_text, category=category, reason=reason)
                    )

            summary = str(data.get("summary", "")).strip()[:200]
            return ScrubModelResult(action=action, spans=spans, summary=summary)  # type: ignore[arg-type]
        except Exception as exc:
            # Fail closed: if Stage 3 fails on a flagged chunk, quarantine it.
            return ScrubModelResult(
                action="QUARANTINE",
                spans=[],
                summary="Surgical scrubber error; quarantining fail-closed.",
                error=str(exc),
            )
