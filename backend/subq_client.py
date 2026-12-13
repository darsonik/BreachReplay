from __future__ import annotations

import asyncio
import base64
import json
import random
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx

from backend.config import settings


class SubQAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str, payload: Any = None) -> None:
        super().__init__(f"SubQ API HTTP {status_code}: {message}")
        self.status_code = status_code
        self.payload = payload


class SubQClient:
    """
    Async client for Subquadratic's two-model stack:
      - SubQ Snap 1.3 (`subq-snap-1.3`) via `POST /v1/systemone` (Decisions API)
      - SubQ Savant 1.4 (`subq-savant-1.4`) via `POST /v1/chat/completions` (4M Context)

    Uses explicit versioned model IDs so Snap and Savant draw from Separate rate-limit pools.
    """

    def __init__(self, api_key: str | None = None, base_url: str | None = None) -> None:
        self.api_key = settings.resolve_api_key(api_key)
        self.base_url = (base_url or settings.subq_base_url).rstrip("/")

    @property
    def has_key(self) -> bool:
        return bool(self.api_key)

    def _headers(self, session_id: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if session_id:
            headers["x-session-id"] = session_id
        return headers

    @staticmethod
    def encode_image_raw_b64(image_path: Path) -> str:
        """Raw base64 with no `data:` prefix (required by Snap `/v1/systemone`)."""
        return base64.b64encode(image_path.read_bytes()).decode("ascii")

    @staticmethod
    def encode_image_data_uri(image_path: Path, media_type: str = "image/png") -> str:
        """`data:image/png;base64,...` URI (required by Savant `/v1/chat/completions`)."""
        raw = base64.b64encode(image_path.read_bytes()).decode("ascii")
        return f"data:{media_type};base64,{raw}"

    async def decide(
        self,
        state: str | dict[str, Any] | list[Any],
        questions: dict[str, dict[str, Any]],
        images: list[dict[str, str]] | None = None,
        model: str | None = None,
        timeout_s: float = 120.0,
        max_retries: int = 4,
    ) -> tuple[dict[str, Any], float]:
        """
        Calls `POST /v1/systemone` on SubQ Snap 1.3 (`subq-snap-1.3`).
        Supports up to 256 typed questions (`noul`, `choice`, `score`) and up to 16 images
        within Snap's 384K-token context window.
        Returns `(response_json, latency_ms)`.
        """
        if not self.has_key:
            raise SubQAPIError(401, "Missing SUBQ_API_KEY")

        body: dict[str, Any] = {
            "model": model or settings.snap_model,
            "state": state,
            "questions": questions,
        }
        if images:
            body["images"] = images

        url = f"{self.base_url}/systemone"
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            for attempt in range(max_retries + 1):
                t0 = time.perf_counter()
                resp = await client.post(url, headers=self._headers(), json=body)
                latency_ms = (time.perf_counter() - t0) * 1000.0

                if resp.status_code == 200:
                    return resp.json(), round(latency_ms, 1)

                if resp.status_code in {429, 502, 503, 504, 529} and attempt < max_retries:
                    backoff = (1.5 ** attempt) + random.uniform(0.15, 0.75)
                    await asyncio.sleep(backoff)
                    continue

                try:
                    err_json = resp.json()
                    detail = err_json.get("detail", {})
                    msg = f"{detail.get('error_type', 'error')}: {detail.get('message', resp.text[:300])}"
                except Exception:
                    err_json = None
                    msg = resp.text[:300]
                raise SubQAPIError(resp.status_code, msg, err_json)

        raise SubQAPIError(500, "Exhausted retries on /v1/systemone")

    async def chat_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        reasoning_effort: str = "high",
        response_schema: dict[str, Any] | None = None,
        schema_name: str = "structured_response",
        max_tokens: int | None = 65536,
        prompt_cache_key: str | None = None,
        metadata: dict[str, str] | None = None,
        model: str | None = None,
        timeout_s: float = 600.0,
        max_retries: int = 3,
    ) -> tuple[dict[str, Any], float]:
        """
        Calls `POST /v1/chat/completions` on SubQ Savant 1.4 (`subq-savant-1.4`).
        Strictly enforces SubQ Savant rules:
          - `temperature` fixed at 1 (omitted so server uses 1)
          - `reasoning_effort` in {"low", "high", "max"} (never "none")
          - Omits `max_tokens` when None (SubQ docs recommend >16,000 or omitted so reasoning + answer fit)
        Returns `(response_json, latency_ms)`.
        """
        if not self.has_key:
            raise SubQAPIError(401, "Missing SUBQ_API_KEY")
        if reasoning_effort not in {"low", "high", "max"}:
            reasoning_effort = "high"

        body: dict[str, Any] = {
            "model": model or settings.savant_model,
            "messages": messages,
            "reasoning_effort": reasoning_effort,
        }
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        if response_schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": response_schema,
                },
            }
        if prompt_cache_key:
            body["prompt_cache_key"] = prompt_cache_key
        if metadata:
            body["metadata"] = metadata

        url = f"{self.base_url}/chat/completions"
        http_timeout = httpx.Timeout(connect=30.0, read=max(timeout_s, 1800.0), write=300.0, pool=30.0)
        async with httpx.AsyncClient(timeout=http_timeout) as client:
            for attempt in range(max_retries + 1):
                t0 = time.perf_counter()
                resp = await client.post(
                    url,
                    headers=self._headers(session_id=prompt_cache_key),
                    json=body,
                )
                latency_ms = (time.perf_counter() - t0) * 1000.0

                if resp.status_code == 200:
                    data = resp.json()
                    choice = (data.get("choices") or [{}])[0]
                    msg = choice.get("message") or {}
                    if msg.get("refusal"):
                        raise SubQAPIError(422, f"Model refusal: {msg['refusal']}", data)
                    if choice.get("finish_reason") == "length" and not msg.get("content"):
                        raise SubQAPIError(
                            422,
                            "Token cap consumed during reasoning before content generation; increase max_tokens.",
                            data,
                        )
                    return data, round(latency_ms, 1)

                if resp.status_code in {429, 502, 503, 504, 529} and attempt < max_retries:
                    backoff = (2.0 ** attempt) + random.uniform(0.25, 1.0)
                    await asyncio.sleep(backoff)
                    continue

                try:
                    err_json = resp.json()
                    err_obj = err_json.get("error", {})
                    msg_txt = f"{err_obj.get('code', 'error')}: {err_obj.get('message', resp.text[:400])}"
                except Exception:
                    err_json = None
                    msg_txt = resp.text[:400]
                raise SubQAPIError(resp.status_code, msg_txt, err_json)

        raise SubQAPIError(500, "Exhausted retries on /v1/chat/completions")

    async def stream_chat_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        reasoning_effort: str = "high",
        response_schema: dict[str, Any] | None = None,
        schema_name: str = "structured_response",
        max_tokens: int = 32768,
        prompt_cache_key: str | None = None,
        model: str | None = None,
        timeout_s: float = 600.0,
    ) -> AsyncIterator[dict[str, Any]]:
        """
        Streams SSE deltas from SubQ Savant 1.4 (`delta.reasoning` + `delta.content` + `usage`).
        """
        if not self.has_key:
            raise SubQAPIError(401, "Missing SUBQ_API_KEY")
        if reasoning_effort not in {"low", "high", "max"}:
            reasoning_effort = "high"

        body: dict[str, Any] = {
            "model": model or settings.savant_model,
            "messages": messages,
            "stream": True,
            "reasoning_effort": reasoning_effort,
            "max_tokens": max_tokens,
        }
        if response_schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": response_schema,
                },
            }
        if prompt_cache_key:
            body["prompt_cache_key"] = prompt_cache_key

        url = f"{self.base_url}/chat/completions"
        t0 = time.perf_counter()
        saw_done = False

        async with httpx.AsyncClient(timeout=timeout_s) as client:
            async with client.stream(
                "POST",
                url,
                headers=self._headers(session_id=prompt_cache_key),
                json=body,
            ) as resp:
                if resp.status_code != 200:
                    raw_err = (await resp.aread()).decode("utf-8", "ignore")
                    raise SubQAPIError(resp.status_code, raw_err[:400])

                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    payload = line[5:].strip()
                    if payload == "[DONE]":
                        saw_done = True
                        yield {
                            "type": "done",
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                        }
                        break
                    try:
                        chunk = json.loads(payload)
                    except json.JSONDecodeError:
                        continue

                    usage = chunk.get("usage")
                    choices = chunk.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta") or {}
                        r_txt = delta.get("reasoning")
                        c_txt = delta.get("content")
                        if r_txt:
                            yield {"type": "reasoning_delta", "text": r_txt}
                        if c_txt:
                            yield {"type": "content_delta", "text": c_txt}
                    if usage:
                        yield {"type": "usage", "usage": usage}

        if not saw_done:
            raise SubQAPIError(502, "Savant SSE stream closed before data: [DONE]")
