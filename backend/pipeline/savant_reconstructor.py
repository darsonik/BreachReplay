from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.models import ATTACK_RECONSTRUCTION_JSON_SCHEMA, AttackReconstruction
from backend.subq_client import SubQClient


SAVANT_SYSTEM_PROMPT = """You are BreachReplay, a Principal DFIR & Threat Hunting Engine powered by SubQ Savant's 4M-token full-context attention.

You are analyzing an ENTIRE 21-day multi-source enterprise telemetry dump alongside the organization's Cloud & VPC Topology Diagram PNG in ONE single pass—with ZERO RAG and ZERO chunking.

CRITICAL FORENSIC INSTRUCTIONS:
1. Trace the complete transitive "low-and-slow" intrusion chain backward and forward across all 21 days—from the final Day 21 egress alert (`ALT-2026-9941` on NAT VIP `10.42.0.5` -> `telemetry-cdn-sync.net`) all the way back to Patient Zero on Day 1.
2. Notice how the linking identifier changes at EVERY hop (e.g., user email -> Okta device_id -> GitHub workflow commit -> self-hosted runner IP -> temporary STS accessKeyId -> SSM kubeconfig -> cross-VPC peering route -> EKS pod IP & PID -> widened IAM backup role trust condition -> hidden S3 `.chk/` staging prefix -> SNAT masked egress IP). Resolve every transitive join explicitly.
3. Correlate the attached VPC & IAM Topology Diagram PNG with the logs: explain how traffic crossed between `vpc-0a88f1` (`10.24.18.0/24`) and `vpc-0f91c4` (`10.42.119.0/24`) via any undocumented/legacy peering path, and how NAT Gateway SNAT masked the true origin pod IP in external egress & Route53 DNS logs.
4. Distinguish genuine causal intrusion hops from benign operational background activity and false-positive red herrings (such as IT-verified MFA failures, blocked edge SQLi WAF scans, routine Dependabot rotations, or authorized Qualys scans).
5. Every `first_log_id`, `log_id`, and `evidence_log_ids` entry MUST cite exact `[LOG-XXXXXX]` IDs (formatted as `"LOG-XXXXXX"`) that appear verbatim in the provided log dump, and `evidence_excerpts` must quote exact lines from the dump.
6. Order `nodes` chronologically from Hop 0 (`H0`) through the final exfiltration hop (`H6`), and connect them in `edges` explaining both the exact `pivot_identifier` and `why_rag_misses_link`.
"""


def build_session_cache_key(packed_lines: list[str]) -> str:
    digest = hashlib.sha256(
        f"{len(packed_lines)}:{packed_lines[0] if packed_lines else ''}:{packed_lines[-1] if packed_lines else ''}".encode()
    ).hexdigest()[:16]
    return f"breachreplay-incident-{digest}"


def build_incident_messages(
    packed_lines: list[str],
    client: SubQClient,
    diagram_path: Path | None = None,
) -> list[dict[str, Any]]:
    log_blob = "\n".join(packed_lines)
    user_prompt = (
        "INCIDENT TRIGGER ALERT:\n"
        "On Day 21, SOC Alert ALT-2026-9941 fired on anomalous outbound HTTPS chunked transfers "
        "and high-entropy DNS TXT queries from NAT VIP 10.42.0.5 to telemetry-cdn-sync.net (198.51.100.77).\n\n"
        "TASK:\n"
        "Correlate the attached Cloud & VPC Architecture Diagram PNG with the entire 21-day packed "
        "multi-source telemetry dump below. Reconstruct the complete end-to-end attack DAG (H0..H6), "
        "pinpoint Patient Zero with exact log IDs and timestamps, uncover all stealth persistence "
        "backdoors, explain the visual architecture findings, and provide prioritized containment commands.\n\n"
        f"=== BEGIN FULL 21-DAY MULTI-SOURCE TELEMETRY DUMP ({len(packed_lines):,} EVENTS) ===\n"
        f"{log_blob}\n"
        "=== END FULL 21-DAY MULTI-SOURCE TELEMETRY DUMP ==="
    )

    content_parts: list[dict[str, Any]] = []
    if diagram_path and diagram_path.exists():
        content_parts.append(
            {
                "type": "image_url",
                "image_url": {"url": client.encode_image_data_uri(diagram_path, "image/png")},
            }
        )
    content_parts.append({"type": "text", "text": user_prompt})

    return [
        {"role": "system", "content": SAVANT_SYSTEM_PROMPT},
        {"role": "user", "content": content_parts},
    ]


async def run_savant_reconstruction(
    packed_lines: list[str],
    client: SubQClient,
    diagram_path: Path | None = None,
    reasoning_effort: str = "high",
    on_reasoning_delta: Callable[[str], None] | None = None,
    use_stream: bool = False,
) -> tuple[AttackReconstruction, str, dict[str, Any], float, str]:
    """
    Stage 2: Single-pass SubQ Savant 1.4 (`subq-savant-1.4`) full-context reconstruction.
    Returns `(AttackReconstruction, reasoning_text, usage_dict, latency_ms, prompt_cache_key)`.
    """
    cache_key = build_session_cache_key(packed_lines)
    messages = build_incident_messages(packed_lines, client, diagram_path)

    if use_stream:
        reasoning_chunks: list[str] = []
        content_chunks: list[str] = []
        usage: dict[str, Any] = {}
        latency_ms = 0.0
        async for evt in client.stream_chat_completion(
            messages,
            reasoning_effort=reasoning_effort,
            response_schema=ATTACK_RECONSTRUCTION_JSON_SCHEMA,
            schema_name="breach_reconstruction",
            max_tokens=32768,
            prompt_cache_key=cache_key,
        ):
            if evt["type"] == "reasoning_delta":
                reasoning_chunks.append(evt["text"])
                if on_reasoning_delta:
                    on_reasoning_delta(evt["text"])
            elif evt["type"] == "content_delta":
                content_chunks.append(evt["text"])
            elif evt["type"] == "usage":
                usage = evt["usage"]
            elif evt["type"] == "done":
                latency_ms = evt["latency_ms"]

        full_json_str = "".join(content_chunks).strip()
        parsed = AttackReconstruction.model_validate(json.loads(full_json_str))
        return parsed, "".join(reasoning_chunks), usage, latency_ms, cache_key

    data, latency_ms = await client.chat_completion(
        messages,
        reasoning_effort=reasoning_effort,
        response_schema=ATTACK_RECONSTRUCTION_JSON_SCHEMA,
        schema_name="breach_reconstruction",
        max_tokens=32768,
        prompt_cache_key=cache_key,
        metadata={"app": "breachreplay", "stage": "savant_full_incident_pass"},
    )
    choice = data["choices"][0]
    msg = choice["message"]
    reasoning_text = msg.get("reasoning") or ""
    raw_content = msg.get("content") or "{}"
    parsed = AttackReconstruction.model_validate(json.loads(raw_content))
    usage = data.get("usage") or {}
    return parsed, reasoning_text, usage, latency_ms, cache_key


async def ask_cached_forensic_question(
    question: str,
    packed_lines: list[str],
    prior_reconstruction: AttackReconstruction,
    client: SubQClient,
    diagram_path: Path | None = None,
    prompt_cache_key: str | None = None,
) -> dict[str, Any]:
    """
    Uses SubQ Savant's `prompt_cache_key` (`x-session-id`) with the identical 2.3M-token
    prefix so follow-up DFIR questions hit cached prompt tokens!
    """
    cache_key = prompt_cache_key or build_session_cache_key(packed_lines)
    base_messages = build_incident_messages(packed_lines, client, diagram_path)
    base_messages.append(
        {
            "role": "assistant",
            "content": prior_reconstruction.model_dump_json(),
        }
    )
    base_messages.append(
        {
            "role": "user",
            "content": (
                f"FOLLOW-UP FORENSIC ANALYST QUESTION:\n{question}\n\n"
                "Cite exact [LOG-XXXXXX] IDs, timestamps, IPs, IAM ARNs, and VPC architecture components "
                "from the full telemetry dump in your answer. Keep your response crisp, actionable, and technical."
            ),
        }
    )

    data, latency_ms = await client.chat_completion(
        base_messages,
        reasoning_effort="low",
        max_tokens=8192,
        prompt_cache_key=cache_key,
        metadata={"app": "breachreplay", "stage": "cached_forensic_qa"},
    )
    msg = data["choices"][0]["message"]
    usage = data.get("usage") or {}
    cached_toks = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)
    reasoning_toks = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens", 0)
    return {
        "answer": msg.get("content") or "",
        "reasoning": msg.get("reasoning") or "",
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "cached_tokens": cached_toks,
        "reasoning_tokens": reasoning_toks,
        "completion_tokens": usage.get("completion_tokens", 0),
        "latency_ms": latency_ms,
        "prompt_cache_key": cache_key,
    }
