from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.models import ATTACK_RECONSTRUCTION_JSON_SCHEMA, AttackReconstruction
from backend.subq_client import SubQClient


SAVANT_SYSTEM_PROMPT = """You are BreachReplay, a Principal DFIR & Threat Hunting Engine powered by SubQ Savant's 4M-token full-context attention.

You are analyzing an ENTIRE multi-source enterprise security telemetry dump (and, when provided, the organization's Cloud & Network Topology Diagram PNG) in ONE single pass—with ZERO RAG and ZERO chunking.

CRITICAL FORENSIC INSTRUCTIONS:
1. Discover the intrusion organically from the raw evidence: do NOT assume a fixed number of hops. Reconstruct the exact causal attack DAG (`nodes` + `edges`)—whether it has 3 hops, 5 hops, 7 hops, 12+ hops, or branching lateral/persistence paths.
2. Trace every transitive pivot backward and forward across the full timespan. Attackers frequently mutate linking identifiers at each boundary (e.g., user email -> SSO device ID -> bastion/CI host IP -> ephemeral cloud STS key -> secret/parameter -> network peering/SNAT -> container pod/PID -> IAM role or new access key -> storage staging path -> external egress IP/domain). Explicitly resolve each identifier handoff.
3. If an infrastructure/VPC architecture diagram image is attached, correlate subnet CIDRs, peering routes, security boundaries, and NAT/SNAT gateways on the diagram directly against IP flows and audit events in the logs (and report what the visual diagram revealed in `visual_architecture_finding`; if no diagram is attached, summarize the inferred network/identity topology from the logs).
4. Separate genuine causal intrusion stages from routine background operations and false-positive security alerts (such as helpdesk-verified MFA glitches, blocked edge scans with zero backend reachability, or authorized vulnerability sweeps).
5. Every `first_log_id`, `log_id`, and `evidence_log_ids` entry MUST cite exact `LOG-XXXXXX` IDs (formatted as `"LOG-XXXXXX"` without brackets) that appear verbatim in the provided log dump, and `evidence_excerpts` must quote exact lines from the dump.
6. Number `hop_number` sequentially starting from `0` (`id`: `"H0"`, `"H1"`, ..., `"H{N-1}"`) in chronological order (`day` = integer day offset starting at `1` for the earliest day in the dump), and connect causal transitions in `edges` explaining both the exact `pivot_identifier` and `why_rag_misses_link`.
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
    has_diag = bool(diagram_path and diagram_path.exists())
    diag_clause = (
        "Correlate the attached Cloud & VPC Architecture Diagram PNG with the complete multi-source "
        "telemetry dump below. "
        if has_diag
        else "Analyze the complete multi-source telemetry dump below in full context. "
    )
    user_prompt = (
        "FORENSIC RECONSTRUCTION TASK:\n"
        f"{diag_clause}"
        "Identify all active or completed intrusion alerts/exfiltration events, trace every transitive "
        "hop all the way back to Patient Zero, discover the true number of causal hops (H0..H{N-1}) and "
        "any branching edges without omitting intermediate pivots, uncover all stealth persistence "
        "mechanisms, cite verbatim LOG-XXXXXX IDs, and generate a prioritized containment playbook.\n\n"
        f"=== BEGIN FULL MULTI-SOURCE TELEMETRY DUMP ({len(packed_lines):,} EVENTS) ===\n"
        f"{log_blob}\n"
        "=== END FULL MULTI-SOURCE TELEMETRY DUMP ==="
    )

    content_parts: list[dict[str, Any]] = []
    if has_diag and diagram_path is not None:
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
    Stage 2: Blind, scenario-agnostic single-pass SubQ Savant 1.4 (`subq-savant-1.4`)
    full-context reconstruction discovering arbitrary N-hop / branching attack DAGs.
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
    Uses SubQ Savant's `prompt_cache_key` (`x-session-id`) with the identical prompt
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
                "Cite exact [LOG-XXXXXX] IDs, timestamps, IPs, identities, and infrastructure components "
                "from the full telemetry dump in your answer. Keep your response crisp, actionable, and technical."
            ),
        }
    )

    data, latency_ms = await client.chat_completion(
        base_messages,
        reasoning_effort="low",
        max_tokens=None,  # Omit cap per SubQ docs so reasoning + answer never truncate on 2.25M prompts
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
