from __future__ import annotations

import asyncio
import time
from collections import Counter
from pathlib import Path
from typing import Any

from backend.generator.apt_generator import GeneratedDataset
from backend.models import SnapWindowScore
from backend.subq_client import SubQClient


CHAFF_PREFIXES = (
    "KUBE_PROBE ",
    "ALB_HEALTH ",
    "PROM_SCRAPE ",
    "CW_METRICS ",
)


def is_pure_heartbeat_line(line: str) -> bool:
    """Identifies deterministic steady-state infrastructure healthcheck/probe chaff."""
    parts = line.split(" ", 2)
    if len(parts) < 3:
        return False
    body = parts[2]
    return body.startswith(CHAFF_PREFIXES) and (
        "ok_steady_state_heartbeat" in body
        or 'path="/ping" response_code=200' in body
        or 'job="node-exporter"' in body
        or 'status="NOMINAL_IDLE"' in body
    )


def _event_signature(line: str) -> str:
    """Extracts a coarse event signature (SOURCE + first key=val) for statistical rarity preservation."""
    parts = line.split(" ", 4)
    if len(parts) < 4:
        return line[:40]
    return f"{parts[2]}:{parts[3][:32]}"


def _build_stage1_questions() -> dict[str, dict[str, Any]]:
    return {
        "strip_heartbeat_chaff": {
            "type": "noul",
            "instructions": (
                "Can pure steady-state infrastructure healthcheck lines (such as KUBE_PROBE /healthz 200, "
                "ALB_HEALTH /ping 200, PROM_SCRAPE node-exporter up, or CW_METRICS NOMINAL_IDLE) in "
                "this window be safely stripped while keeping 100% of identity, CI/CD, cloud audit, "
                "container, process, storage, and network flow records?"
            ),
            "criteria": {
                "true": "Healthcheck lines carry zero authentication, state mutation, or lateral-movement causality",
                "false": "Healthcheck lines contain anomalous failures, payloads, or exploit traces",
            },
        },
        "contains_suspicious_pivot": {
            "type": "noul",
            "instructions": (
                "Does the operational telemetry in this window contain any potential security anomaly, "
                "unusual credential usage, privilege escalation, cross-boundary lateral movement, "
                "configuration/policy drift, sensitive data staging, or anomalous outbound egress?"
            ),
            "criteria": {
                "true": "At least one subtle or overt security-relevant anomaly or pivot is present",
                "false": "Only routine baseline user logins, normal builds, and standard service reads",
            },
        },
        "anomaly_severity": {
            "type": "score",
            "instructions": "Rate the forensic signal / intrusion anomaly level of this telemetry window.",
            "criteria": [
                "Routine baseline enterprise operations",
                "Minor benign operational noise or blocked edge scan",
                "Subtle credential, workflow, or lateral movement pivot",
                "High-confidence persistence backdoor, sensitive data staging, or active exfiltration",
            ],
        },
        "dominant_tactic": {
            "type": "choice",
            "instructions": "Which MITRE ATT&CK stage best characterizes any suspicious activity in this window?",
            "criteria": {
                "benign_baseline": "Routine enterprise activity or verified false-positive scan/MFA noise",
                "initial_access": "Suspicious initial authentication, OAuth/SSO token abuse, or external entry",
                "execution_cicd": "Workflow, build script, command, or background process execution",
                "credential_access": "Secret store, parameter, key, or metadata credential harvesting",
                "lateral_movement": "Cross-network, bastion, container, or remote service pivot",
                "persistence": "IAM policy widening, new access key, scheduled task, or durable implant",
                "collection_staging": "Database export or sensitive archive staging in storage",
                "exfiltration": "Anomalous external outbound transfer or covert DNS/HTTPS egress",
            },
        },
    }


async def run_snap_stage1_packer(
    dataset: GeneratedDataset,
    client: SubQClient,
    diagram_path: Path | None = None,
    max_window_eval_lines: int = 1200,
) -> tuple[list[str], list[SnapWindowScore], float]:
    """
    Stage 1: Scenario-agnostic parallel SubQ Snap 1.3 (`POST /v1/systemone`) triage across
    chronological telemetry windows. Uses statistical signature rarity so rare low-and-slow
    events are always surfaced to Snap without hardcoded scenario keywords, strips pure
    steady-state probe chaff when `strip_heartbeat_chaff.noul >= 0.5`, and preserves 100%
    of non-chaff operational lines for Savant's single-pass context window.
    """
    t0 = time.perf_counter()
    questions = _build_stage1_questions()
    images = None
    if diagram_path and diagram_path.exists():
        images = [{"mediaType": "image/png", "base64": client.encode_image_raw_b64(diagram_path)}]

    sem = asyncio.Semaphore(7)

    async def _eval_window(win: dict[str, Any]) -> tuple[list[str], SnapWindowScore]:
        lines: list[str] = win["sample_lines"]
        op_lines = [ln for ln in lines if not is_pure_heartbeat_line(ln)]
        chaff_lines = [ln for ln in lines if is_pure_heartbeat_line(ln)]

        # Statistical rarity preservation: keep ALL rare event signatures (occurring <= 12 times
        # in the window) + uniform sample of high-frequency operational lines — zero scenario hints!
        sig_counts = Counter(_event_signature(ln) for ln in op_lines)
        rare_ops = [ln for ln in op_lines if sig_counts[_event_signature(ln)] <= 12]
        step = max(1, len(op_lines) // max(1, max_window_eval_lines))
        sampled_ops = op_lines[::step]
        merged_eval = list(dict.fromkeys(rare_ops + sampled_ops))[: max_window_eval_lines + 250]
        chaff_sample = chaff_lines[:40]

        state_payload = {
            "window_id": win["window_id"],
            "day_range": win["day_range"],
            "total_lines_in_window": len(lines),
            "heartbeat_chaff_count": len(chaff_lines),
            "heartbeat_chaff_sample": "\n".join(chaff_sample),
            "operational_and_security_telemetry": "\n".join(merged_eval),
        }

        async with sem:
            res, lat_ms = await client.decide(
                state=state_payload,
                questions=questions,
                images=images,
            )

        ans = res.get("answers", {})
        strip_prob = float(ans.get("strip_heartbeat_chaff", {}).get("noul", 0.95))
        pivot_prob = float(ans.get("contains_suspicious_pivot", {}).get("noul", 0.0))
        anom_raw = float(ans.get("anomaly_severity", {}).get("score", 0.0))
        tactic = str(ans.get("dominant_tactic", {}).get("choice", "benign_baseline"))

        kept = op_lines if strip_prob >= 0.5 else lines
        score_obj = SnapWindowScore(
            window_id=win["window_id"],
            day_range=win["day_range"],
            raw_tokens=win["raw_tokens"],
            kept_tokens=win["kept_tokens"] if strip_prob >= 0.5 else win["raw_tokens"],
            dropped_noise_tokens=win["dropped_noise_tokens"] if strip_prob >= 0.5 else 0,
            contains_pivot_prob=round(pivot_prob, 4),
            anomaly_score=round(anom_raw, 3),
            dominant_tactic=tactic,
            latency_ms=lat_ms,
        )
        return kept, score_obj

    results = await asyncio.gather(*[_eval_window(w) for w in dataset.windows])
    packed_all: list[str] = []
    window_scores: list[SnapWindowScore] = []
    for kept_chunk, sc in results:
        packed_all.extend(kept_chunk)
        window_scores.append(sc)

    total_wall_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return packed_all, window_scores, total_wall_ms
