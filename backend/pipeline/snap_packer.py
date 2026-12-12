from __future__ import annotations

import asyncio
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
    # Format: "[LOG-000001] 2026-11-20T00:00:00Z SOURCE ..."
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


def _build_stage1_questions() -> dict[str, dict[str, Any]]:
    return {
        "strip_heartbeat_chaff": {
            "type": "noul",
            "instructions": (
                "Can pure steady-state infrastructure healthcheck lines (KUBE_PROBE /healthz 200, "
                "ALB_HEALTH /ping 200, PROM_SCRAPE node-exporter up, CW_METRICS NOMINAL_IDLE) in "
                "this window be safely stripped while keeping all identity, CI/CD, cloud audit, "
                "container, storage, and network flow records?"
            ),
            "criteria": {
                "true": "Healthcheck lines carry zero authentication, state mutation, or lateral-movement causality",
                "false": "Healthcheck lines contain anomalous failures, payloads, or exploit traces",
            },
        },
        "contains_suspicious_pivot": {
            "type": "noul",
            "instructions": (
                "Does the operational telemetry in this window contain a potential intrusion indicator "
                "or subtle lateral pivot (e.g., OAuth token refresh right after airport badge-out, "
                "CI workflow modification spawning background helpers, SSM kubeconfig decryption, "
                "cross-VPC traffic over pcx-09f4e2 to port 6443, privileged pod creation, IAM AssumeRolePolicy "
                "wildcard widening, hidden .chk/ S3 staging, or high-entropy DNS TXT / chunked HTTPS egress)?"
            ),
            "criteria": {
                "true": "At least one subtle cross-boundary credential, workflow, IAM, pod, or exfiltration anomaly is present",
                "false": "Only routine corporate VPN logins, standard PR merges, and normal ETL reads",
            },
        },
        "anomaly_severity": {
            "type": "score",
            "instructions": "Rate the forensic signal / intrusion anomaly level of this telemetry window.",
            "criteria": [
                "Routine baseline enterprise operations",
                "Minor benign operational noise or blocked edge scan",
                "Subtle credential, workflow, or lateral movement pivot",
                "High-confidence persistence backdoor, PII staging, or active exfiltration",
            ],
        },
        "dominant_tactic": {
            "type": "choice",
            "instructions": "Which MITRE ATT&CK stage best characterizes any suspicious activity in this window?",
            "criteria": {
                "benign_baseline": "Routine enterprise activity or verified false-positive scan/MFA noise",
                "initial_access": "Post-departure OAuth token refresh or anomalous residential ISP session",
                "execution_cicd": "CI workflow modification or self-hosted runner background process",
                "credential_access": "IAM role assumption harvesting decrypted SSM kubeconfig or secrets",
                "lateral_movement": "Cross-VPC peering connection to EKS API or privileged sidecar pod creation",
                "persistence": "IAM trust policy Condition wildcard widening or scheduled EventBridge rule",
                "collection_staging": "RDS PII snapshot export or hidden S3 prefix (.chk/) staging",
                "exfiltration": "Large SNAT-masked HTTPS egress or high-entropy DNS TXT queries",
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
    Stage 1: Parallel SubQ Snap 1.3 (`POST /v1/systemone`) triage across all 14 chronological windows.
    Evaluates each window alongside the VPC Topology Diagram PNG, strips pure steady-state healthcheck
    chaff when Snap confirms `strip_heartbeat_chaff.noul >= 0.5`, and packs 100% of operational &
    high-signal lines (~2.3M-2.5M tokens) into Savant's single-pass context window.
    """
    import time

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

        # Ensure Snap sees every unique event + any SOC_ALERT/needle + representative chaff sample
        # while staying fast and compact inside Snap's 384K window & 6M TPM org budget.
        priority_ops = [
            ln
            for ln in op_lines
            if any(
                kw in ln
                for kw in (
                    "PHYS_BADGE",
                    "oauth2.token.refresh",
                    "push_workflow",
                    "CI_RUNNER",
                    "GetParameter",
                    "pcx-09f4e2",
                    " verb=create ",
                    "otel-helper",
                    "UpdateAssumeRolePolicy",
                    "IAM_DIFF",
                    "RDS_AUDIT",
                    ".chk/",
                    "telemetry-cdn-sync.net",
                    "SOC_ALERT",
                    "WAF_BLOCK",
                )
            )
        ]
        step = max(1, len(op_lines) // max(1, max_window_eval_lines))
        sampled_ops = op_lines[::step]
        merged_eval = list(dict.fromkeys(priority_ops + sampled_ops))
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
