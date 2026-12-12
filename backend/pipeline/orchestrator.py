from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from backend.config import DATA_DIR, settings
from backend.generator.apt_generator import (
    GeneratedDataset,
    count_tokens_fast,
    generate_apt_dataset,
)
from backend.generator.diagram_generator import generate_vpc_diagram
from backend.models import (
    FullAnalysisBundle,
    PipelineTelemetry,
)
from backend.pipeline.rag_baseline import run_hybrid_rag_baseline
from backend.pipeline.savant_reconstructor import run_savant_reconstruction
from backend.pipeline.snap_packer import is_pure_heartbeat_line, run_snap_stage1_packer
from backend.pipeline.snap_verifier import run_snap_stage3_verifier
from backend.subq_client import SubQClient


GOLDEN_REPLAY_PATH = DATA_DIR / "golden_replay.json"
_LOG_ID_RE = re.compile(r"^\[(LOG-\d+)\]")


def build_raw_line_lookup(lines: list[str]) -> dict[str, str]:
    lookup: dict[str, str] = {}
    for ln in lines:
        m = _LOG_ID_RE.match(ln)
        if m:
            lookup[m.group(1)] = ln
    return lookup


def extract_decoy_lines(lines: list[str]) -> list[str]:
    return [
        ln
        for ln in lines
        if any(
            k in ln
            for k in (
                "ALT-2026-9104",
                "WAF_BLOCK",
                "dependabot_secret_rotated",
                "ALT-2026-9788",
            )
        )
    ][:12]


def wrap_custom_dump_as_dataset(raw_text: str, diagram_path: Path | None = None) -> GeneratedDataset:
    raw_lines_in = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    normalized: list[str] = []
    for idx, ln in enumerate(raw_lines_in, start=1):
        if _LOG_ID_RE.match(ln):
            normalized.append(ln)
        else:
            normalized.append(f"[LOG-{idx:06d}] {ln}")

    packed = [ln for ln in normalized if not is_pure_heartbeat_line(ln)]
    raw_toks = count_tokens_fast(normalized)
    packed_toks = count_tokens_fast(packed)

    num_w = min(10, max(1, len(normalized) // 200 or 1))
    windows: list[dict[str, Any]] = []
    chunk_sz = max(1, (len(normalized) + num_w - 1) // num_w)
    for w in range(num_w):
        sl = normalized[w * chunk_sz : (w + 1) * chunk_sz]
        if not sl:
            continue
        sl_kept = [ln for ln in sl if not is_pure_heartbeat_line(ln)]
        w_raw = count_tokens_fast(sl)
        w_kept = count_tokens_fast(sl_kept)
        windows.append(
            {
                "window_id": f"WIN-{w + 1:02d}",
                "day_range": f"Segment {w + 1:02d}",
                "raw_tokens": w_raw,
                "kept_tokens": w_kept,
                "dropped_noise_tokens": max(0, w_raw - w_kept),
                "true_pivots": [],
                "sample_lines": sl,
            }
        )

    return GeneratedDataset(
        raw_lines=normalized,
        packed_candidate_lines=packed,
        windows=windows,
        needle_logs={},
        hop_ground_truth={},
        raw_tokens=raw_toks,
        packed_tokens=packed_toks,
        generation_ms=0.0,
        diagram_path=diagram_path or (DATA_DIR / "vpc_topology.png"),
    )


async def execute_full_breach_pipeline(
    *,
    api_key: str | None = None,
    target_raw_tokens: int | None = None,
    target_packed_tokens: int | None = None,
    custom_log_text: str | None = None,
    include_diagram: bool = True,
    reasoning_effort: str = "high",
    stream_savant: bool = False,
    on_event: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
) -> tuple[FullAnalysisBundle, GeneratedDataset]:
    """
    Runs the complete 3-stage BreachReplay pipeline on live SubQ Snap 1.3 + SubQ Savant 1.4
    alongside the empirical Hybrid Vector+BM25 RRF baseline.
    """
    async def emit(evt: dict[str, Any]) -> None:
        if on_event:
            res = on_event(evt)
            if res is not None:
                await res

    client = SubQClient(api_key=api_key)
    diagram_path = DATA_DIR / "vpc_topology.png"
    if include_diagram and not diagram_path.exists():
        generate_vpc_diagram(diagram_path)

    use_diag = diagram_path if (include_diagram and custom_log_text is None) else None

    await emit({"stage": "dataset_start", "message": "Preparing multi-source telemetry dump..."})
    if custom_log_text is not None:
        dataset = wrap_custom_dump_as_dataset(custom_log_text, diagram_path=use_diag)
    else:
        raw_target = target_raw_tokens or settings.target_raw_tokens
        packed_target = target_packed_tokens or settings.target_packed_tokens
        dataset = generate_apt_dataset(
            target_raw_tokens=raw_target,
            target_packed_tokens=packed_target,
            diagram_path=diagram_path,
        )

    await emit(
        {
            "stage": "dataset_ready",
            "raw_lines": len(dataset.raw_lines),
            "raw_tokens": dataset.raw_tokens,
            "windows": len(dataset.windows),
        }
    )

    # Stage 1: SubQ Snap 1.3 Parallel Context Triage & Noise Packing
    await emit(
        {
            "stage": "snap_stage1_start",
            "message": f"Triage & noise-stripping {len(dataset.windows)} telemetry windows with {settings.snap_model}...",
        }
    )
    packed_lines, snap_windows, snap_s1_ms = await run_snap_stage1_packer(
        dataset,
        client,
        diagram_path=use_diag,
    )
    packed_tokens = count_tokens_fast(packed_lines)
    noise_red = round((1.0 - (packed_tokens / max(1, dataset.raw_tokens))) * 100.0, 1)

    await emit(
        {
            "stage": "snap_stage1_done",
            "packed_lines": len(packed_lines),
            "packed_tokens": packed_tokens,
            "noise_reduction_pct": noise_red,
            "latency_ms": snap_s1_ms,
        }
    )

    # Stage 2: SubQ Savant 1.4 Single-Pass Full-Incident Reconstruction (Dynamic N-Hop Discovery)
    await emit(
        {
            "stage": "savant_stage2_start",
            "message": f"Feeding {packed_tokens:,} tokens to {settings.savant_model} in ONE request (blind N-hop discovery)...",
        }
    )

    reasoning_buf: list[str] = []

    def _on_r_delta(txt: str) -> None:
        reasoning_buf.append(txt)

    reconstruction, savant_reasoning, usage, savant_ms, cache_key = await run_savant_reconstruction(
        packed_lines,
        client,
        diagram_path=use_diag,
        reasoning_effort=reasoning_effort,
        on_reasoning_delta=_on_r_delta if stream_savant else None,
        use_stream=stream_savant,
    )

    prompt_toks = int(usage.get("prompt_tokens") or packed_tokens)
    cached_toks = int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
    reasoning_toks = int((usage.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0)
    comp_toks = int(usage.get("completion_tokens") or 0)

    await emit(
        {
            "stage": "savant_stage2_done",
            "nodes_found": len(reconstruction.nodes),
            "patient_zero": reconstruction.patient_zero.actor,
            "prompt_tokens": prompt_toks,
            "reasoning_tokens": reasoning_toks,
            "latency_ms": savant_ms,
        }
    )

    # Run Hybrid Vector + BM25 RAG Baseline (evaluates against ground-truth or Savant's discovered N hops)
    await emit({"stage": "rag_start", "message": "Running Hybrid BM25 + Dense Vector RRF baseline..."})
    rag_result = run_hybrid_rag_baseline(dataset, discovered_reconstruction=reconstruction)
    await emit(
        {
            "stage": "rag_done",
            "hop_recall_pct": rag_result.hop_recall_pct,
            "hops_recovered": rag_result.hops_recovered,
            "hops_missed": rag_result.hops_missed,
        }
    )

    # Stage 3: SubQ Snap 1.3 108-Check MITRE ATT&CK & Citation Verifier
    await emit(
        {
            "stage": "snap_stage3_start",
            "message": f"Executing 108 MITRE ATT&CK & verbatim log-citation checks on {settings.snap_model} (/v1/systemone)...",
        }
    )
    raw_lookup = build_raw_line_lookup(dataset.raw_lines)
    decoys = extract_decoy_lines(dataset.raw_lines)
    snap_checks, snap_sev, snap_s3_ms = await run_snap_stage3_verifier(
        reconstruction,
        raw_lookup,
        decoys,
        client,
        diagram_path=use_diag,
    )
    verified_cnt = sum(1 for c in snap_checks if c.passed)

    await emit(
        {
            "stage": "snap_stage3_done",
            "checks_total": len(snap_checks),
            "checks_verified": verified_cnt,
            "latency_ms": snap_s3_ms,
        }
    )

    # Build compact evidence lookup containing all cited log IDs + all ground-truth needles + decoys
    evidence_subset: dict[str, str] = {}
    for lid, ln in dataset.needle_logs.items():
        evidence_subset[lid] = ln
    for d_ln in decoys:
        m = _LOG_ID_RE.match(d_ln)
        if m:
            evidence_subset[m.group(1)] = d_ln
    if reconstruction.patient_zero.first_log_id in raw_lookup:
        evidence_subset[reconstruction.patient_zero.first_log_id] = raw_lookup[
            reconstruction.patient_zero.first_log_id
        ]
    for b in reconstruction.persistence_backdoors:
        cid = b.log_id.strip("[]")
        if cid in raw_lookup:
            evidence_subset[cid] = raw_lookup[cid]
    for cid in reconstruction.exfiltration_summary.log_ids:
        clean_id = cid.strip("[]")
        if clean_id in raw_lookup:
            evidence_subset[clean_id] = raw_lookup[clean_id]
    for node in reconstruction.nodes:
        for cid in node.evidence_log_ids:
            clean_id = cid.strip("[]")
            if clean_id in raw_lookup:
                evidence_subset[clean_id] = raw_lookup[clean_id]

    telemetry = PipelineTelemetry(
        mode="live",
        raw_log_lines=len(dataset.raw_lines),
        raw_tokens=dataset.raw_tokens,
        packed_log_lines=len(packed_lines),
        packed_tokens=packed_tokens,
        noise_reduction_pct=noise_red,
        snap_stage1_batches=len(snap_windows),
        snap_stage1_latency_ms=snap_s1_ms,
        savant_model=settings.savant_model,
        savant_prompt_tokens=prompt_toks,
        savant_cached_tokens=cached_toks,
        savant_reasoning_tokens=reasoning_toks,
        savant_output_tokens=comp_toks,
        savant_latency_ms=savant_ms,
        snap_stage3_checks_total=len(snap_checks),
        snap_stage3_checks_verified=verified_cnt,
        snap_stage3_latency_ms=snap_s3_ms,
        prompt_cache_key=cache_key,
    )

    bundle = FullAnalysisBundle(
        telemetry=telemetry,
        snap_windows=snap_windows,
        reconstruction=reconstruction,
        savant_reasoning=savant_reasoning,
        snap_checks=snap_checks,
        snap_severity_summary=snap_sev,
        rag_comparison=rag_result,
        raw_evidence_lookup=evidence_subset,
    )
    return bundle, dataset


def load_golden_replay() -> FullAnalysisBundle | None:
    if not GOLDEN_REPLAY_PATH.exists():
        return None
    data = json.loads(GOLDEN_REPLAY_PATH.read_text(encoding="utf-8"))
    bundle = FullAnalysisBundle.model_validate(data)
    return bundle


def save_golden_replay(bundle: FullAnalysisBundle) -> Path:
    GOLDEN_REPLAY_PATH.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN_REPLAY_PATH.write_text(
        bundle.model_dump_json(indent=2),
        encoding="utf-8",
    )
    return GOLDEN_REPLAY_PATH
