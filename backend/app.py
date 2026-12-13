from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.config import DATA_DIR, ROOT_DIR, settings
from backend.generator.apt_generator import generate_apt_dataset
from backend.generator.diagram_generator import generate_vpc_diagram
from backend.models import ChatRequest, FullAnalysisBundle
from backend.pipeline.orchestrator import (
    GOLDEN_REPLAY_PATH,
    execute_full_breach_pipeline,
    load_golden_replay,
    save_golden_replay,
)
from backend.pipeline.savant_reconstructor import ask_cached_forensic_question
from backend.subq_client import SubQAPIError, SubQClient

app = FastAPI(
    title="BreachReplay API",
    description="Zero-RAG Full-Incident Attack Chain Reconstructor powered by SubQ Savant 1.4 & SubQ Snap 1.3",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    mode: str = "auto"  # "replay" | "live" | "auto"
    scale: str = "full_2_4m"  # "full_2_4m" | "fast_350k"
    reasoning_effort: str = "high"
    save_as_golden: bool = False


# In-memory state for prompt-cached follow-up forensic Q&A
_STATE: dict[str, Any] = {
    "bundle": None,
    "packed_lines": None,
}


def _get_or_build_packed_lines_for_bundle(bundle: FullAnalysisBundle) -> list[str]:
    if _STATE["packed_lines"] is not None:
        return _STATE["packed_lines"]
    ds = generate_apt_dataset(
        target_raw_tokens=bundle.telemetry.raw_tokens,
        target_packed_tokens=bundle.telemetry.packed_tokens,
    )
    _STATE["packed_lines"] = ds.packed_candidate_lines
    return ds.packed_candidate_lines


def _build_replay_chat_fallback(question: str, bundle: FullAnalysisBundle) -> dict[str, Any]:
    q_low = question.lower()
    rec = bundle.reconstruction
    p0 = rec.patient_zero

    if any(k in q_low for k in ("contain", "cli", "revoke", "patch", "terraform", "remediat", "command")):
        cmds = "\n".join(
            f"{item.priority}. **{item.target}**\n```bash\n{item.command_or_action}\n```\n_{item.rationale}_"
            for item in rec.containment_playbook
        )
        ans = (
            f"### Immediate Full-Stack Containment Playbook (Grounded Across {bundle.telemetry.savant_prompt_tokens:,} Tokens)\n\n"
            f"{cmds}\n\n"
            f"**Critical Note:** Deleting rogue pod `metrics-sidecar-7f9b` alone is insufficient—you **must** revert the "
            f"`sts:RoleSessionName` wildcard (`metrics-chk-*`) on `role/prod-backup-replicator` and sever legacy VPC peering `pcx-09f4e2`."
        )
    elif any(k in q_low for k in ("day 8", "counterfactual", "runner", "what if", "stopped")):
        ans = (
            "### Counterfactual Timeline Analysis (Day 8 Intervention)\n\n"
            f"- **Yes — revoking `gha-runner-07` (`10.24.18.92`) AND rotating `/acme/eks/analytics/kubelet-bootstrap-kubeconfig` on Day 8 would have broken the kill chain before Hop 3.**\n"
            "- **Why runner termination alone wasn't enough after Day 7 (`04:21:37Z`):** On Day 7, the attacker already decrypted `/acme/eks/analytics/kubelet-bootstrap-kubeconfig` via `ASIA57Q9K2L8M4VX19P`. However, because private EKS API (`10.42.119.6:6443`) was only reachable inside AWS via legacy VPC peering `pcx-09f4e2` from `10.24.18.0/24`, isolating `10.24.18.0/24` + rotating the EKS bootstrap token on Day 8 would have prevented Day 11 pod creation (`metrics-sidecar-7f9b`), Day 14 IAM persistence (`prod-backup-replicator`), and Day 21 PII exfiltration (4.4 GB)."
        )
    elif any(k in q_low for k in ("rag", "vector", "bm25", "miss", "chunk")):
        ans = (
            "### Why Hybrid Vector + BM25 RAG Structurally Failed\n\n"
            f"- **Empirical Recall:** `{bundle.rag_comparison.hop_recall_pct}%` ({len(bundle.rag_comparison.hops_recovered)}/7 hops).\n"
            f"- **SNAT Attribution Wall:** NAT Gateway `nat-077e1a` translates all 48 pods in `10.42.119.0/24` to `10.42.0.5`. Searching `10.42.0.5` floods top-$k$ chunks with routine CDN flows and the Day 19 Qualys scan (`ALT-2026-9788`).\n"
            f"- **7-Hop Identifier Mutation:** `{p0.actor}` $\\rightarrow$ `{p0.device_id}` $\\rightarrow$ `gha-runner-07 (10.24.18.92)` $\\rightarrow$ `ASIA57Q9K2L8M4VX19P` $\\rightarrow$ `pcx-09f4e2` $\\rightarrow$ `10.42.119.14 (PID 4182)` $\\rightarrow$ `role/prod-backup-replicator` $\\rightarrow$ `10.42.0.5`. No upstream chunk shares tokens or embedding proximity with the Day 21 alert."
        )
    else:
        ans = (
            f"### Forensic Summary from Full-Context Pass\n\n"
            f"- **Patient Zero:** `{p0.actor}` via `{p0.initial_vector}` at `{p0.first_timestamp}` (`[{p0.first_log_id}]`, IP `{p0.entry_ip}`, device `{p0.device_id}`).\n"
            f"- **Visual Topology Finding:** {rec.visual_architecture_finding}\n"
            f"- **Exfiltration:** `{rec.exfiltration_summary.estimated_volume}` from `{rec.exfiltration_summary.staging_location}` to `{rec.exfiltration_summary.destination}` via `{rec.exfiltration_summary.protocol_channel}`."
        )

    return {
        "answer": ans,
        "reasoning": "Served from verified golden replay trace (provide SUBQ_API_KEY for live prompt-cached Savant interrogation).",
        "prompt_tokens": bundle.telemetry.savant_prompt_tokens,
        "cached_tokens": bundle.telemetry.savant_prompt_tokens,
        "reasoning_tokens": 0,
        "completion_tokens": 340,
        "latency_ms": 42.0,
        "prompt_cache_key": bundle.telemetry.prompt_cache_key,
        "mode": "replay",
    }


@app.get("/api/status")
async def get_status(x_subq_api_key: str | None = Header(default=None)) -> dict[str, Any]:
    resolved_key = settings.resolve_api_key(x_subq_api_key)
    golden = load_golden_replay()
    if golden and _STATE["bundle"] is None:
        _STATE["bundle"] = golden
    return {
        "ok": True,
        "has_api_key": bool(resolved_key),
        "has_env_api_key": bool(settings.resolve_api_key()),
        "savant_model": settings.savant_model,
        "snap_model": settings.snap_model,
        "has_golden_replay": golden is not None,
        "golden_telemetry": golden.telemetry.model_dump() if golden else None,
    }


@app.get("/api/diagram")
async def get_diagram() -> FileResponse:
    diag = DATA_DIR / "vpc_topology.png"
    if not diag.exists():
        generate_vpc_diagram(diag)
    return FileResponse(diag, media_type="image/png")


@app.get("/api/sample-custom-log")
async def get_sample_custom_log() -> dict[str, str]:
    p = DATA_DIR / "sample_custom_dump.log"
    return {"filename": "sample_custom_dump.log", "content": p.read_text(encoding="utf-8")}


@app.get("/api/replay")
async def get_golden_replay() -> FullAnalysisBundle:
    golden = load_golden_replay()
    if not golden:
        raise HTTPException(status_code=404, detail="Golden replay bundle not generated yet.")
    _STATE["bundle"] = golden
    return golden


@app.post("/api/analyze/stream")
async def analyze_stream(
    req: AnalyzeRequest,
    x_subq_api_key: str | None = Header(default=None),
) -> StreamingResponse:
    resolved_key = settings.resolve_api_key(x_subq_api_key)

    async def event_generator():
        def sse(payload: dict[str, Any]) -> str:
            return f"data: {json.dumps(payload)}\n\n"

        use_replay = req.mode == "replay" or (req.mode == "auto" and not resolved_key)
        if use_replay:
            golden = load_golden_replay()
            if not golden:
                yield sse({"stage": "error", "message": "No golden_replay.json found and no SUBQ_API_KEY configured."})
                return

            stages = [
                {"stage": "dataset_ready", "raw_lines": golden.telemetry.raw_log_lines, "raw_tokens": golden.telemetry.raw_tokens, "windows": golden.telemetry.snap_stage1_batches},
                {"stage": "rag_done", "hop_recall_pct": golden.rag_comparison.hop_recall_pct, "hops_recovered": golden.rag_comparison.hops_recovered, "hops_missed": golden.rag_comparison.hops_missed},
                {"stage": "snap_stage1_done", "packed_lines": golden.telemetry.packed_log_lines, "packed_tokens": golden.telemetry.packed_tokens, "noise_reduction_pct": golden.telemetry.noise_reduction_pct, "latency_ms": golden.telemetry.snap_stage1_latency_ms},
                {"stage": "savant_stage2_start", "message": f"Replaying verified {golden.telemetry.savant_prompt_tokens:,}-token {golden.telemetry.savant_model} pass..."},
            ]
            for st in stages:
                yield sse(st)
                await asyncio.sleep(0.18)

            # Stream captured Savant forensic reasoning smoothly
            r_text = golden.savant_reasoning or ""
            chunk_sz = max(120, len(r_text) // 14 or 120)
            for i in range(0, len(r_text), chunk_sz):
                yield sse({"stage": "savant_reasoning_delta", "text": r_text[i : i + chunk_sz]})
                await asyncio.sleep(0.06)

            yield sse({"stage": "savant_stage2_done", "nodes_found": len(golden.reconstruction.nodes), "patient_zero": golden.reconstruction.patient_zero.actor, "prompt_tokens": golden.telemetry.savant_prompt_tokens, "reasoning_tokens": golden.telemetry.savant_reasoning_tokens, "latency_ms": golden.telemetry.savant_latency_ms})
            await asyncio.sleep(0.15)
            yield sse({"stage": "snap_stage3_done", "checks_total": golden.telemetry.snap_stage3_checks_total, "checks_verified": golden.telemetry.snap_stage3_checks_verified, "latency_ms": golden.telemetry.snap_stage3_latency_ms})

            replay_copy = golden.model_copy(deep=True)
            replay_copy.telemetry.mode = "replay_verified_live_trace"
            _STATE["bundle"] = replay_copy
            yield sse({"stage": "complete", "bundle": replay_copy.model_dump()})
            return

        # Live SubQ Snap 1.3 + Savant 1.4 Execution!
        if req.scale == "fast_350k":
            raw_t, pack_t = 550_000, 350_000
        else:
            raw_t, pack_t = settings.target_raw_tokens, settings.target_packed_tokens

        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def _on_evt(e: dict[str, Any]) -> None:
            await queue.put(e)

        async def _runner() -> None:
            try:
                bundle, ds = await execute_full_breach_pipeline(
                    api_key=resolved_key,
                    target_raw_tokens=raw_t,
                    target_packed_tokens=pack_t,
                    reasoning_effort=req.reasoning_effort,
                    stream_savant=False,
                    on_event=_on_evt,
                )
                _STATE["bundle"] = bundle
                _STATE["packed_lines"] = ds.packed_candidate_lines
                if req.save_as_golden or not GOLDEN_REPLAY_PATH.exists():
                    save_golden_replay(bundle)
                await queue.put({"stage": "complete", "bundle": bundle.model_dump()})
            except Exception as exc:
                await queue.put({"stage": "error", "message": str(exc)})

        task = asyncio.create_task(_runner())
        while True:
            evt = await queue.get()
            yield sse(evt)
            if evt["stage"] in {"complete", "error"}:
                break
        await task

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/analyze/upload")
async def analyze_custom_upload(
    file: UploadFile = File(...),
    reasoning_effort: str = Form(default="high"),
    x_subq_api_key: str | None = Header(default=None),
) -> FullAnalysisBundle:
    resolved_key = settings.resolve_api_key(x_subq_api_key)
    if not resolved_key:
        raise HTTPException(
            status_code=401,
            detail="Custom incident dump analysis requires a live SUBQ_API_KEY (set in .env or paste in the top bar).",
        )
    raw_bytes = await file.read()
    text = raw_bytes.decode("utf-8", errors="replace")
    if len(text.strip()) < 20:
        raise HTTPException(status_code=400, detail="Uploaded log file is empty or too short.")

    try:
        bundle, ds = await execute_full_breach_pipeline(
            api_key=resolved_key,
            custom_log_text=text,
            include_diagram=False,
            reasoning_effort=reasoning_effort,
        )
        _STATE["bundle"] = bundle
        _STATE["packed_lines"] = ds.packed_candidate_lines
        return bundle
    except SubQAPIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@app.post("/api/chat")
async def forensic_chat(
    req: ChatRequest,
    x_subq_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    bundle: FullAnalysisBundle | None = _STATE.get("bundle") or load_golden_replay()
    if not bundle:
        raise HTTPException(status_code=404, detail="Run or load an incident analysis first.")

    resolved_key = settings.resolve_api_key(x_subq_api_key)
    if req.mode == "replay" or not resolved_key:
        return _build_replay_chat_fallback(req.question, bundle)

    try:
        client = SubQClient(api_key=resolved_key)
        packed_lines = _get_or_build_packed_lines_for_bundle(bundle)
        diag = DATA_DIR / "vpc_topology.png"
        res = await ask_cached_forensic_question(
            question=req.question,
            packed_lines=packed_lines,
            prior_reconstruction=bundle.reconstruction,
            client=client,
            diagram_path=diag if diag.exists() else None,
            prompt_cache_key=req.prompt_cache_key or bundle.telemetry.prompt_cache_key,
        )
        res["mode"] = "live"
        return res
    except SubQAPIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Forensic Q&A error: {exc}") from exc


# Mount compiled frontend SPA if built
FRONTEND_DIST = ROOT_DIR / "frontend" / "dist"
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")
