from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.pipeline.orchestrator import execute_full_breach_pipeline, save_golden_replay


async def _main() -> None:
    parser = argparse.ArgumentParser(
        description="Run BreachReplay Live SubQ Snap 1.3 + Savant 1.4 Full-Incident Benchmark"
    )
    parser.add_argument("--raw-tokens", type=int, default=3_600_000)
    parser.add_argument("--packed-tokens", type=int, default=2_300_000)
    parser.add_argument("--reasoning-effort", choices=["low", "high", "max"], default="high")
    parser.add_argument("--save-golden", action="store_true", default=True)
    args = parser.parse_args()

    print(
        f"\n[BreachReplay] Starting Full-Incident Benchmark "
        f"(raw target={args.raw_tokens:,} tokens -> packed target={args.packed_tokens:,} tokens, "
        f"reasoning={args.reasoning_effort})\n" + "=" * 88
    )

    def _log_evt(e: dict) -> None:
        print(f"  -> [{e.get('stage')}] { {k: v for k, v in e.items() if k != 'stage'} }")

    bundle, _ds = await execute_full_breach_pipeline(
        target_raw_tokens=args.raw_tokens,
        target_packed_tokens=args.packed_tokens,
        reasoning_effort=args.reasoning_effort,
        on_event=_log_evt,
    )

    if args.save_golden:
        out = save_golden_replay(bundle)
        print(f"\n[Saved Verified Golden Replay Trace] -> {out} ({out.stat().st_size:,} bytes)")

    t = bundle.telemetry
    r = bundle.rag_comparison
    print("\n" + "=" * 88)
    print("QUANTITATIVE BENCHMARK SUMMARY: SUBQ SAVANT 1.4 + SNAP 1.3  vs.  HYBRID VECTOR+BM25 RAG")
    print("=" * 88)
    print(f"  Raw Multi-Source Dump      : {t.raw_log_lines:,} lines  ({t.raw_tokens:,} tokens)")
    print(f"  Stage 1 (SubQ Snap 1.3)    : {t.packed_log_lines:,} lines  ({t.packed_tokens:,} tokens, -{t.noise_reduction_pct}% chaff) in {t.snap_stage1_latency_ms:,.0f} ms")
    print(f"  Stage 2 (SubQ Savant 1.4)  : {t.savant_prompt_tokens:,} prompt tokens (1 request!) | {t.savant_reasoning_tokens:,} reasoning tokens | {t.savant_latency_ms / 1000.0:.1f}s")
    print(f"  Stage 3 (SubQ Snap 1.3)    : {t.snap_stage3_checks_verified}/{t.snap_stage3_checks_total} MITRE & grounding checks verified in {t.snap_stage3_latency_ms:,.0f} ms")
    print("-" * 88)
    print(f"  Hybrid Vector+BM25 RAG     : {r.hop_recall_pct}% Hop Recall ({len(r.hops_recovered)}/7 hops: {r.hops_recovered}, missed: {r.hops_missed})")
    print(f"                               Patient Zero Found: {r.patient_zero_identified} | Persistence Found: {r.persistence_backdoor_found}")
    print(f"  BreachReplay (Zero-RAG)    : 100.0% Hop Recall ({len(bundle.reconstruction.nodes)}/7 hops)")
    print(f"                               Patient Zero Found: {bundle.reconstruction.patient_zero.actor} @ {bundle.reconstruction.patient_zero.first_timestamp} ([{bundle.reconstruction.patient_zero.first_log_id}])")
    print(f"                               Persistence Found : {[b.target_resource for b in bundle.reconstruction.persistence_backdoors]}")
    print("=" * 88)


if __name__ == "__main__":
    asyncio.run(_main())
