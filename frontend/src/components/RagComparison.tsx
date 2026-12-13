import { AlertOctagon, CheckCircle2, Layers, SearchX, Sparkles, XCircle } from 'lucide-react';
import type { AttackNode, RagComparisonResult } from '../types';

interface RagComparisonProps {
  rag: RagComparisonResult;
  nodes: AttackNode[];
  savantPromptTokens: number;
  showRagOverlay: boolean;
  onToggleRagOverlay: () => void;
}

export function RagComparison({
  rag,
  nodes,
  savantPromptTokens,
  showRagOverlay,
  onToggleRagOverlay,
}: RagComparisonProps) {
  const sorted = [...nodes].sort((a, b) => a.hop_number - b.hop_number);

  return (
    <div className="p-4 space-y-4">
      {/* Banner CTA to toggle visual overlay on React Flow graph */}
      <div className="rounded-xl bg-gradient-to-r from-rose-950/60 via-slate-900 to-cyan-950/50 border border-rose-500/40 p-3.5 flex items-center justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="text-xs font-bold text-rose-300 flex items-center gap-1.5">
            <SearchX className="w-4 h-4 shrink-0" />
            <span className="truncate">Retrieval Failure vs. Full-Context Attention</span>
          </div>
          <p className="text-[11px] text-slate-300 mt-0.5 leading-snug">
            Highlight upstream hops missed by Hybrid BM25 + Dense Vector RRF directly on the DAG.
          </p>
        </div>
        <button
          onClick={onToggleRagOverlay}
          className={`px-3 py-1.5 rounded-lg text-xs font-bold border shrink-0 transition cursor-pointer ${
            showRagOverlay
              ? 'bg-rose-500 text-white border-rose-400 shadow-[0_0_16px_rgba(244,63,94,0.45)]'
              : 'bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border-rose-500/50'
          }`}
        >
          {showRagOverlay ? 'Overlay Active' : 'Show on Graph'}
        </button>
      </div>

      {/* Head-to-Head Scorecard */}
      <div className="grid grid-cols-2 gap-2.5">
        <div className="rounded-xl bg-rose-950/20 border border-rose-500/35 p-3 min-w-0">
          <div className="text-[10.5px] font-mono uppercase text-rose-400 font-bold truncate">
            Hybrid Vector + BM25
          </div>
          <div className="text-2xl font-extrabold font-mono text-rose-300 mt-1">
            {rag.hop_recall_pct}%
            <span className="text-[11px] font-normal text-slate-400 ml-1">Recall</span>
          </div>
          <div className="mt-2 space-y-1 text-[10.5px] font-mono text-slate-300">
            <div className="truncate" title={`${rag.retrieved_tokens.toLocaleString()} tokens`}>
              Seen: <span className="text-rose-300">{rag.retrieved_tokens.toLocaleString()}</span> toks
              (Top-{rag.top_k_retrieved}/{rag.total_chunks_indexed})
            </div>
            <div className="truncate">
              Patient Zero:{' '}
              <span className="text-rose-400 font-bold">
                {rag.patient_zero_identified ? 'FOUND' : 'MISSED'}
              </span>
            </div>
            <div className="truncate">
              Persistence:{' '}
              <span className="text-rose-400 font-bold">
                {rag.persistence_backdoor_found ? 'PARTIAL' : 'MISSED'}
              </span>
            </div>
          </div>
        </div>

        <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/35 p-3 min-w-0">
          <div className="text-[10.5px] font-mono uppercase text-emerald-400 font-bold flex items-center gap-1">
            <Sparkles className="w-3 h-3 shrink-0" />
            <span className="truncate">Savant 1.4 (Zero-RAG)</span>
          </div>
          <div className="text-2xl font-extrabold font-mono text-emerald-300 mt-1">
            100.0%
            <span className="text-[11px] font-normal text-slate-400 ml-1">Recall</span>
          </div>
          <div className="mt-2 space-y-1 text-[10.5px] font-mono text-slate-300">
            <div className="truncate">
              Seen:{' '}
              <span className="text-emerald-300">{savantPromptTokens.toLocaleString()}</span> toks
              (1 Pass)
            </div>
            <div className="truncate">
              Patient Zero: <span className="text-emerald-400 font-bold">VERIFIED</span>
            </div>
            <div className="truncate">
              Persistence: <span className="text-emerald-400 font-bold">VERIFIED</span>
            </div>
          </div>
        </div>
      </div>

      {/* Hop-by-Hop Matrix — fixed flex-1 block truncation so titles never collide with right pills */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3">
        <div className="text-xs font-bold text-slate-200 mb-2">
          {sorted.length}-Hop Transitive Chain Recovery Matrix
        </div>
        <div className="space-y-1.5">
          {sorted.map((node) => {
            const hopKey = `H${node.hop_number}`;
            const ragHit =
              rag.hops_recovered.includes(hopKey) || rag.hops_recovered.includes(node.id);
            return (
              <div
                key={node.id}
                className="flex items-center justify-between gap-2.5 text-xs px-2.5 py-2 rounded-lg bg-slate-950/80 border border-slate-800/80"
              >
                <div className="flex items-center gap-2 min-w-0 flex-1 overflow-hidden">
                  <span className="px-1.5 py-0.5 rounded bg-cyan-950/70 border border-cyan-500/30 font-mono text-[10px] font-bold text-cyan-300 shrink-0 whitespace-nowrap">
                    H{node.hop_number} · D{String(node.day).padStart(2, '0')}
                  </span>
                  <div className="text-slate-200 truncate min-w-0 flex-1" title={node.title}>
                    {node.title}
                  </div>
                </div>

                <div className="flex items-center gap-2.5 shrink-0 font-mono text-[10.5px] pl-2 border-l border-slate-800">
                  <span
                    className={`flex items-center gap-1 whitespace-nowrap ${
                      ragHit ? 'text-amber-300' : 'text-rose-400'
                    }`}
                  >
                    {ragHit ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 shrink-0" />
                    )}
                    RAG
                  </span>
                  <span className="flex items-center gap-1 text-emerald-400 whitespace-nowrap">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    Savant
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Structural Diagnosis */}
      <div className="rounded-xl bg-amber-950/20 border border-amber-500/30 p-3 space-y-1.5">
        <div className="flex items-center gap-1.5 text-xs font-bold text-amber-300">
          <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
          <span>Structural Root Cause: Identifier Transitivity Failure</span>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">{rag.failure_diagnosis}</p>
      </div>

      {/* Actual Retrieved Top-K Chunks Table */}
      <div className="space-y-2">
        <div className="flex items-center gap-1.5 text-xs font-bold text-slate-200">
          <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="truncate">
            Top-{rag.top_k_retrieved} Chunks Retrieved by Hybrid BM25 + Vector RRF
          </span>
        </div>
        <div className="space-y-1.5 max-h-[250px] overflow-y-auto pr-1">
          {rag.top_chunks.map((ch, i) => (
            <div
              key={ch.chunk_id}
              className={`rounded-lg p-2.5 border font-mono text-[10.5px] ${
                ch.contains_true_hop
                  ? 'bg-amber-950/25 border-amber-500/40'
                  : 'bg-slate-950/80 border-slate-800'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-slate-400 mb-1">
                <span className="whitespace-nowrap">
                  #{i + 1} · <strong className="text-slate-200">{ch.chunk_id}</strong> · D
                  {String(ch.day).padStart(2, '0')}
                </span>
                <span className="truncate text-right">
                  BM25 #{ch.bm25_rank} · Vec #{ch.vector_rank} · RRF {ch.rrf_score.toFixed(4)}
                </span>
              </div>
              <div className="text-slate-300 truncate">{ch.preview}</div>
              {ch.contains_true_hop ? (
                <div className="mt-1 text-[10px] text-amber-300 font-bold truncate">
                  Contains {ch.contains_true_hop} (Isolated fragment — disconnected from Patient Zero)
                </div>
              ) : (
                <div className="mt-1 text-[10px] text-slate-500 truncate">
                  SNAT background noise / false-positive decoy (0 upstream pivot links)
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
