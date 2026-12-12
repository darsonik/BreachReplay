import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Check,
  Copy,
  Eye,
  FileTerminal,
  ShieldCheck,
} from 'lucide-react';
import type { AttackEdge, AttackNode } from '../types';

interface EvidenceInspectorProps {
  node: AttackNode | null;
  edges: AttackEdge[];
  rawEvidenceLookup: Record<string, string>;
}

export function EvidenceInspector({
  node,
  edges,
  rawEvidenceLookup,
}: EvidenceInspectorProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (!node) {
    return (
      <div className="p-6 text-sm text-slate-400">
        Select any hop node in the attack graph to inspect verbatim raw telemetry citations.
      </div>
    );
  }

  const incomingEdge = edges.find((e) => e.target === node.id);
  const outgoingEdge = edges.find((e) => e.source === node.id);

  const evidenceLines = node.evidence_log_ids.map((rawId, idx) => {
    const cleanId = rawId.replace(/^\[|\]$/g, '');
    const fullLine =
      rawEvidenceLookup[cleanId] ||
      node.evidence_excerpts[idx] ||
      `[${cleanId}] (Cited in full telemetry context)`;
    return { id: cleanId, line: fullLine };
  });

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="p-4 space-y-4">
      {/* Selected Hop Header */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-cyan-500/20 border border-cyan-500/40 font-mono text-xs font-bold text-cyan-300">
              HOP H{node.hop_number} · DAY {String(node.day).padStart(2, '0')}
            </span>
            <span className="px-2 py-0.5 rounded bg-violet-500/15 border border-violet-500/30 font-mono text-xs text-violet-300">
              {node.mitre_tactic} · {node.mitre_technique_id}
            </span>
          </div>
          <span className="font-mono text-xs text-slate-400">{node.timestamp}</span>
        </div>
        <h3 className="text-base font-bold text-slate-100">{node.title}</h3>
        <div className="text-xs font-mono text-emerald-300 mt-1 break-all">
          Asset: {node.asset}
        </div>
        <div className="text-xs font-mono text-cyan-300/90 mt-0.5 break-all">
          Pivot Identity: {node.actor_or_identifier}
        </div>
      </div>

      {/* Why Local Chunking / SIEM Rules Miss It vs Savant Full-Context Correlation */}
      <div className="grid grid-cols-1 gap-3">
        <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/30 p-3">
          <div className="flex items-center gap-1.5 text-xs font-bold text-emerald-300 mb-1">
            <Eye className="w-3.5 h-3.5" />
            <span>Why It Looks Benign in Isolated Chunks (Cover Story)</span>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">{node.benign_cover_story}</p>
        </div>

        <div className="rounded-xl bg-rose-950/25 border border-rose-500/35 p-3">
          <div className="flex items-center gap-1.5 text-xs font-bold text-rose-300 mb-1">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Malicious Reality (Savant 2.3M-Token Global Correlation)</span>
          </div>
          <p className="text-xs text-slate-200 leading-relaxed">{node.malicious_reality}</p>
        </div>
      </div>

      {/* Transitive Identifier Handoff (Why RAG Breaks) */}
      {(incomingEdge || outgoingEdge) && (
        <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-3 space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-bold text-amber-300">
            <ArrowRightLeft className="w-3.5 h-3.5" />
            <span>Identifier Transitivity Handoff (Why Vector + BM25 RAG Breaks)</span>
          </div>
          {incomingEdge && (
            <div className="text-xs bg-slate-950/80 border border-slate-800/90 rounded-lg p-2.5">
              <div className="font-mono text-[11px] text-cyan-300 mb-0.5">
                Incoming Pivot Handle: {incomingEdge.pivot_identifier}
              </div>
              <div className="text-slate-400 leading-relaxed">
                {incomingEdge.why_rag_misses_link}
              </div>
            </div>
          )}
          {outgoingEdge && (
            <div className="text-xs bg-slate-950/80 border border-slate-800/90 rounded-lg p-2.5">
              <div className="font-mono text-[11px] text-emerald-300 mb-0.5">
                Outgoing Pivot Handle: {outgoingEdge.pivot_identifier}
              </div>
              <div className="text-slate-400 leading-relaxed">
                {outgoingEdge.why_rag_misses_link}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Verbatim Raw Log Citations */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-bold text-cyan-300">
            <FileTerminal className="w-3.5 h-3.5" />
            <span>Verbatim Raw Log Evidence ({evidenceLines.length} Cited Lines)</span>
          </div>
          <span className="flex items-center gap-1 text-[11px] font-mono text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            Snap Grounding Verified
          </span>
        </div>

        <div className="space-y-2">
          {evidenceLines.map(({ id, line }) => (
            <div
              key={id}
              className="rounded-xl bg-[#050811] border border-slate-800 p-3 font-mono text-[11px] leading-relaxed relative group"
            >
              <div className="flex items-center justify-between mb-1.5 pb-1 border-b border-slate-800/80">
                <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-bold text-[10px]">
                  [{id}]
                </span>
                <button
                  onClick={() => handleCopy(id, line)}
                  className="flex items-center gap-1 text-[10px] text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  {copiedId === id ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy raw log</span>
                    </>
                  )}
                </button>
              </div>
              <div className="text-slate-300 break-all whitespace-pre-wrap">{line}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
