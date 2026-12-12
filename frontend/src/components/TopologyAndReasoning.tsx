import { useState } from 'react';
import { BrainCircuit, Maximize2, Network, X } from 'lucide-react';

interface TopologyAndReasoningProps {
  visualFinding: string;
  reasoningText: string;
  reasoningTokens: number;
  isStreaming: boolean;
}

export function TopologyAndReasoning({
  visualFinding,
  reasoningText,
  reasoningTokens,
  isStreaming,
}: TopologyAndReasoningProps) {
  const [zoomOpen, setZoomOpen] = useState(false);

  return (
    <div className="p-4 space-y-4">
      {/* Multimodal VPC Architecture Diagram Card */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3.5 space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-bold text-cyan-300">
            <Network className="w-4 h-4" />
            <span>Multimodal Input · Enterprise Cloud &amp; VPC Topology PNG</span>
          </div>
          <button
            onClick={() => setZoomOpen(true)}
            className="flex items-center gap-1 text-[11px] font-mono text-slate-300 hover:text-cyan-300 cursor-pointer"
          >
            <Maximize2 className="w-3.5 h-3.5" />
            <span>Expand Diagram</span>
          </button>
        </div>

        <div
          onClick={() => setZoomOpen(true)}
          className="rounded-lg overflow-hidden border border-slate-700/80 cursor-zoom-in bg-[#090d16]"
        >
          <img
            src="/api/diagram"
            alt="Enterprise VPC & IAM Topology Diagram"
            className="w-full h-auto object-contain"
          />
        </div>

        <div className="rounded-lg bg-amber-950/25 border border-amber-500/35 p-2.5">
          <div className="text-[11px] font-bold text-amber-300 mb-1">
            Savant Visual-to-Telemetry Correlation Finding:
          </div>
          <p className="text-xs text-slate-200 leading-relaxed">{visualFinding}</p>
        </div>
      </div>

      {/* Savant Forensic Chain-of-Thought Reasoning Trace */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3.5 space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-bold text-violet-300">
            <BrainCircuit className="w-4 h-4" />
            <span>SubQ Savant 1.4 Forensic Reasoning Trace</span>
          </div>
          <span className="font-mono text-[10.5px] text-slate-400">
            {isStreaming ? (
              <span className="text-cyan-300 animate-pulse">● Streaming CoT...</span>
            ) : (
              `${reasoningTokens.toLocaleString()} reasoning tokens`
            )}
          </span>
        </div>

        <div className="rounded-lg bg-[#050811] border border-slate-800 p-3 font-mono text-[11px] text-slate-300 leading-relaxed max-h-[290px] overflow-y-auto whitespace-pre-wrap">
          {reasoningText ||
            'Savant completed internal multi-hop reasoning across the 21-day context window before emitting the strict JSON attack graph.'}
        </div>
      </div>

      {/* Lightbox Modal for VPC Architecture PNG */}
      {zoomOpen && (
        <div
          onClick={() => setZoomOpen(false)}
          className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-6"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-w-6xl w-full rounded-2xl bg-[#090d16] border border-slate-700 p-4 shadow-2xl"
          >
            <div className="flex items-center justify-between mb-3">
              <span className="font-mono text-sm font-bold text-cyan-300">
                ACMECORP CLOUD &amp; VPC TOPOLOGY (INGESTED BY SUBQ SAVANT 1.4 &amp; SNAP 1.3)
              </span>
              <button
                onClick={() => setZoomOpen(false)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <img
              src="/api/diagram"
              alt="Full Resolution Enterprise VPC Diagram"
              className="w-full max-h-[80vh] object-contain rounded-lg border border-slate-800"
            />
          </div>
        </div>
      )}
    </div>
  );
}
