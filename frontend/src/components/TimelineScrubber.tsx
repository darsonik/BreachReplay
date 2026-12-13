import { Pause, Play, SkipBack, SkipForward, UserCheck, KeySquare } from 'lucide-react';
import type { AttackNode, PatientZero, PersistenceBackdoor } from '../types';

interface TimelineScrubberProps {
  nodes: AttackNode[];
  selectedNodeId: string | null;
  onSelectNode: (id: string) => void;
  isPlaying: boolean;
  onTogglePlay: () => void;
  patientZero: PatientZero;
  backdoors: PersistenceBackdoor[];
  showRagOverlay: boolean;
  ragRecoveredHops: string[];
}

export function TimelineScrubber({
  nodes,
  selectedNodeId,
  onSelectNode,
  isPlaying,
  onTogglePlay,
  patientZero,
  backdoors,
  showRagOverlay,
  ragRecoveredHops,
}: TimelineScrubberProps) {
  const sorted = [...nodes].sort((a, b) => a.hop_number - b.hop_number);
  const currentIdx = Math.max(
    0,
    sorted.findIndex((n) => n.id === selectedNodeId)
  );

  const stepPrev = () => {
    const nextIdx = (currentIdx - 1 + sorted.length) % sorted.length;
    if (sorted[nextIdx]) onSelectNode(sorted[nextIdx].id);
  };

  const stepNext = () => {
    const nextIdx = (currentIdx + 1) % sorted.length;
    if (sorted[nextIdx]) onSelectNode(sorted[nextIdx].id);
  };

  return (
    <div className="border-t border-slate-800/90 bg-[#0a1020] px-4 py-3 flex flex-col gap-2.5">
      {/* Patient Zero + Persistence quick summary strip */}
      <div className="flex items-center justify-between gap-2 text-xs min-w-0">
        <div className="flex items-center gap-2 bg-rose-950/40 border border-rose-500/30 rounded-lg px-2.5 py-1 min-w-0 overflow-hidden">
          <UserCheck className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          <span className="text-slate-400 font-medium shrink-0">Patient Zero:</span>
          <span className="font-mono font-bold text-rose-300 shrink-0">{patientZero.actor}</span>
          <span className="font-mono text-[11px] text-slate-400 truncate">
            [{patientZero.first_log_id}] · {patientZero.entry_ip} · {patientZero.device_id}
          </span>
        </div>

        {backdoors.length > 0 && (
          <div className="flex items-center gap-2 bg-amber-950/40 border border-amber-500/30 rounded-lg px-2.5 py-1 min-w-0 max-w-[44%] overflow-hidden">
            <KeySquare className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="text-slate-400 font-medium shrink-0">Persistence:</span>
            <div
              className="font-mono font-semibold text-amber-300 truncate min-w-0"
              title={`${backdoors[0].target_resource} ([${backdoors[0].log_id}])`}
            >
              {backdoors[0].target_resource} ([{backdoors[0].log_id}])
            </div>
          </div>
        )}
      </div>

      {/* Controls + 21-day hop pills */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            onClick={stepPrev}
            title="Previous Hop"
            className="p-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-300 transition cursor-pointer"
          >
            <SkipBack className="w-3.5 h-3.5" />
          </button>
          <button
            onClick={onTogglePlay}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-semibold text-xs border transition cursor-pointer ${
              isPlaying
                ? 'bg-amber-500/20 border-amber-400/60 text-amber-200'
                : 'bg-cyan-500/20 hover:bg-cyan-500/30 border-cyan-400/60 text-cyan-200'
            }`}
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isPlaying ? 'Pause Replay' : `Replay Intrusion (${sorted.length} Hops)`}</span>
          </button>
          <button
            onClick={stepNext}
            title="Next Hop"
            className="p-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-300 transition cursor-pointer"
          >
            <SkipForward className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Dynamic N-Hop Chronological Stepper */}
        <div className="flex-1 flex items-stretch gap-1.5 overflow-x-auto min-w-0 pb-0.5">
          {sorted.map((node) => {
            const active = node.id === selectedNodeId;
            const hopKey = `H${node.hop_number}`;
            const ragMissed =
              showRagOverlay &&
              !ragRecoveredHops.includes(hopKey) &&
              !ragRecoveredHops.includes(node.id);

            return (
              <button
                key={node.id}
                onClick={() => onSelectNode(node.id)}
                className={`flex-1 min-w-[92px] px-2 py-1.5 rounded-lg border text-left transition cursor-pointer truncate ${
                  active
                    ? 'bg-cyan-500/20 border-cyan-400 text-cyan-100 shadow-[0_0_12px_rgba(6,182,212,0.28)]'
                    : ragMissed
                      ? 'bg-rose-950/35 border-rose-500/40 text-rose-200/90 hover:border-rose-400'
                      : 'bg-slate-900/90 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                <div className="flex items-center justify-between font-mono text-[10px] font-bold">
                  <span>H{node.hop_number}</span>
                  <span>Day {String(node.day).padStart(2, '0')}</span>
                </div>
                <div className="text-[10px] truncate mt-0.5 opacity-85">{node.mitre_tactic}</div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
