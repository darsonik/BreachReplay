import { useState } from 'react';
import { CheckCircle2, Cpu, Filter, ShieldCheck, Zap } from 'lucide-react';
import type { SnapVerificationCheck, SnapWindowScore } from '../types';

interface SnapMatrixProps {
  checks: SnapVerificationCheck[];
  windows: SnapWindowScore[];
  stage1LatencyMs: number;
  stage3LatencyMs: number;
  noiseReductionPct: number;
}

export function SnapMatrix({
  checks,
  windows,
  stage1LatencyMs,
  stage3LatencyMs,
  noiseReductionPct,
}: SnapMatrixProps) {
  const [selectedCheck, setSelectedCheck] = useState<SnapVerificationCheck | null>(
    checks[0] || null
  );

  const posMitre = checks.filter((c) => c.category === 'mitre_technique' && c.expected_positive);
  const negMitre = checks.filter((c) => c.category === 'mitre_technique' && !c.expected_positive);
  const grounding = checks.filter((c) => c.category === 'citation_grounding');
  const severity = checks.filter((c) => c.category === 'severity_gate');
  const verifiedTotal = checks.filter((c) => c.passed).length;

  const renderGrid = (title: string, subtitle: string, items: SnapVerificationCheck[]) => (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-bold text-slate-200">{title}</span>
        <span className="text-[10px] font-mono text-slate-400">{subtitle}</span>
      </div>
      <div className="grid grid-cols-12 gap-1">
        {items.map((chk) => {
          const isSelected = selectedCheck?.check_id === chk.check_id;
          let color = 'bg-emerald-500/80 border-emerald-400/60';
          if (!chk.passed) {
            color = 'bg-rose-500/85 border-rose-300';
          } else if (!chk.expected_positive) {
            // Negative control correctly rejected (P < 0.5)
            color = 'bg-cyan-500/75 border-cyan-300/60';
          } else if (chk.category === 'severity_gate') {
            color = 'bg-violet-500/80 border-violet-300/60';
          }

          return (
            <button
              key={chk.check_id}
              onClick={() => setSelectedCheck(chk)}
              onMouseEnter={() => setSelectedCheck(chk)}
              title={`${chk.label} (P=${chk.probability_or_score})`}
              className={`h-5 rounded border transition cursor-pointer ${color} ${
                isSelected ? 'ring-2 ring-white scale-110 z-10' : 'opacity-90 hover:opacity-100'
              }`}
            />
          );
        })}
      </div>
    </div>
  );

  return (
    <div className="p-4 space-y-4">
      {/* Stage 3 Summary Header */}
      <div className="rounded-xl bg-gradient-to-r from-violet-950/60 via-slate-900 to-emerald-950/40 border border-violet-500/40 p-3.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-bold text-violet-300">
            <Zap className="w-4 h-4 text-amber-400" />
            <span>SubQ Snap 1.3 · System-One Verification (/v1/systemone)</span>
          </div>
          <span className="px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/40 font-mono text-[11px] font-bold text-emerald-300">
            {(stage3LatencyMs / 1000).toFixed(2)}s · 0 Output Tokens
          </span>
        </div>
        <div className="mt-2 flex items-baseline gap-2">
          <span className="text-2xl font-extrabold font-mono text-white">
            {verifiedTotal}/{checks.length}
          </span>
          <span className="text-xs text-slate-300">
            Typed <code className="text-cyan-300">noul</code>,{' '}
            <code className="text-violet-300">choice</code>, and{' '}
            <code className="text-amber-300">score</code> gates verified in ONE API call
          </span>
        </div>
      </div>

      {/* 108-Cell Probability Heatmap */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3.5 space-y-3">
        {renderGrid(
          `Positive MITRE ATT&CK Gates (${posMitre.length})`,
          'Emerald = P(yes) ≥ 0.50 confirmed',
          posMitre
        )}
        {renderGrid(
          `Negative-Control Decoy Gates (${negMitre.length})`,
          'Cyan = P(yes) < 0.50 absent technique rejected',
          negMitre
        )}
        {renderGrid(
          `Verbatim Log-ID & Topology Grounding (${grounding.length})`,
          'Zero hallucinated IDs / actors / timestamps',
          grounding
        )}
        {renderGrid(
          `Executive Severity & Containment Gates (${severity.length})`,
          'Violet = calibrated score & choice judgments',
          severity
        )}

        {/* Inspected Cell Detail Card */}
        {selectedCheck && (
          <div className="mt-3 rounded-lg bg-slate-950 border border-slate-700/90 p-3 space-y-1.5">
            <div className="flex items-center justify-between gap-2 min-w-0">
              <div className="font-mono text-xs font-bold text-cyan-300 truncate min-w-0 flex-1">
                {selectedCheck.label}
              </div>
              <span
                className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold shrink-0 whitespace-nowrap ${
                  selectedCheck.passed
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                }`}
              >
                {selectedCheck.question_type.toUpperCase()} ={' '}
                {selectedCheck.probability_or_score.toFixed(3)} ·{' '}
                {selectedCheck.passed ? 'VERIFIED' : 'FLAGGED'}
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{selectedCheck.detail}</p>
            <div className="text-[10px] font-mono text-slate-500">
              Check ID: {selectedCheck.check_id} · Expected:{' '}
              {selectedCheck.expected_positive
                ? 'Present in incident (P ≥ 0.5)'
                : 'Negative control — absent from incident (P < 0.5)'}
            </div>
          </div>
        )}
      </div>

      {/* Stage 1 Snap Noise-Stripping & Context Packing Chart */}
      <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-3.5 space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 text-xs font-bold text-cyan-300">
            <Filter className="w-3.5 h-3.5" />
            <span>Stage 1 · Snap 1.3 Parallel Context Triage ({windows.length} Windows)</span>
          </div>
          <span className="font-mono text-[11px] text-emerald-400">
            -{noiseReductionPct}% pure chaff · {(stage1LatencyMs / 1000).toFixed(1)}s
          </span>
        </div>

        <div className="space-y-1.5 max-h-[210px] overflow-y-auto pr-1">
          {windows.map((w) => {
            const pctKept = Math.round((w.kept_tokens / Math.max(1, w.raw_tokens)) * 100);
            const highSignal = w.contains_pivot_prob >= 0.5;
            return (
              <div
                key={w.window_id}
                className="rounded-lg bg-slate-950/80 border border-slate-800/90 px-2.5 py-1.5 text-[11px]"
              >
                <div className="flex items-center justify-between font-mono mb-1">
                  <span className="text-slate-200 font-semibold">
                    {w.window_id} ({w.day_range})
                  </span>
                  <span className={highSignal ? 'text-rose-300 font-bold' : 'text-slate-400'}>
                    P(pivot)={w.contains_pivot_prob.toFixed(2)} · {w.dominant_tactic}
                  </span>
                </div>
                <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden flex">
                  <div
                    className={highSignal ? 'bg-rose-400' : 'bg-cyan-500'}
                    style={{ width: `${pctKept}%` }}
                  />
                </div>
                <div className="flex justify-between font-mono text-[10px] text-slate-500 mt-1">
                  <span>Packed: {w.kept_tokens.toLocaleString()} toks</span>
                  <span>Stripped: -{w.dropped_noise_tokens.toLocaleString()} heartbeat toks</span>
                </div>
              </div>
            );
          })}
        </div>

        <div className="flex items-center gap-1.5 text-[11px] text-slate-400 pt-1 border-t border-slate-800">
          <Cpu className="w-3.5 h-3.5 text-violet-400 shrink-0" />
          <span>
            100% of operational logs &amp; causal pivots preserved; only steady-state{' '}
            <code className="text-slate-300">/healthz</code> &amp;{' '}
            <code className="text-slate-300">node-exporter</code> heartbeats stripped.
          </span>
        </div>
      </div>
    </div>
  );
}
