import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  EyeOff,
  FileSearch,
  KeyRound,
  Layers,
  Loader2,
  Network,
  PanelRightClose,
  PanelRightOpen,
  PlayCircle,
  Shield,
  Sparkles,
  Terminal,
  Upload,
  Zap,
} from 'lucide-react';
import { AttackGraph } from './components/AttackGraph';
import { EvidenceInspector } from './components/EvidenceInspector';
import { ForensicChat } from './components/ForensicChat';
import { RagComparison } from './components/RagComparison';
import { SnapMatrix } from './components/SnapMatrix';
import { TimelineScrubber } from './components/TimelineScrubber';
import { TopologyAndReasoning } from './components/TopologyAndReasoning';
import type { FullAnalysisBundle } from './types';

type RightTab = 'evidence' | 'rag' | 'snap' | 'topology' | 'chat';

export function App() {
  const [bundle, setBundle] = useState<FullAnalysisBundle | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<RightTab>('evidence');
  const [showRagOverlay, setShowRagOverlay] = useState<boolean>(false);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [rightPanelCollapsed, setRightPanelCollapsed] = useState<boolean>(false);

  const [hasEnvKey, setHasEnvKey] = useState<boolean>(false);
  const [customApiKey, setCustomApiKey] = useState<string>('');
  const [showKeyInput, setShowKeyInput] = useState<boolean>(false);

  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [runStatusMsg, setRunStatusMsg] = useState<string>('');
  const [streamingReasoning, setStreamingReasoning] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Load status + golden replay on startup
  useEffect(() => {
    (async () => {
      try {
        const stResp = await fetch('/api/status');
        if (stResp.ok) {
          const st = await stResp.json();
          setHasEnvKey(Boolean(st.has_env_api_key));
        }
        const repResp = await fetch('/api/replay');
        if (repResp.ok) {
          const data: FullAnalysisBundle = await repResp.json();
          setBundle(data);
          const sorted = [...data.reconstruction.nodes].sort(
            (a, b) => a.hop_number - b.hop_number
          );
          if (sorted[0]) setSelectedNodeId(sorted[0].id);
        }
      } catch (err) {
        console.error('Initial load warning:', err);
      }
    })();
  }, []);

  // Chronological Breach Replay timer (2.2s per hop)
  useEffect(() => {
    if (!isPlaying || !bundle) return;
    const sorted = [...bundle.reconstruction.nodes].sort((a, b) => a.hop_number - b.hop_number);
    if (sorted.length === 0) return;

    const timer = setInterval(() => {
      setSelectedNodeId((prev) => {
        const idx = sorted.findIndex((n) => n.id === prev);
        const nextIdx = (idx + 1) % sorted.length;
        return sorted[nextIdx].id;
      });
    }, 2200);

    return () => clearInterval(timer);
  }, [isPlaying, bundle]);

  const runPipelineStream = async (
    mode: 'replay' | 'live',
    scale: 'full_2_4m' | 'fast_350k' = 'fast_350k'
  ) => {
    if (isRunning) return;
    setIsRunning(true);
    setIsPlaying(false);
    setErrorMsg(null);
    setStreamingReasoning('');
    setRunStatusMsg(
      mode === 'replay'
        ? 'Streaming verified 2.2M-token SubQ Savant 1.4 + Snap 1.3 trace...'
        : `Launching live SubQ Snap 1.3 + Savant 1.4 pipeline (${scale === 'full_2_4m' ? '2.2M+ tokens' : '350K fast live'})...`
    );

    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (customApiKey.trim()) headers['X-SubQ-Api-Key'] = customApiKey.trim();

      const resp = await fetch('/api/analyze/stream', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          mode,
          scale,
          reasoning_effort: scale === 'fast_350k' ? 'low' : 'high',
        }),
      });

      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split('\n\n');
        buffer = parts.pop() || '';

        for (const block of parts) {
          const line = block.trim();
          if (!line.startsWith('data:')) continue;
          const payload = JSON.parse(line.slice(5).trim());
          const st = payload.stage;

          if (st === 'dataset_ready') {
            setRunStatusMsg(
              `Ingested ${Number(payload.raw_lines).toLocaleString()} raw log events (${Number(payload.raw_tokens).toLocaleString()} tokens) across ${payload.windows} windows...`
            );
          } else if (st === 'rag_done') {
            setRunStatusMsg(
              `Hybrid BM25+Vector RAG completed (${payload.hop_recall_pct}% hop recall) -> running Stage 1 SubQ Snap 1.3 triage...`
            );
          } else if (st === 'snap_stage1_done') {
            setRunStatusMsg(
              `Snap 1.3 stripped ${payload.noise_reduction_pct}% pure chaff -> feeding ${Number(payload.packed_tokens).toLocaleString()} tokens + VPC PNG to Savant 1.4...`
            );
          } else if (st === 'savant_reasoning_delta') {
            setStreamingReasoning((prev) => prev + (payload.text || ''));
          } else if (st === 'savant_stage2_done') {
            setRunStatusMsg(
              `Savant 1.4 mapped ${payload.nodes_found} hops (Patient Zero: ${payload.patient_zero}) -> running 108 Snap verification gates...`
            );
          } else if (st === 'snap_stage3_done') {
            setRunStatusMsg(
              `Snap 1.3 verified ${payload.checks_verified}/${payload.checks_total} MITRE & citation checks in ${(payload.latency_ms / 1000).toFixed(2)}s!`
            );
          } else if (st === 'complete' && payload.bundle) {
            const b: FullAnalysisBundle = payload.bundle;
            setBundle(b);
            const sorted = [...b.reconstruction.nodes].sort(
              (a, b) => a.hop_number - b.hop_number
            );
            if (sorted[0]) setSelectedNodeId(sorted[0].id);
            setRunStatusMsg('');
          } else if (st === 'error') {
            setErrorMsg(payload.message || 'Pipeline failed');
          }
        }
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setIsRunning(false);
    }
  };

  const handleUploadFile = async (file: File) => {
    if (isRunning) return;
    setIsRunning(true);
    setErrorMsg(null);
    setRunStatusMsg(`Analyzing custom log dump "${file.name}" on live SubQ Snap + Savant...`);
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('reasoning_effort', 'low');

      const headers: Record<string, string> = {};
      if (customApiKey.trim()) headers['X-SubQ-Api-Key'] = customApiKey.trim();

      const resp = await fetch('/api/analyze/upload', {
        method: 'POST',
        headers,
        body: formData,
      });
      if (!resp.ok) {
        const errJson = await resp.json().catch(() => ({}));
        throw new Error(errJson.detail || `HTTP ${resp.status}`);
      }
      const b: FullAnalysisBundle = await resp.json();
      setBundle(b);
      const sorted = [...b.reconstruction.nodes].sort((a, b) => a.hop_number - b.hop_number);
      if (sorted[0]) setSelectedNodeId(sorted[0].id);
      setRunStatusMsg('');
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setIsRunning(false);
    }
  };

  const runSampleCustomIncident = async () => {
    try {
      const r = await fetch('/api/sample-custom-log');
      const d = await r.json();
      const blob = new Blob([d.content], { type: 'text/plain' });
      const sampleFile = new File([blob], d.filename || 'sample_custom_dump.log', {
        type: 'text/plain',
      });
      await handleUploadFile(sampleFile);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const selectedNode =
    bundle?.reconstruction.nodes.find((n) => n.id === selectedNodeId) ||
    bundle?.reconstruction.nodes[0] ||
    null;

  const t = bundle?.telemetry;
  const rag = bundle?.rag_comparison;
  const keyReady = hasEnvKey || Boolean(customApiKey.trim());

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-[#060913] text-slate-100">
      {/* Top Command Header */}
      <header className="border-b border-slate-800/90 bg-[#090e1c] px-5 py-2.5 flex flex-wrap items-center justify-between gap-3 shrink-0">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-500/30 to-violet-600/30 border border-cyan-400/50 flex items-center justify-center shadow-[0_0_20px_rgba(6,182,212,0.25)]">
            <Shield className="w-5 h-5 text-cyan-300" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-extrabold tracking-tight text-white">
                BREACH<span className="text-cyan-400">REPLAY</span>
              </h1>
              <span className="px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/35 font-mono text-[10px] font-bold text-cyan-300">
                ZERO-RAG · 4M CONTEXT DFIR
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              Full-Incident APT Reconstructor ·{' '}
              <span className="text-slate-300 font-medium">SubQ Savant 1.4</span> +{' '}
              <span className="text-violet-300 font-medium">SubQ Snap 1.3</span>
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {/* RAG Blindness Visual Toggle */}
          <button
            onClick={() => {
              setShowRagOverlay((v) => !v);
              if (!showRagOverlay) {
                setActiveTab('rag');
                setRightPanelCollapsed(false);
              }
            }}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold border transition cursor-pointer ${
              showRagOverlay
                ? 'bg-rose-500 text-white border-rose-400 shadow-[0_0_18px_rgba(244,63,94,0.5)]'
                : 'bg-rose-950/50 hover:bg-rose-950/80 text-rose-200 border-rose-500/45'
            }`}
          >
            <EyeOff className="w-3.5 h-3.5" />
            <span>{showRagOverlay ? 'RAG Blindness: ON' : 'Why RAG Fails Overlay'}</span>
          </button>

          {/* Replay Verified 2.2M Trace */}
          <button
            onClick={() => runPipelineStream('replay')}
            disabled={isRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 transition cursor-pointer disabled:opacity-50"
          >
            <PlayCircle className="w-3.5 h-3.5 text-cyan-400" />
            <span>Stream Verified 2.2M Trace</span>
          </button>

          {/* Live SubQ API Run */}
          <button
            onClick={() => runPipelineStream('live', 'fast_350k')}
            disabled={isRunning}
            title="Executes live parallel SubQ Snap 1.3 + single-pass SubQ Savant 1.4 + 108-check Snap verifier"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-gradient-to-r from-cyan-600/80 to-violet-600/80 hover:from-cyan-500 hover:to-violet-500 border border-cyan-400/50 text-white shadow-[0_0_16px_rgba(6,182,212,0.25)] transition cursor-pointer disabled:opacity-50"
          >
            {isRunning ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Sparkles className="w-3.5 h-3.5" />
            )}
            <span>Run Live SubQ API</span>
          </button>

          {/* Custom Log Upload */}
          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.jsonl,.json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleUploadFile(f);
              e.target.value = '';
            }}
          />
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={isRunning}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 transition cursor-pointer disabled:opacity-50"
          >
            <Upload className="w-3.5 h-3.5 text-slate-400" />
            <span>Upload Logs</span>
          </button>

          {/* API Key Status Pill */}
          <button
            onClick={() => setShowKeyInput((s) => !s)}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-mono border cursor-pointer ${
              keyReady
                ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300'
                : 'bg-amber-950/40 border-amber-500/40 text-amber-300'
            }`}
          >
            <KeyRound className="w-3 h-3" />
            <span>{keyReady ? 'SubQ Key Ready' : 'Set API Key'}</span>
          </button>
        </div>
      </header>

      {/* Optional inline API key & sample custom incident bar */}
      {showKeyInput && (
        <div className="bg-[#0d1428] border-b border-slate-800 px-5 py-2 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 flex-1 min-w-[280px]">
            <span className="font-mono text-slate-400">X-SubQ-Api-Key:</span>
            <input
              type="password"
              value={customApiKey}
              onChange={(e) => setCustomApiKey(e.target.value)}
              placeholder={
                hasEnvKey
                  ? 'Using SUBQ_API_KEY from .env (paste here to override)'
                  : 'Paste SUBQ_API_KEY from console.subq.ai...'
              }
              className="flex-1 max-w-md rounded bg-slate-950 border border-slate-700 px-2.5 py-1 font-mono text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={runSampleCustomIncident}
              disabled={isRunning || !keyReady}
              className="px-2.5 py-1 rounded bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 text-violet-200 font-semibold cursor-pointer disabled:opacity-40"
            >
              Test Sample Contractor Breach (.log)
            </button>
            <button
              onClick={() => runPipelineStream('live', 'full_2_4m')}
              disabled={isRunning || !keyReady}
              className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-200 font-semibold cursor-pointer disabled:opacity-40"
            >
              Run Full 2.2M+ Live Benchmark
            </button>
          </div>
        </div>
      )}

      {/* Live Execution Progress / Error Banner */}
      {(isRunning || errorMsg) && (
        <div
          className={`px-5 py-2 border-b text-xs font-mono flex items-center justify-between ${
            errorMsg
              ? 'bg-rose-950/60 border-rose-500/50 text-rose-200'
              : 'bg-cyan-950/50 border-cyan-500/40 text-cyan-200'
          }`}
        >
          <div className="flex items-center gap-2">
            {isRunning && <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />}
            <span>{errorMsg ? `Error: ${errorMsg}` : runStatusMsg}</span>
          </div>
          {errorMsg && (
            <button
              onClick={() => setErrorMsg(null)}
              className="text-[11px] underline cursor-pointer"
            >
              Dismiss
            </button>
          )}
        </div>
      )}

      {/* 5-Card Quantitative Telemetry Strip */}
      {t && rag && bundle && (
        <div className="grid grid-cols-5 gap-2.5 px-5 py-2.5 bg-[#080d1a] border-b border-slate-800/90 shrink-0">
          <div className="rounded-lg bg-[#0d1426] border border-slate-800 px-3 py-1.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">
              Raw 21-Day Telemetry
            </div>
            <div className="text-sm font-extrabold font-mono text-slate-100 mt-0.5">
              {(t.raw_tokens / 1_000_000).toFixed(2)}M{' '}
              <span className="text-[11px] font-normal text-slate-400">
                toks ({t.raw_log_lines.toLocaleString()} logs + PNG)
              </span>
            </div>
          </div>

          <div className="rounded-lg bg-[#0d1426] border border-violet-500/30 px-3 py-1.5">
            <div className="text-[10px] font-mono uppercase text-violet-300">
              Stage 1 · Snap 1.3 Packer
            </div>
            <div className="text-sm font-extrabold font-mono text-violet-200 mt-0.5">
              {(t.packed_tokens / 1_000_000).toFixed(2)}M{' '}
              <span className="text-[11px] font-normal text-emerald-400">
                (-{t.noise_reduction_pct}% pure chaff)
              </span>
            </div>
          </div>

          <div className="rounded-lg bg-[#0d1426] border border-cyan-500/35 px-3 py-1.5">
            <div className="text-[10px] font-mono uppercase text-cyan-300">
              Stage 2 · Savant 1.4 (1-Pass)
            </div>
            <div className="text-sm font-extrabold font-mono text-cyan-200 mt-0.5">
              {t.savant_prompt_tokens.toLocaleString()}{' '}
              <span className="text-[11px] font-normal text-emerald-400">
                toks · {bundle.reconstruction.nodes.length} Hops Mapped
              </span>
            </div>
          </div>

          <div className="rounded-lg bg-[#0d1426] border border-emerald-500/35 px-3 py-1.5">
            <div className="text-[10px] font-mono uppercase text-emerald-300">
              Stage 3 · Snap 1.3 Verifier
            </div>
            <div className="text-sm font-extrabold font-mono text-emerald-300 mt-0.5">
              {t.snap_stage3_checks_verified}/{t.snap_stage3_checks_total}{' '}
              <span className="text-[11px] font-normal text-slate-300">
                checks in {(t.snap_stage3_latency_ms / 1000).toFixed(2)}s
              </span>
            </div>
          </div>

          <div
            onClick={() => {
              setShowRagOverlay(true);
              setActiveTab('rag');
              setRightPanelCollapsed(false);
            }}
            className="rounded-lg bg-rose-950/25 border border-rose-500/40 px-3 py-1.5 cursor-pointer hover:bg-rose-950/40 transition min-w-0"
          >
            <div className="text-[10px] font-mono uppercase text-rose-300">
              Hybrid Vector+BM25 RAG
            </div>
            <div className="text-sm font-extrabold font-mono text-rose-300 mt-0.5">
              {rag.hop_recall_pct}% Recall{' '}
              <span className="text-[11px] font-normal text-rose-200/80">
                ({rag.hops_recovered.length}/{rag.hops_recovered.length + rag.hops_missed.length} hops ·{' '}
                {rag.patient_zero_identified ? 'P0 Found' : 'P0 Missed'})
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Main Split Workspace */}
      {!bundle ? (
        <div className="flex-1 flex items-center justify-center p-8">
          <div className="max-w-lg text-center space-y-4 rounded-2xl bg-slate-900/80 border border-slate-800 p-8">
            <Activity className="w-10 h-10 text-cyan-400 mx-auto animate-pulse" />
            <h2 className="text-lg font-bold text-white">
              {isRunning
                ? 'Running Full-Context SubQ Savant + Snap Reconstruction...'
                : 'Ready to Reconstruct 21-Day APT Telemetry'}
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              {runStatusMsg ||
                'Feed millions of tokens of raw Okta, GitHub, CloudTrail, EKS, EDR, S3, and DNS logs + VPC Topology PNG into one SubQ Savant 1.4 request and verify 108 MITRE ATT&CK gates with SubQ Snap 1.3.'}
            </p>
            {!isRunning && (
              <div className="flex justify-center gap-3 pt-2">
                <button
                  onClick={() => runPipelineStream('live', 'fast_350k')}
                  className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-bold text-xs cursor-pointer"
                >
                  Run Live SubQ API Now
                </button>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="flex-1 flex min-h-0 overflow-hidden">
          {/* Left/Center: Interactive React Flow Attack Chain Graph + Replay Scrubber */}
          <div className="flex-1 min-w-0 flex flex-col border-r border-slate-800/90 min-h-0">
            {/* Clean non-overlapping Incident Banner above canvas */}
            <div className="px-4 py-2 bg-[#090f1d] border-b border-slate-800/80 flex items-center justify-between gap-3 min-w-0">
              <div className="min-w-0 flex-1 overflow-hidden">
                <div className="flex items-center gap-2 min-w-0">
                  <div
                    className="text-xs font-bold text-white truncate"
                    title={bundle.reconstruction.incident_title}
                  >
                    {bundle.reconstruction.incident_title}
                  </div>
                  <div
                    title={`Exfiltration: ${bundle.reconstruction.exfiltration_summary.estimated_volume} -> ${bundle.reconstruction.exfiltration_summary.destination}`}
                    className="px-2 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 font-mono text-[10px] text-rose-300 truncate max-w-[260px] shrink-0"
                  >
                    Exfil → {bundle.reconstruction.exfiltration_summary.destination}
                  </div>
                </div>
                <p
                  className="text-[11px] text-slate-400 truncate mt-0.5"
                  title={bundle.reconstruction.executive_summary}
                >
                  {bundle.reconstruction.executive_summary}
                </p>
              </div>

              <button
                onClick={() => setRightPanelCollapsed((c) => !c)}
                title={rightPanelCollapsed ? 'Expand Inspector Panel' : 'Collapse Inspector Panel'}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 text-[11px] font-medium shrink-0 transition cursor-pointer"
              >
                {rightPanelCollapsed ? (
                  <>
                    <PanelRightOpen className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Show Panel</span>
                  </>
                ) : (
                  <>
                    <PanelRightClose className="w-3.5 h-3.5 text-slate-300" />
                    <span>Hide Panel</span>
                  </>
                )}
              </button>
            </div>

            <div className="flex-1 min-h-0 relative">
              <AttackGraph
                nodes={bundle.reconstruction.nodes}
                edges={bundle.reconstruction.edges}
                selectedNodeId={selectedNode?.id || null}
                onSelectNode={(id) => {
                  setSelectedNodeId(id);
                  setIsPlaying(false);
                }}
                showRagOverlay={showRagOverlay}
                ragRecoveredHops={bundle.rag_comparison.hops_recovered}
                layoutTrigger={rightPanelCollapsed}
              />
            </div>

            <TimelineScrubber
              nodes={bundle.reconstruction.nodes}
              selectedNodeId={selectedNode?.id || null}
              onSelectNode={(id) => {
                setSelectedNodeId(id);
              }}
              isPlaying={isPlaying}
              onTogglePlay={() => setIsPlaying((p) => !p)}
              patientZero={bundle.reconstruction.patient_zero}
              backdoors={bundle.reconstruction.persistence_backdoors}
              showRagOverlay={showRagOverlay}
              ragRecoveredHops={bundle.rag_comparison.hops_recovered}
            />
          </div>

          {/* Right Intelligence Dock — Collapsible into slim icon rail */}
          {rightPanelCollapsed ? (
            <aside className="w-12 shrink-0 bg-[#0a1020] flex flex-col items-center py-2.5 gap-2 border-l border-slate-800">
              <button
                onClick={() => setRightPanelCollapsed(false)}
                title="Expand Forensic Inspector"
                className="p-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 transition cursor-pointer mb-1"
              >
                <PanelRightOpen className="w-4 h-4" />
              </button>

              {(
                [
                  { id: 'evidence', label: 'Hop Evidence', icon: FileSearch },
                  { id: 'rag', label: 'Why RAG Fails', icon: Layers },
                  { id: 'snap', label: 'Snap 108-Check', icon: Zap },
                  { id: 'topology', label: 'VPC & CoT', icon: Network },
                  { id: 'chat', label: 'Cached Q&A', icon: Terminal },
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    title={tab.label}
                    onClick={() => {
                      setActiveTab(tab.id);
                      setRightPanelCollapsed(false);
                    }}
                    className={`p-2 rounded-lg border transition cursor-pointer ${
                      active
                        ? 'bg-cyan-500/20 border-cyan-400/60 text-cyan-300'
                        : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                  </button>
                );
              })}
            </aside>
          ) : (
            <aside className="w-[430px] xl:w-[475px] shrink-0 flex flex-col bg-[#080d19] min-h-0">
              {/* 5 Forensic Tabs + Collapse Icon */}
              <div className="flex items-stretch border-b border-slate-800 bg-[#0a1020] shrink-0">
                <div className="flex-1 grid grid-cols-5 min-w-0">
                  {(
                    [
                      { id: 'evidence', label: 'Evidence', icon: FileSearch },
                      { id: 'rag', label: 'Why RAG Fails', icon: Layers },
                      { id: 'snap', label: 'Snap Checks', icon: Zap },
                      { id: 'topology', label: 'VPC & CoT', icon: Network },
                      { id: 'chat', label: 'Cached Q&A', icon: Terminal },
                    ] as const
                  ).map((tab) => {
                    const Icon = tab.icon;
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        onClick={() => setActiveTab(tab.id)}
                        className={`py-2.5 px-1 flex flex-col items-center gap-1 text-[10.5px] font-semibold border-b-2 transition cursor-pointer min-w-0 ${
                          active
                            ? 'border-cyan-400 text-cyan-300 bg-cyan-500/10'
                            : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/60'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5 shrink-0" />
                        <span className="truncate max-w-full">{tab.label}</span>
                      </button>
                    );
                  })}
                </div>

                <button
                  onClick={() => setRightPanelCollapsed(true)}
                  title="Collapse Inspector Panel"
                  className="px-2.5 flex items-center justify-center border-l border-slate-800 text-slate-400 hover:text-cyan-300 hover:bg-slate-900/80 transition cursor-pointer shrink-0"
                >
                  <PanelRightClose className="w-4 h-4" />
                </button>
              </div>

              {/* Tab Body */}
              <div className="flex-1 overflow-y-auto min-h-0">
                {activeTab === 'evidence' && (
                  <EvidenceInspector
                    node={selectedNode}
                    edges={bundle.reconstruction.edges}
                    rawEvidenceLookup={bundle.raw_evidence_lookup}
                  />
                )}
                {activeTab === 'rag' && (
                  <RagComparison
                    rag={bundle.rag_comparison}
                    nodes={bundle.reconstruction.nodes}
                    savantPromptTokens={bundle.telemetry.savant_prompt_tokens}
                    showRagOverlay={showRagOverlay}
                    onToggleRagOverlay={() => setShowRagOverlay((v) => !v)}
                  />
                )}
                {activeTab === 'snap' && (
                  <SnapMatrix
                    checks={bundle.snap_checks}
                    windows={bundle.snap_windows}
                    stage1LatencyMs={bundle.telemetry.snap_stage1_latency_ms}
                    stage3LatencyMs={bundle.telemetry.snap_stage3_latency_ms}
                    noiseReductionPct={bundle.telemetry.noise_reduction_pct}
                  />
                )}
                {activeTab === 'topology' && (
                  <TopologyAndReasoning
                    visualFinding={bundle.reconstruction.visual_architecture_finding}
                    reasoningText={streamingReasoning || bundle.savant_reasoning}
                    reasoningTokens={bundle.telemetry.savant_reasoning_tokens}
                    isStreaming={isRunning && Boolean(streamingReasoning)}
                  />
                )}
                {activeTab === 'chat' && (
                  <ForensicChat
                    playbook={bundle.reconstruction.containment_playbook}
                    promptCacheKey={bundle.telemetry.prompt_cache_key}
                    apiKey={customApiKey}
                  />
                )}
              </div>
            </aside>
          )}
        </div>
      )}
    </div>
  );
}

export default App;
