import { useState } from 'react';
import {
  Check,
  Copy,
  DatabaseZap,
  Loader2,
  Send,
  ShieldAlert,
  Sparkles,
  TerminalSquare,
  Zap,
} from 'lucide-react';
import type { ContainmentAction } from '../types';

interface ForensicChatProps {
  playbook: ContainmentAction[];
  promptCacheKey: string;
  apiKey: string;
}

interface ChatTurn {
  question: string;
  answer: string;
  cachedTokens: number;
  promptTokens: number;
  latencyMs: number;
  mode: string;
}

const QUICK_PROMPTS = [
  'Draft exact AWS CLI + kubectl containment commands for every compromised asset',
  'Counterfactual: Would revoking gha-runner-07 on Day 8 have stopped exfiltration?',
  'Why did Hybrid Vector + BM25 RAG fail to connect 10.42.0.5 back to m.chen?',
];

export function ForensicChat({ playbook, promptCacheKey, apiKey }: ForensicChatProps) {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [chatMode, setChatMode] = useState<'replay' | 'live'>('replay');
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const askQuestion = async (q: string) => {
    const trimmed = q.trim();
    if (!trimmed || loading) return;
    setLoading(true);
    setInput('');
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (apiKey.trim()) headers['X-SubQ-Api-Key'] = apiKey.trim();

      const resp = await fetch('/api/chat', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          question: trimmed,
          mode: chatMode,
          prompt_cache_key: promptCacheKey,
        }),
      });

      const rawText = await resp.text();
      let data: Record<string, unknown> = {};
      try {
        data = JSON.parse(rawText);
      } catch {
        throw new Error(rawText.slice(0, 200) || `HTTP ${resp.status}`);
      }

      if (!resp.ok) {
        throw new Error(String(data.detail || `HTTP ${resp.status}`));
      }

      setTurns((prev) => [
        {
          question: trimmed,
          answer: String(data.answer || 'No response returned.'),
          cachedTokens: Number(data.cached_tokens || 0),
          promptTokens: Number(data.prompt_tokens || 0),
          latencyMs: Number(data.latency_ms || 0),
          mode: String(data.mode || chatMode),
        },
        ...prev,
      ]);
    } catch (err) {
      setTurns((prev) => [
        {
          question: trimmed,
          answer: `Request error: ${err instanceof Error ? err.message : String(err)}`,
          cachedTokens: 0,
          promptTokens: 0,
          latencyMs: 0,
          mode: 'error',
        },
        ...prev,
      ]);
    } finally {
      setLoading(false);
    }
  };

  const copyCmd = (idx: number, cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 1400);
  };

  return (
    <div className="p-4 space-y-4">
      {/* Prompt-Cached Follow-Up Analyst Interrogation */}
      <div className="rounded-xl bg-slate-900/90 border border-cyan-500/35 p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-xs font-bold text-cyan-300">
            <DatabaseZap className="w-4 h-4 shrink-0" />
            <span>Prompt-Cached Forensic Q&amp;A</span>
          </div>

          {/* Mode Toggle: Instant Cached Trace (default for snappy demo playback) vs Live SubQ Savant API */}
          <div className="flex items-center rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-[10px] font-mono">
            <button
              type="button"
              onClick={() => setChatMode('replay')}
              title="Instant response from verified cached trace (<50ms)"
              className={`flex items-center gap-1 px-2 py-0.5 rounded-md transition cursor-pointer ${
                chatMode === 'replay'
                  ? 'bg-cyan-500/25 text-cyan-200 font-bold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Zap className="w-3 h-3" />
              <span>Instant Cache</span>
            </button>
            <button
              type="button"
              onClick={() => setChatMode('live')}
              title="Send full 2.25M-token prefix + question live to subq-savant-1.4"
              className={`flex items-center gap-1 px-2 py-0.5 rounded-md transition cursor-pointer ${
                chatMode === 'live'
                  ? 'bg-violet-500/30 text-violet-200 font-bold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Sparkles className="w-3 h-3" />
              <span>Live API</span>
            </button>
          </div>
        </div>

        {/* One-Click DFIR Chips */}
        <div className="flex flex-wrap gap-1.5">
          {QUICK_PROMPTS.map((qp) => (
            <button
              key={qp}
              onClick={() => askQuestion(qp)}
              disabled={loading}
              className="text-left text-[11px] px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700/90 text-slate-300 hover:text-cyan-200 transition cursor-pointer disabled:opacity-50"
            >
              {qp}
            </button>
          ))}
        </div>

        {/* Input box */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            askQuestion(input);
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask Savant across the cached 2.25M-token incident context..."
            className="flex-1 min-w-0 rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="px-3 py-1.5 rounded-lg bg-cyan-500/25 hover:bg-cyan-500/35 border border-cyan-400/60 text-cyan-200 text-xs font-semibold flex items-center gap-1.5 shrink-0 cursor-pointer disabled:opacity-50"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
            <span>Ask</span>
          </button>
        </form>

        {/* Answers */}
        {turns.length > 0 && (
          <div className="space-y-2.5 max-h-[260px] overflow-y-auto pr-1">
            {turns.map((t, i) => (
              <div
                key={i}
                className="rounded-lg bg-[#050811] border border-slate-800 p-3 space-y-1.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono text-cyan-300 min-w-0">
                  <div className="font-bold truncate min-w-0 flex-1" title={t.question}>
                    Q: {t.question}
                  </div>
                  <span className="shrink-0 whitespace-nowrap text-emerald-400">
                    cached: {t.cachedTokens.toLocaleString()} toks · {(t.latencyMs / 1000).toFixed(2)}s
                  </span>
                </div>
                <div className="text-slate-200 whitespace-pre-wrap leading-relaxed font-sans text-xs">
                  {t.answer}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Prioritized Eradication & Containment Playbook */}
      <div className="space-y-2">
        <div className="flex items-center gap-1.5 text-xs font-bold text-rose-300">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>Prioritized Full-Stack Containment Playbook ({playbook.length} Steps)</span>
        </div>

        <div className="space-y-2">
          {playbook.map((step, idx) => (
            <div
              key={idx}
              className="rounded-xl bg-slate-900/90 border border-slate-800 p-3 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2 min-w-0">
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <span className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 font-mono text-[10px] font-bold text-rose-300 shrink-0">
                    P{step.priority}
                  </span>
                  <div className="text-xs font-bold text-slate-100 truncate" title={step.target}>
                    {step.target}
                  </div>
                </div>
                <button
                  onClick={() => copyCmd(idx, step.command_or_action)}
                  className="flex items-center gap-1 text-[10px] font-mono text-slate-400 hover:text-slate-200 shrink-0 cursor-pointer"
                >
                  {copiedIdx === idx ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy CLI</span>
                    </>
                  )}
                </button>
              </div>
              <div className="rounded-lg bg-[#050811] border border-slate-800/90 p-2 font-mono text-[11px] text-emerald-300 flex items-start gap-2 overflow-x-auto">
                <TerminalSquare className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
                <code className="break-all">{step.command_or_action}</code>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">{step.rationale}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
