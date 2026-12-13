import { useEffect, useMemo } from 'react';
import {
  Background,
  Controls,
  Edge,
  Handle,
  MarkerType,
  Node,
  NodeProps,
  Position,
  ReactFlow,
  useReactFlow,
  ReactFlowProvider,
} from '@xyflow/react';
import {
  Boxes,
  Database,
  EyeOff,
  GitBranch,
  Globe,
  KeyRound,
  LockOpen,
  ShieldAlert,
  CheckCircle2,
  FileCode2,
} from 'lucide-react';
import type { AttackEdge, AttackNode } from '../types';

interface HopNodeData extends Record<string, unknown> {
  hop: AttackNode;
  isSelected: boolean;
  isActiveReplay: boolean;
  showRagOverlay: boolean;
  isRagRecovered: boolean;
  isRowEnd: boolean;
  isRowStartAfterWrap: boolean;
  onSelect: (id: string) => void;
}

const ASSET_ICONS: Record<AttackNode['asset_type'], typeof ShieldAlert> = {
  identity: ShieldAlert,
  ci_cd: GitBranch,
  cloud_iam: KeyRound,
  kubernetes: Boxes,
  persistence: LockOpen,
  storage: Database,
  network_egress: Globe,
};

function cleanShortPivot(raw: string): string {
  // Strip verbose explanations after slash/arrow/parenthesis so edge badges stay compact & readable
  const firstToken = raw
    .split(/\s*(?:->|→|\/|\(|—|--)\s*/)[0]
    .trim();
  const base = firstToken || raw.trim();
  return base.length > 20 ? base.slice(0, 18) + '…' : base;
}

function BreachHopNode({ data }: NodeProps<Node<HopNodeData>>) {
  const { hop, isSelected, showRagOverlay, isRagRecovered, onSelect } = data;
  const Icon = ASSET_ICONS[hop.asset_type] || ShieldAlert;

  const ragBlind = showRagOverlay && !isRagRecovered;
  const ragSeen = showRagOverlay && isRagRecovered;

  let borderClass = 'border-slate-700/90 hover:border-cyan-500/70';
  let bgClass = 'bg-[#0c1324]/95';
  let glowClass = 'shadow-lg shadow-black/50';

  if (ragBlind) {
    borderClass = 'border-rose-500/90 border-dashed';
    bgClass = 'bg-[#1a0b14]/95';
    glowClass = 'shadow-[0_0_24px_rgba(244,63,94,0.25)]';
  } else if (ragSeen) {
    borderClass = 'border-amber-400/90';
    bgClass = 'bg-[#1c1509]/95';
    glowClass = 'shadow-[0_0_24px_rgba(251,191,36,0.25)]';
  }

  if (isSelected) {
    borderClass = ragBlind
      ? 'border-rose-400 ring-2 ring-rose-400/70'
      : 'border-cyan-400 ring-2 ring-cyan-400/70';
    glowClass = ragBlind
      ? 'shadow-[0_0_32px_rgba(244,63,94,0.45)]'
      : 'shadow-[0_0_32px_rgba(6,182,212,0.42)]';
  }

  const sevColor =
    hop.severity === 'critical'
      ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
      : hop.severity === 'high'
        ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
        : 'bg-sky-500/20 text-sky-300 border-sky-500/40';

  return (
    <div
      onClick={() => onSelect(hop.id)}
      className={`w-[290px] rounded-xl border-2 p-3.5 transition-all duration-200 cursor-pointer select-none ${bgClass} ${borderClass} ${glowClass}`}
    >
      {/* Left & Top target handles for clean horizontal and row-wrap routing */}
      <Handle
        id="in-left"
        type="target"
        position={Position.Left}
        className="!w-2 !h-2 !bg-cyan-400 !border-slate-900"
      />
      <Handle
        id="in-top"
        type="target"
        position={Position.Top}
        className="!w-2 !h-2 !bg-cyan-400 !border-slate-900 !opacity-0"
      />

      {/* Top header badges */}
      <div className="flex items-center justify-between gap-1.5 mb-2">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 font-mono text-[11px] font-bold text-cyan-300 shrink-0">
            H{hop.hop_number} · D{String(hop.day).padStart(2, '0')}
          </span>
          <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[10px] text-violet-300 truncate">
            {hop.mitre_technique_id}
          </span>
        </div>
        <span
          className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase shrink-0 ${sevColor}`}
        >
          {hop.severity}
        </span>
      </div>

      {/* RAG Overlay Banner when toggled */}
      {showRagOverlay && (
        <div
          className={`mb-2 px-2 py-1 rounded text-[10px] font-mono font-bold flex items-center gap-1.5 ${
            ragBlind
              ? 'bg-rose-950/90 border border-rose-500/50 text-rose-300'
              : 'bg-amber-950/90 border border-amber-500/50 text-amber-300'
          }`}
        >
          {ragBlind ? (
            <>
              <EyeOff className="w-3 h-3 shrink-0 text-rose-400" />
              <span className="truncate">MISSED BY RAG (0% CHUNK HIT)</span>
            </>
          ) : (
            <>
              <CheckCircle2 className="w-3 h-3 shrink-0 text-amber-400" />
              <span className="truncate">RAG ISOLATED HIT (UNLINKED)</span>
            </>
          )}
        </div>
      )}

      {/* Title & Asset */}
      <div className="flex items-start gap-2.5 mb-2.5">
        <div className="p-2 rounded-lg bg-slate-800/90 border border-slate-700 text-cyan-400 shrink-0 mt-0.5">
          <Icon className="w-4 h-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-[13px] font-bold text-slate-100 leading-snug line-clamp-2">
            {hop.title}
          </div>
          <div className="text-[11px] text-slate-400 font-mono truncate mt-0.5" title={hop.asset}>
            {hop.asset}
          </div>
        </div>
      </div>

      {/* Identifier / Pivot box */}
      <div className="rounded-lg bg-slate-950/80 border border-slate-800/90 px-2.5 py-1.5 mb-2">
        <div className="text-[9px] uppercase tracking-wider text-slate-500 font-semibold">
          Active Identity / Pivot Handle
        </div>
        <div
          className="font-mono text-[11px] text-emerald-300 truncate"
          title={hop.actor_or_identifier}
        >
          {hop.actor_or_identifier}
        </div>
      </div>

      {/* Footer timestamps & cited log IDs */}
      <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800/80">
        <span>{hop.timestamp.replace('T', ' ').replace('Z', ' UTC')}</span>
        <span className="flex items-center gap-1 text-cyan-300 font-semibold shrink-0">
          <FileCode2 className="w-3 h-3" />
          {hop.evidence_log_ids.length} log{hop.evidence_log_ids.length === 1 ? '' : 's'}
        </span>
      </div>

      {/* Right & Bottom source handles */}
      <Handle
        id="out-right"
        type="source"
        position={Position.Right}
        className="!w-2 !h-2 !bg-emerald-400 !border-slate-900"
      />
      <Handle
        id="out-bottom"
        type="source"
        position={Position.Bottom}
        className="!w-2 !h-2 !bg-emerald-400 !border-slate-900 !opacity-0"
      />
    </div>
  );
}

const nodeTypes = {
  breachHop: BreachHopNode,
};

interface AttackGraphInnerProps {
  nodes: AttackNode[];
  edges: AttackEdge[];
  selectedNodeId: string | null;
  onSelectNode: (id: string) => void;
  showRagOverlay: boolean;
  ragRecoveredHops: string[];
  layoutTrigger?: boolean;
}

function AttackGraphInner({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
  showRagOverlay,
  ragRecoveredHops,
  layoutTrigger,
}: AttackGraphInnerProps) {
  const { fitView } = useReactFlow();

  const sortedNodes = useMemo(
    () => [...nodes].sort((a, b) => a.hop_number - b.hop_number),
    [nodes]
  );

  // Generous 475px horizontal step (185px clear gap between 290px cards) & 345px vertical step
  // so edge pivot pills sit cleanly in open space without touching handles or node borders!
  const COL_STEP = 475;
  const ROW_STEP = 345;

  const { flowNodes, nodeGridMeta } = useMemo(() => {
    const n = sortedNodes.length;
    const cols = n <= 4 ? Math.max(1, n) : Math.min(4, Math.ceil(n / 2));
    const meta = new Map<string, { row: number; col: number }>();

    const builtNodes: Node<HopNodeData>[] = sortedNodes.map((hop, idx) => {
      const row = Math.floor(idx / cols);
      const colInRow = idx % cols;
      const itemsInThisRow = Math.min(cols, n - row * cols);
      const rowOffset = ((cols - itemsInThisRow) * COL_STEP) / 2;
      const pos = {
        x: 40 + rowOffset + colInRow * COL_STEP,
        y: 36 + row * ROW_STEP,
      };
      meta.set(hop.id, { row, col: colInRow });

      const hopKey = `H${hop.hop_number}`;
      const isRagRecovered =
        ragRecoveredHops.includes(hopKey) || ragRecoveredHops.includes(hop.id);

      return {
        id: hop.id,
        type: 'breachHop',
        position: pos,
        data: {
          hop,
          isSelected: selectedNodeId === hop.id,
          isActiveReplay: selectedNodeId === hop.id,
          showRagOverlay,
          isRagRecovered,
          isRowEnd: colInRow === itemsInThisRow - 1,
          isRowStartAfterWrap: row > 0 && colInRow === 0,
          onSelect: onSelectNode,
        },
      };
    });

    return { flowNodes: builtNodes, nodeGridMeta: meta };
  }, [sortedNodes, selectedNodeId, showRagOverlay, ragRecoveredHops, onSelectNode]);

  const flowEdges: Edge[] = useMemo(() => {
    const validIds = new Set(sortedNodes.map((n) => n.id));
    const sourceEdges =
      edges.length > 0 && edges.every((e) => validIds.has(e.source) && validIds.has(e.target))
        ? edges
        : sortedNodes.slice(0, -1).map((n, i) => ({
            id: `e-${n.id}-${sortedNodes[i + 1].id}`,
            source: n.id,
            target: sortedNodes[i + 1].id,
            pivot_identifier: sortedNodes[i + 1].actor_or_identifier,
            relationship: 'Transitive pivot',
            why_rag_misses_link: 'Mutating identifier across log planes',
          }));

    return sourceEdges.map((edge) => {
      const strokeColor = showRagOverlay ? '#f43f5e' : '#06b6d4';
      const compactLabel = cleanShortPivot(edge.pivot_identifier);

      const srcMeta = nodeGridMeta.get(edge.source);
      const tgtMeta = nodeGridMeta.get(edge.target);
      const wrapsToNextRow = srcMeta && tgtMeta && tgtMeta.row > srcMeta.row;

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        sourceHandle: wrapsToNextRow ? 'out-bottom' : 'out-right',
        targetHandle: wrapsToNextRow ? 'in-top' : 'in-left',
        type: 'smoothstep',
        pathOptions: { borderRadius: 16, offset: 24 },
        animated: true,
        label: compactLabel,
        style: {
          stroke: strokeColor,
          strokeWidth: 2,
        },
        labelStyle: {
          fill: showRagOverlay ? '#fecdd3' : '#cffafe',
          fontFamily: 'JetBrains Mono, monospace',
          fontSize: 10,
          fontWeight: 600,
        },
        labelBgStyle: {
          fill: showRagOverlay ? '#4c0519' : '#082f49',
          fillOpacity: 0.96,
          stroke: strokeColor,
          strokeWidth: 1,
        },
        labelBgPadding: [6, 3] as [number, number],
        labelBgBorderRadius: 6,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
          width: 16,
          height: 16,
        },
      };
    });
  }, [edges, sortedNodes, showRagOverlay, nodeGridMeta]);

  useEffect(() => {
    const timer = setTimeout(() => {
      fitView({ padding: 0.11, duration: 280 });
    }, 80);
    return () => clearTimeout(timer);
  }, [sortedNodes.length, layoutTrigger, fitView]);

  return (
    <ReactFlow
      nodes={flowNodes}
      edges={flowEdges}
      nodeTypes={nodeTypes}
      fitView
      fitViewOptions={{ padding: 0.11 }}
      minZoom={0.3}
      maxZoom={1.5}
      proOptions={{ hideAttribution: true }}
    >
      <Background color="#1e293b" gap={28} size={1.2} />
      <Controls position="bottom-left" />
    </ReactFlow>
  );
}

export function AttackGraph(props: AttackGraphInnerProps) {
  return (
    <ReactFlowProvider>
      <AttackGraphInner {...props} />
    </ReactFlowProvider>
  );
}
