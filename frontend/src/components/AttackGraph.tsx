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
    bgClass = 'bg-[#1a0b14]/90';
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
      className={`w-[295px] rounded-xl border-2 p-3.5 transition-all duration-200 cursor-pointer select-none ${bgClass} ${borderClass} ${glowClass}`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2.5 !h-2.5 !bg-cyan-400 !border-slate-900"
      />

      {/* Top header badges */}
      <div className="flex items-center justify-between gap-1.5 mb-2">
        <div className="flex items-center gap-1.5">
          <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 font-mono text-[11px] font-bold text-cyan-300">
            H{hop.hop_number} · DAY {String(hop.day).padStart(2, '0')}
          </span>
          <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 font-mono text-[10px] text-violet-300">
            {hop.mitre_technique_id}
          </span>
        </div>
        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-semibold uppercase ${sevColor}`}>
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
              <span>MISSED BY VECTOR+BM25 RAG (0% CHUNK HIT)</span>
            </>
          ) : (
            <>
              <CheckCircle2 className="w-3 h-3 shrink-0 text-amber-400" />
              <span>RAG ISOLATED HIT (UNLINKED FRAGMENT)</span>
            </>
          )}
        </div>
      )}

      {/* Title & Asset */}
      <div className="flex items-start gap-2.5 mb-2">
        <div className="p-2 rounded-lg bg-slate-800/90 border border-slate-700 text-cyan-400 shrink-0 mt-0.5">
          <Icon className="w-4 h-4" />
        </div>
        <div className="min-w-0">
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
        <div className="font-mono text-[11px] text-emerald-300 truncate" title={hop.actor_or_identifier}>
          {hop.actor_or_identifier}
        </div>
      </div>

      {/* Footer timestamps & cited log IDs */}
      <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800/80">
        <span>{hop.timestamp.replace('T', ' ').replace('Z', ' UTC')}</span>
        <span className="flex items-center gap-1 text-cyan-300 font-semibold">
          <FileCode2 className="w-3 h-3" />
          {hop.evidence_log_ids.length} log{hop.evidence_log_ids.length === 1 ? '' : 's'}
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!w-2.5 !h-2.5 !bg-emerald-400 !border-slate-900"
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
}

function AttackGraphInner({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
  showRagOverlay,
  ragRecoveredHops,
}: AttackGraphInnerProps) {
  const { fitView } = useReactFlow();

  const sortedNodes = useMemo(
    () => [...nodes].sort((a, b) => a.hop_number - b.hop_number),
    [nodes]
  );

  // Dynamic N-hop & branching DAG layout: computes balanced multi-row grid / staggered tiers for any N (1..20+)
  const flowNodes: Node<HopNodeData>[] = useMemo(() => {
    const n = sortedNodes.length;
    const cols = n <= 4 ? Math.max(1, n) : Math.min(4, Math.ceil(n / 2));

    return sortedNodes.map((hop, idx) => {
      const row = Math.floor(idx / cols);
      const colInRow = idx % cols;
      const itemsInThisRow = Math.min(cols, n - row * cols);
      // Center shorter bottom rows nicely for balanced 16:9 presentation
      const rowOffset = ((cols - itemsInThisRow) * 360) / 2;
      const pos = {
        x: 30 + rowOffset + colInRow * 360,
        y: 30 + row * 285,
      };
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
          onSelect: onSelectNode,
        },
      };
    });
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
            pivot_identifier: sortedNodes[i + 1].actor_or_identifier.split('->')[0].trim(),
            relationship: 'Transitive pivot',
            why_rag_misses_link: 'Mutating identifier across log planes',
          }));

    return sourceEdges.map((edge) => {
      const strokeColor = showRagOverlay ? '#f43f5e' : '#06b6d4';
      const shortPivot =
        edge.pivot_identifier.length > 26
          ? edge.pivot_identifier.slice(0, 24) + '…'
          : edge.pivot_identifier;

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        animated: true,
        label: showRagOverlay ? `RAG BREAK: ${shortPivot}` : ` pivot: ${shortPivot} `,
        style: {
          stroke: strokeColor,
          strokeWidth: 2.3,
        },
        labelStyle: {
          fill: showRagOverlay ? '#fecdd3' : '#a5f3fc',
          fontFamily: 'JetBrains Mono, monospace',
          fontSize: 10,
          fontWeight: 600,
        },
        labelBgStyle: {
          fill: showRagOverlay ? '#4c0519' : '#082f49',
          fillOpacity: 0.92,
          stroke: strokeColor,
          strokeWidth: 1,
        },
        labelBgPadding: [6, 3] as [number, number],
        labelBgBorderRadius: 5,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: strokeColor,
          width: 18,
          height: 18,
        },
      };
    });
  }, [edges, sortedNodes, showRagOverlay]);

  useEffect(() => {
    const timer = setTimeout(() => {
      fitView({ padding: 0.12, duration: 350 });
    }, 60);
    return () => clearTimeout(timer);
  }, [sortedNodes.length, fitView]);

  return (
    <ReactFlow
      nodes={flowNodes}
      edges={flowEdges}
      nodeTypes={nodeTypes}
      fitView
      fitViewOptions={{ padding: 0.12 }}
      minZoom={0.35}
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
