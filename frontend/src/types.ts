export interface PatientZero {
  actor: string;
  initial_vector: string;
  first_log_id: string;
  first_timestamp: string;
  entry_ip: string;
  device_id: string;
  summary: string;
}

export interface PersistenceBackdoor {
  mechanism: string;
  target_resource: string;
  log_id: string;
  timestamp: string;
  stealth_reason: string;
  remediation: string;
}

export interface ExfiltrationSummary {
  destination: string;
  protocol_channel: string;
  staging_location: string;
  estimated_volume: string;
  log_ids: string[];
}

export interface AttackNode {
  id: string;
  hop_number: number;
  day: number;
  timestamp: string;
  title: string;
  asset: string;
  asset_type:
    | 'identity'
    | 'ci_cd'
    | 'cloud_iam'
    | 'kubernetes'
    | 'persistence'
    | 'storage'
    | 'network_egress';
  actor_or_identifier: string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  severity: 'critical' | 'high' | 'medium';
  benign_cover_story: string;
  malicious_reality: string;
  evidence_log_ids: string[];
  evidence_excerpts: string[];
}

export interface AttackEdge {
  id: string;
  source: string;
  target: string;
  pivot_identifier: string;
  relationship: string;
  why_rag_misses_link: string;
}

export interface ContainmentAction {
  priority: number;
  target: string;
  command_or_action: string;
  rationale: string;
}

export interface AttackReconstruction {
  incident_title: string;
  executive_summary: string;
  patient_zero: PatientZero;
  persistence_backdoors: PersistenceBackdoor[];
  exfiltration_summary: ExfiltrationSummary;
  visual_architecture_finding: string;
  nodes: AttackNode[];
  edges: AttackEdge[];
  containment_playbook: ContainmentAction[];
}

export interface SnapWindowScore {
  window_id: string;
  day_range: string;
  raw_tokens: number;
  kept_tokens: number;
  dropped_noise_tokens: number;
  contains_pivot_prob: number;
  anomaly_score: number;
  dominant_tactic: string;
  latency_ms: number;
}

export interface SnapVerificationCheck {
  check_id: string;
  category: 'mitre_technique' | 'citation_grounding' | 'severity_gate';
  label: string;
  question_type: 'noul' | 'choice' | 'score';
  probability_or_score: number;
  passed: boolean;
  expected_positive: boolean;
  detail: string;
}

export interface RagRetrievedChunk {
  chunk_id: string;
  day: number;
  source_type: string;
  bm25_rank: number;
  vector_rank: number;
  rrf_score: number;
  token_count: number;
  preview: string;
  contains_true_hop: string | null;
}

export interface RagComparisonResult {
  query: string;
  total_chunks_indexed: number;
  chunk_size_tokens: number;
  top_k_retrieved: number;
  retrieved_tokens: number;
  hops_recovered: string[];
  hops_missed: string[];
  hop_recall_pct: number;
  patient_zero_identified: boolean;
  persistence_backdoor_found: boolean;
  rag_answer_summary: string;
  failure_diagnosis: string;
  top_chunks: RagRetrievedChunk[];
}

export interface PipelineTelemetry {
  mode: string;
  raw_log_lines: number;
  raw_tokens: number;
  packed_log_lines: number;
  packed_tokens: number;
  noise_reduction_pct: number;
  snap_stage1_batches: number;
  snap_stage1_latency_ms: number;
  savant_model: string;
  savant_prompt_tokens: number;
  savant_cached_tokens: number;
  savant_reasoning_tokens: number;
  savant_output_tokens: number;
  savant_latency_ms: number;
  snap_stage3_checks_total: number;
  snap_stage3_checks_verified: number;
  snap_stage3_latency_ms: number;
  prompt_cache_key: string;
}

export interface FullAnalysisBundle {
  telemetry: PipelineTelemetry;
  snap_windows: SnapWindowScore[];
  reconstruction: AttackReconstruction;
  savant_reasoning: string;
  snap_checks: SnapVerificationCheck[];
  snap_severity_summary: Record<string, unknown>;
  rag_comparison: RagComparisonResult;
  raw_evidence_lookup: Record<string, string>;
}
