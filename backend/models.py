from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class PatientZero(BaseModel):
    actor: str
    initial_vector: str
    first_log_id: str
    first_timestamp: str
    entry_ip: str
    device_id: str
    summary: str


class PersistenceBackdoor(BaseModel):
    mechanism: str
    target_resource: str
    log_id: str
    timestamp: str
    stealth_reason: str
    remediation: str


class ExfiltrationSummary(BaseModel):
    destination: str
    protocol_channel: str
    staging_location: str
    estimated_volume: str
    log_ids: list[str]


class AttackNode(BaseModel):
    id: str
    hop_number: int
    day: int
    timestamp: str
    title: str
    asset: str
    asset_type: str  # identity | ci_cd | cloud_iam | kubernetes | persistence | storage | network_egress
    actor_or_identifier: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str
    severity: str  # critical | high | medium
    benign_cover_story: str
    malicious_reality: str
    evidence_log_ids: list[str]
    evidence_excerpts: list[str]


class AttackEdge(BaseModel):
    id: str
    source: str
    target: str
    pivot_identifier: str
    relationship: str
    why_rag_misses_link: str


class ContainmentAction(BaseModel):
    priority: int
    target: str
    command_or_action: str
    rationale: str


class AttackReconstruction(BaseModel):
    incident_title: str
    executive_summary: str
    patient_zero: PatientZero
    persistence_backdoors: list[PersistenceBackdoor]
    exfiltration_summary: ExfiltrationSummary
    visual_architecture_finding: str
    nodes: list[AttackNode]
    edges: list[AttackEdge]
    containment_playbook: list[ContainmentAction]


class SnapWindowScore(BaseModel):
    window_id: str
    day_range: str
    raw_tokens: int
    kept_tokens: int
    dropped_noise_tokens: int
    contains_pivot_prob: float
    anomaly_score: float
    dominant_tactic: str
    latency_ms: float


class SnapVerificationCheck(BaseModel):
    check_id: str
    category: str  # mitre_technique | citation_grounding | severity_gate
    label: str
    question_type: str  # noul | choice | score
    probability_or_score: float
    passed: bool
    expected_positive: bool = True
    detail: str


class RagRetrievedChunk(BaseModel):
    chunk_id: str
    day: int
    source_type: str
    bm25_rank: int
    vector_rank: int
    rrf_score: float
    token_count: int
    preview: str
    contains_true_hop: str | None = None


class RagComparisonResult(BaseModel):
    query: str
    total_chunks_indexed: int
    chunk_size_tokens: int
    top_k_retrieved: int
    retrieved_tokens: int
    hops_recovered: list[str]
    hops_missed: list[str]
    hop_recall_pct: float
    patient_zero_identified: bool
    persistence_backdoor_found: bool
    rag_answer_summary: str
    failure_diagnosis: str
    top_chunks: list[RagRetrievedChunk]
    latency_ms: float


class PipelineTelemetry(BaseModel):
    mode: str  # "live" | "replay"
    raw_log_lines: int
    raw_tokens: int
    packed_log_lines: int
    packed_tokens: int
    noise_reduction_pct: float
    snap_stage1_batches: int
    snap_stage1_latency_ms: float
    savant_model: str
    savant_prompt_tokens: int
    savant_cached_tokens: int
    savant_reasoning_tokens: int
    savant_output_tokens: int
    savant_latency_ms: float
    snap_stage3_checks_total: int
    snap_stage3_checks_verified: int
    snap_stage3_latency_ms: float
    prompt_cache_key: str


class FullAnalysisBundle(BaseModel):
    telemetry: PipelineTelemetry
    snap_windows: list[SnapWindowScore]
    reconstruction: AttackReconstruction
    savant_reasoning: str
    snap_checks: list[SnapVerificationCheck]
    snap_severity_summary: dict[str, Any] = Field(default_factory=dict)
    rag_comparison: RagComparisonResult
    raw_evidence_lookup: dict[str, str] = Field(default_factory=dict)


class ChatRequest(BaseModel):
    question: str
    mode: str = "auto"  # auto | live | replay
    prompt_cache_key: str | None = None


# Strict JSON Schema for SubQ Savant `response_format={"type": "json_schema", ...}`
# Every object explicitly sets `additionalProperties: False` and lists all keys in `required`.
ATTACK_RECONSTRUCTION_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "incident_title": {"type": "string"},
        "executive_summary": {"type": "string"},
        "patient_zero": {
            "type": "object",
            "properties": {
                "actor": {"type": "string"},
                "initial_vector": {"type": "string"},
                "first_log_id": {"type": "string"},
                "first_timestamp": {"type": "string"},
                "entry_ip": {"type": "string"},
                "device_id": {"type": "string"},
                "summary": {"type": "string"},
            },
            "required": [
                "actor",
                "initial_vector",
                "first_log_id",
                "first_timestamp",
                "entry_ip",
                "device_id",
                "summary",
            ],
            "additionalProperties": False,
        },
        "persistence_backdoors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "mechanism": {"type": "string"},
                    "target_resource": {"type": "string"},
                    "log_id": {"type": "string"},
                    "timestamp": {"type": "string"},
                    "stealth_reason": {"type": "string"},
                    "remediation": {"type": "string"},
                },
                "required": [
                    "mechanism",
                    "target_resource",
                    "log_id",
                    "timestamp",
                    "stealth_reason",
                    "remediation",
                ],
                "additionalProperties": False,
            },
        },
        "exfiltration_summary": {
            "type": "object",
            "properties": {
                "destination": {"type": "string"},
                "protocol_channel": {"type": "string"},
                "staging_location": {"type": "string"},
                "estimated_volume": {"type": "string"},
                "log_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": [
                "destination",
                "protocol_channel",
                "staging_location",
                "estimated_volume",
                "log_ids",
            ],
            "additionalProperties": False,
        },
        "visual_architecture_finding": {"type": "string"},
        "nodes": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "hop_number": {"type": "integer"},
                    "day": {"type": "integer"},
                    "timestamp": {"type": "string"},
                    "title": {"type": "string"},
                    "asset": {"type": "string"},
                    "asset_type": {
                        "type": "string",
                        "enum": [
                            "identity",
                            "ci_cd",
                            "cloud_iam",
                            "kubernetes",
                            "persistence",
                            "storage",
                            "network_egress",
                        ],
                    },
                    "actor_or_identifier": {"type": "string"},
                    "mitre_tactic": {"type": "string"},
                    "mitre_technique_id": {"type": "string"},
                    "mitre_technique_name": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium"],
                    },
                    "benign_cover_story": {"type": "string"},
                    "malicious_reality": {"type": "string"},
                    "evidence_log_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "evidence_excerpts": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                },
                "required": [
                    "id",
                    "hop_number",
                    "day",
                    "timestamp",
                    "title",
                    "asset",
                    "asset_type",
                    "actor_or_identifier",
                    "mitre_tactic",
                    "mitre_technique_id",
                    "mitre_technique_name",
                    "severity",
                    "benign_cover_story",
                    "malicious_reality",
                    "evidence_log_ids",
                    "evidence_excerpts",
                ],
                "additionalProperties": False,
            },
        },
        "edges": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "source": {"type": "string"},
                    "target": {"type": "string"},
                    "pivot_identifier": {"type": "string"},
                    "relationship": {"type": "string"},
                    "why_rag_misses_link": {"type": "string"},
                },
                "required": [
                    "id",
                    "source",
                    "target",
                    "pivot_identifier",
                    "relationship",
                    "why_rag_misses_link",
                ],
                "additionalProperties": False,
            },
        },
        "containment_playbook": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "priority": {"type": "integer"},
                    "target": {"type": "string"},
                    "command_or_action": {"type": "string"},
                    "rationale": {"type": "string"},
                },
                "required": [
                    "priority",
                    "target",
                    "command_or_action",
                    "rationale",
                ],
                "additionalProperties": False,
            },
        },
    },
    "required": [
        "incident_title",
        "executive_summary",
        "patient_zero",
        "persistence_backdoors",
        "exfiltration_summary",
        "visual_architecture_finding",
        "nodes",
        "edges",
        "containment_playbook",
    ],
    "additionalProperties": False,
}
