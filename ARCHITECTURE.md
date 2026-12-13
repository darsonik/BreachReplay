# BreachReplay — System Architecture & Engineering Deep Dive

This document explains how **BreachReplay** works end-to-end: from synthetic multi-million-token APT telemetry generation and multimodal topology rendering, through the **SubQ Snap 1.3 + SubQ Savant 1.4** three-stage forensic pipeline and empirical **Hybrid Vector + BM25 RAG** baseline, to the real-time SSE FastAPI server and interactive **React Flow SOC UI**.

---

## 1. Architectural Philosophy: System-1 + System-2 Division of Labor

Enterprise security operations centers (SOCs) face an acute architectural mismatch when investigating "low-and-slow" Advanced Persistent Threat (APT) intrusions:
- **Chunked RAG pipelines** retrieve only $k$ isolated slices (~20K–40K tokens), losing multi-hop causal links whenever attackers pivot across identities, IPs, IAM roles, containers, and NAT gateways.
- **Raw uncurated dumps** often exceed several million tokens because 35%–50% of enterprise log volume consists of deterministic infrastructure heartbeats (`/healthz`, `/ping`, Prometheus scrapes).

BreachReplay solves both problems by pairing Subquadratic's **System-One Decision Model (`subq-snap-1.3`)** with its **4M-Context Reasoning Model (`subq-savant-1.4`)**:

```mermaid
flowchart TB
    subgraph DataPlane["1. Multi-Modal Incident Data Plane"]
        RAW["21-Day Raw Multi-Source Logs (3.33M+ Tokens, 40.3K Events)"]
        PNG["Cloud & VPC Architecture Diagram (vpc_topology.png)"]
        UPLOAD["Or Custom Uploaded Incident Dump (.log / .jsonl)"]
    end

    subgraph Stage1["2. Stage 1: SubQ Snap 1.3 Parallel Context Packer (POST /v1/systemone)"]
        WIN["14 Chronological Telemetry Windows (~238K Raw Tokens Each)"]
        S1API["Parallel Snap 1.3 Calls (Semaphore=7, Separate 6M TPM Pool)"]
        GATES1["4 Typed Questions/Window: strip_heartbeat_chaff (noul), contains_suspicious_pivot (noul), anomaly_severity (score), dominant_tactic (choice)"]
        PACKED["Packed High-Signal Context: 2.25M Prompt Tokens (-36.5% Pure Chaff, 100% Pivots Kept)"]
        WIN --> S1API --> GATES1 --> PACKED
    end

    subgraph Stage2["3. Stage 2: SubQ Savant 1.4 Single-Pass Reconstruction (POST /v1/chat/completions)"]
        SAV["subq-savant-1.4 (4M Window, temperature=1, Strict JSON Schema)"]
        COT["Internal Multi-Hop Transitive Reasoning (message.reasoning)"]
        DAG["Reconstructed 7-Hop Attack DAG + Patient Zero + Stealth Persistence + Playbook"]
        CACHE["Session Cache Pinning (prompt_cache_key / x-session-id)"]
        SAV --> COT --> DAG
        SAV --- CACHE
    end

    subgraph Stage3["4. Stage 3: SubQ Snap 1.3 108-Gate Verifier (POST /v1/systemone)"]
        S3API["Single /v1/systemone Request (~1.19s, output_tokens=0)"]
        POS["36 Positive MITRE ATT&CK Technique Gates (noul)"]
        NEG["24 Negative-Control MITRE Decoy Gates (noul < 0.5)"]
        GRND["36 Verbatim [LOG-XXXXXX] & Topology Grounding Gates (noul)"]
        EXEC["12 Severity & Root-Cause Gates (score + choice)"]
        S3API --> POS & NEG & GRND & EXEC
    end

    subgraph Baseline["5. Parallel Empirical Baseline: Hybrid Vector + BM25 RAG"]
        CHUNK["~937 Chunks (~2,200 Tokens / 25 Lines Each)"]
        BM25["BM25Okapi Lexical Index"]
        SVD["TF-IDF Bigrams -> 96/128-D SVD L2 Dense Embeddings"]
        RRF["Reciprocal Rank Fusion (k=60) -> Top-15 Chunks (~28.5K Tokens)"]
        CHUNK --> BM25 & SVD --> RRF
    end

    subgraph UI["6. FastAPI SSE Backend + React Flow SOC Command Center"]
        SSE["FastAPI Server (/api/analyze/stream, /api/replay, /api/chat, /api/analyze/upload)"]
        FLOW["React Flow Interactive Attack Graph + RAG Blindness Overlay + 21-Day Scrubber"]
        DOCK["5-Tab Forensic Dock: Evidence, RAG Scorecard, 108-Cell Heatmap, VPC Lightbox, Cached Q&A"]
        SSE --> FLOW & DOCK
    end

    RAW & UPLOAD --> WIN
    RAW & UPLOAD --> CHUNK
    PNG --> S1API
    PACKED --> SAV
    PNG --> SAV
    DAG --> S3API
    PNG --> S3API
    DAG & POS & NEG & GRND & EXEC & RRF --> SSE
```

---

## 2. Why Vector + BM25 RAG Provably Fails: Identifier Transitivity & SNAT Collapse

Let an intrusion consist of an ordered sequence of causal hops $H_0, H_1, \dots, H_6$ across $T = 21$ days. Each hop $H_i$ consumes an input capability/identifier $k_i$ and produces a *new* identifier $k_{i+1}$ in a different telemetry plane:

$$k_0 \xrightarrow{H_0} k_1 \xrightarrow{H_1} k_2 \xrightarrow{H_2} k_3 \xrightarrow{H_3} k_4 \xrightarrow{H_4} k_5 \xrightarrow{H_5} k_6$$

In **Operation Silent Siphon** (`backend/generator/apt_generator.py`), the identifier chain mutates at every single hop:

1. **$H_0$ (Day 01 — Physical Badge + Okta SSO):** `m.chen@acmecorp.io` badges out on the SFO airport shuttle (`02:10:04Z`), then 4 minutes later (`02:14:09Z`) an OAuth refresh token mints session `okta-dv-8812` from residential ISP `73.162.44.19` (geo-velocity disabled for Engineering).
   - *Handoff:* `m.chen@acmecorp.io` $\rightarrow$ `okta-dv-8812`
2. **$H_1$ (Day 03 — GitHub Audit + Self-Hosted CI Runner):** Device `okta-dv-8812` pushes a seemingly minor cache-tuning hook to `.github/workflows/nightly-cache.yml`, executing on self-hosted runner `gha-runner-07` (`10.24.18.92`) and spawning `/tmp/.gh-cache-syncd`.
   - *Handoff:* `okta-dv-8812` $\rightarrow$ `10.24.18.92`
3. **$H_2$ (Day 07 — AWS STS + SSM Parameter Store):** Host `10.24.18.92` assumes its normal instance role `role/ci-artifact-reader`, receiving ephemeral STS key `ASIA57Q9K2L8M4VX19P`, and decrypts `/acme/eks/analytics/kubelet-bootstrap-kubeconfig`.
   - *Handoff:* `10.24.18.92` $\rightarrow$ `ASIA57Q9K2L8M4VX19P` $\rightarrow$ `system:bootstrap:acme-ci-bridge`
4. **$H_3$ (Day 11 — Undocumented VPC Peering + EKS Audit + Linux EDR):** `10.24.18.92` reaches private EKS API `10.42.119.6:6443` across undocumented legacy VPC peering `pcx-09f4e2` (shown visually on `vpc_topology.png`), deploying pod `metrics-sidecar-7f9b` (`10.42.119.14`) running `/usr/local/bin/otel-helper` (`PID 4182`).
   - *Handoff:* `10.24.18.92` $\xrightarrow{\text{pcx-09f4e2}}$ `10.42.119.14 (PID 4182)`
5. **$H_4$ (Day 14 — AWS IAM AssumeRolePolicy + EventBridge):** Pod `10.42.119.14` calls `iam:UpdateAssumeRolePolicy` on `role/prod-backup-replicator`, widening `Condition.StringLike.sts:RoleSessionName` from `["nightly-dr-sync"]` to `["nightly-dr-sync", "metrics-chk-*"]` and adding `03:15 UTC` rule `eb-rule-dr-verify-0315`.
   - *Handoff:* `10.42.119.14` $\rightarrow$ `role/prod-backup-replicator`
6. **$H_5$ (Day 18 — RDS Aurora Audit + S3 Data Events):** During the routine `03:15 UTC` backup window, `prod-backup-replicator/metrics-chk-dr01` exports 1.84M customer PII rows into DLP-unindexed hidden prefix `s3://acme-dr-stage-usw2/.chk/shard-*.parquet.gz`.
   - *Handoff:* `prod-backup-replicator` $\rightarrow$ `s3://acme-dr-stage-usw2/.chk/`
7. **$H_6$ (Day 21 — NAT Gateway SNAT + Route53 DNS):** Pod `10.42.119.14` streams the 24 shards out over HTTPS/443 and high-entropy DNS TXT queries (`*.telemetry-cdn-sync.net`). Crucially, **NAT Gateway `nat-077e1a` translates all 48 pods in `10.42.119.0/24` to external/internal VIP `10.42.0.5`**.

### Why Single-Query Top-$k$ Retrieval Collapses
When SOC Alert `ALT-2026-9941` triggers on Day 21, the analyst query only contains $\{ \text{10.42.0.5}, \text{telemetry-cdn-sync.net}, \text{198.51.100.77}, \text{ALT-2026-9941} \}$:
- **Lexical (BM25) Blindness:** `10.42.0.5` appears in thousands of benign NAT egress and DNS logs from 47 innocent pods—plus a Day 19 authorized Qualys vulnerability scan alert (`ALT-2026-9788`)—flooding top-$k$ scores while sharing **zero tokens** with `H_0 \dots H_3` and `H_5`.
- **Dense Embedding Blindness:** Because every upstream hop mimics legitimate operations (OAuth token refresh, GitHub YAML commit, STS `AssumeRole`, `03:15 UTC` S3 Parquet write), upstream chunks sit squarely inside benign operational embedding clusters rather than an "attack/exfiltration" cluster.
- **Full-Context Resolution:** SubQ Savant's 4M-token sparse attention attends across all 23,409 operational log lines and the VPC diagram simultaneously, performing the 7-way relational join in a single forward reasoning pass.

---

## 3. Data Plane: Multi-Source Log & Topology Generators (`backend/generator/`)

### 3.1 `diagram_generator.py` (Multimodal Visual Topology Clues)
Generates a `1440x880` dark-mode infrastructure diagram (`backend/data/vpc_topology.png`) using `Pillow` depicting 4 security zones:
- **Zone A:** Okta Workforce SSO, GitHub Enterprise, AWS IAM Account `9041-8821-0042`
- **Zone B:** Shared CI VPC `vpc-0a88f1` (`10.24.0.0/16`, `ci-runners-private 10.24.18.0/24`)
- **Visual-Only Drift Banner:** Legacy VPC Peering `pcx-09f4e2` bridging `10.24.18.0/24` $\leftrightarrow$ `10.42.119.0/24` on `TCP/6443` (explicitly noting that Security Group audit logs do not record peering route descriptions!)
- **Zone C & Zone D:** Production Analytics VPC `vpc-0f91c4` (`10.42.119.0/24`), Aurora Vault (`10.42.200.10`), DR S3 bucket (`s3://acme-dr-stage-usw2`), and Public Egress NAT Gateway `nat-077e1a` (`10.42.0.5`) masking pod IPs.

### 3.2 `apt_generator.py` (Deterministic Multi-Million-Token Log Synthesis)
Generates 21 days (`2026-11-20` to `2026-12-10`) of chronological `[LOG-XXXXXX]` records in **~0.6 seconds** for 3.3M–3.8M tokens:
- **37% Pure Steady-State Infrastructure Chaff:** `KUBE_PROBE /healthz`, `ALB_HEALTH /ping`, `PROM_SCRAPE node-exporter`, `CW_METRICS NOMINAL_IDLE`.
- **63% High-Entropy Operational Telemetry:** 320 parameterized enterprise templates across 34 workforce engineers, 8 repositories, 11 healthy CI runners, 8 IAM roles, 6 EKS namespaces, S3 data lake reads, NAT flows, and Route53 queries.
- **18 Ground-Truth Needle Events** spanning `H0`–`H6` + **4 Red-Herring Security Decoys** (Day 5 IT-verified MFA failure for `k.sharma`, Day 9 edge-blocked SQLi WAF scan, Day 15 Dependabot rotation, Day 19 authorized Qualys scan).
- **Fast Calibrated Token Accounting:** Uses `tiktoken` (`cl100k_base`) `encode_ordinary_batch` for exact/sampled token measurement.

---

## 4. Subquadratic API Integration & Rate-Limit Isolation (`backend/subq_client.py`)

`SubQClient` is an asynchronous `httpx` client strictly engineered around Subquadratic's documented API contracts:

| Invariant | Implementation in `SubQClient` | Why It Matters |
| :--- | :--- | :--- |
| **Separate Rate-Limit Pools** | Explicit model IDs `subq-snap-1.3` and `subq-savant-1.4` (never `-latest` aliases) | Gives Snap its own **6M TPM / 1,200 RPM / 100 concurrent** pool separate from Savant's **5M input TPM / 250 RPM / 10 concurrent** pool |
| **Savant Sampling & Reasoning Rules** | Omits `temperature` (server fixed at `1`) and constrains `reasoning_effort` $\in \{\text{"low"}, \text{"high"}, \text{"max"}\}$ | Sending `temperature != 1` or `reasoning_effort: "none"` causes HTTP `400 unsupported_value` |
| **Multimodal Image Encoding Split** | Snap `/v1/systemone` receives raw base64 (`{"mediaType": "image/png", "base64": "..."}`); Savant `/v1/chat/completions` receives data URI (`{"type": "image_url", "image_url": {"url": "data:image/png;base64,..."}}`) | Matches each endpoint's strict image validator (`422` vs `400` if swapped) |
| **Reasoning Truncation Guard** | Sets `max_tokens=32768` and checks `finish_reason == "length"` when `message.content` is empty | Savant bills reasoning + JSON answer from `max_tokens`; prevents silent empty completions |
| **Long-Context Read Timeouts** | `httpx.Timeout(connect=30.0, read=1800.0, write=300.0, pool=30.0)` + exponential backoff with jitter on `429/502/503/504/529` | Ensures 2.2M–3M token single-pass requests complete reliably under burst load |

---

## 5. Three-Stage Pipeline Execution (`backend/pipeline/`)

### Stage 1: Parallel System-One Context Triage (`snap_packer.py`)
1. Splits the 21-day dump into **14 chronological windows** (~238K raw tokens per window, safely inside `subq-snap-1.3`'s 384K window).
2. Dispatches 14 concurrent `POST /v1/systemone` calls (`asyncio.Semaphore(7)`) with the VPC Topology PNG and 4 typed questions:
   - `strip_heartbeat_chaff` (`noul`): Confirms steady-state `/healthz`, `/ping`, `node-exporter`, and `NOMINAL_IDLE` lines carry zero security causality ($P \ge 0.5 \implies$ strip chaff).
   - `contains_suspicious_pivot` (`noul`): Returns calibrated pivot probability $P(\text{yes}) \in [0, 1]$ per window (e.g., `WIN-01` Day 01 = `0.9447`, `WIN-02` Day 03 = `0.9768`, while red-herring `WIN-04` Day 05 MFA = `0.0172` and `WIN-06` Day 09 SQLi WAF = `0.0150`).
   - `anomaly_severity` (`score`, 0–3 scale) & `dominant_tactic` (`choice` across 8 MITRE stages).
3. Concatenates 100% of non-chaff operational telemetry into a **2,249,059-prompt-token** payload (~6.3 MB UTF-8, well under the 25 MiB inline HTTP body cap).

### Stage 2: Blind Single-Pass Attack DAG Reconstruction (`savant_reconstructor.py`)
1. Sends **one `POST /v1/chat/completions` request** to `subq-savant-1.4` with **zero scenario-specific hints or fixed hop-count assumptions**:
   - Scenario-agnostic DFIR system instructions instruct Savant to organically discover **however many causal hops ($N \ge 1$, `H0..H{N-1}`) and branching lateral/persistence paths** exist in any log dump, while excluding benign noise and false-positive alerts.
   - Optional `vpc_topology.png` (`image_url`) + all packed operational log events.
   - `response_format={"type": "json_schema", "json_schema": {"name": "breach_reconstruction", "strict": True, "schema": ATTACK_RECONSTRUCTION_JSON_SCHEMA}}` (every nested object enforces `additionalProperties: False` and complete `required` lists, validated by `tests/test_breachreplay.py`).
   - Deterministic `prompt_cache_key` (`breachreplay-incident-<sha256[:16]>`) + `x-session-id` header.
2. Extracts both `message.reasoning` (Savant's internal forensic Chain-of-Thought) and `message.content` (validated into Pydantic `AttackReconstruction`).
3. **Prompt-Cached Follow-Up Interrogation (`ask_cached_forensic_question`):** Re-sends the exact identical `[system, user]` message prefix + prior assistant JSON + analyst question with the same `prompt_cache_key`, enabling Savant's prefix cache (`usage.prompt_tokens_details.cached_tokens`) to answer follow-up remediation and counterfactual queries rapidly.

### Stage 3: Dynamic $N$-Hop System-One Verification Matrix (`snap_verifier.py`)
1. Collects every `[LOG-XXXXXX]` ID cited by Savant and looks up the verbatim line in the raw dump (`MISSING_FROM_RAW_DUMP` if fabricated), bundling Savant's JSON + verbatim cited lines + red-herring control lines + optional `vpc_topology.png` into `state`.
2. Dynamically generates **up to 108 structured questions tailored directly to Savant's discovered $N$ hops and edges** (`build_dynamic_108_questions`) and executes them in **one single `POST /v1/systemone` call** (well within Snap 1.3's 256-question ceiling, `output_tokens: 0`, ~1.2s latency):
   - **Dynamic Per-Hop & Kill-Chain MITRE Gates (`noul`):** Generated directly for each discovered hop $H_0 \dots H_{N-1}$, Patient Zero, Persistence Backdoors, and Exfiltration Summary ($P(\text{yes}) \ge 0.5$).
   - **Dynamic Negative-Control MITRE Decoy Gates (`noul`):** Automatically selects absent techniques from `UNIVERSAL_NEGATIVE_CONTROL_POOL` (e.g., Ransomware `T1486`, Kerberoasting `T1558.003`, RDP `T1021.001`, Word Macros, Cryptomining, CloudTrail `StopLogging`, Tor C2) that **must score $P(\text{yes}) < 0.5$**—proving calibrated discrimination on any arbitrary log dump.
   - **Dynamic Verbatim Citation & Edge Continuity Gates (`noul`):** Confirms every cited log ID for each hop $H_i$ exists verbatim, timestamps match, every edge $E_j$'s pivot identifier connects cleanly, and zero fabricated log IDs exist.
   - **12 Universal Executive Risk & Verdict Gates (`8 score` + `4 choice`):** Produces probability-weighted severity ratings and categorical verification verdicts across any enterprise incident.

---

## 6. Empirical Hybrid RAG Baseline (`backend/pipeline/rag_baseline.py`)

Rather than mocking RAG failure, BreachReplay runs an authentic **Hybrid Lexical + Dense Vector Retrieval** pipeline over the exact same operational log corpus:
1. **Chunking:** Segments operational logs into ~2,200-token chunks (25 timestamped multi-field log lines per chunk; ~937 chunks on the 2.25M-token dataset).
2. **Lexical Branch:** Tokenizes all chunks on `[a-zA-Z0-9_./:@-]+` and scores the Day-21 SOC alert query using **BM25Okapi** (`rank_bm25`), producing rank $r_{\text{BM25}}(d)$.
3. **Dense Semantic Branch:** Computes sublinear TF-IDF `(1, 2)`-gram features (`max_features=8192`) projected via **TruncatedSVD (Latent Semantic Analysis)** into L2-normalized dense embeddings, ranking chunks by cosine similarity to produce rank $r_{\text{vec}}(d)$.
4. **Reciprocal Rank Fusion (RRF):** Combines both rankings with $k = 60$:
   $$\text{RRF}(d) = \frac{1}{60 + r_{\text{BM25}}(d)} + \frac{1}{60 + r_{\text{vec}}(d)}$$
5. **Evaluation:** Inspects the Top-15 fused chunks (~28.5K retrieved tokens) against ground-truth needle `[LOG-XXXXXX]` IDs for `H0`–`H6`, reporting exact hop recall (`28.6%`), missed hops (`H0, H1, H2, H3, H5`), and chunk-by-chunk ranks to the UI.

---

## 7. Server, Streaming Protocol & Frontend Architecture

```mermaid
sequenceDiagram
    participant User as SOC Analyst (Browser)
    participant UI as React Flow Frontend (App.tsx)
    participant API as FastAPI Server (backend/app.py)
    participant Snap as SubQ Snap 1.3 (/v1/systemone)
    participant Savant as SubQ Savant 1.4 (/v1/chat/completions)

    User->>UI: Open http://127.0.0.1:8000
    UI->>API: GET /api/status & GET /api/replay
    API-->>UI: Verified 2.25M-Token Golden Bundle (Instant Render)

    User->>UI: Click "Run Live SubQ API" (or "Stream Verified Trace")
    UI->>API: POST /api/analyze/stream (SSE text/event-stream)
    API-->>UI: event: dataset_ready (3.33M raw tokens)
    API-->>UI: event: rag_done (28.6% recall, P0 missed)
    API->>Snap: 14x Parallel /v1/systemone Triage + VPC PNG
    Snap-->>API: Window pivot probabilities & chaff gates (8.1s)
    API-->>UI: event: snap_stage1_done (2.25M packed tokens)
    API->>Savant: 1x Single-Pass 2.25M Tokens + VPC PNG (Strict JSON Schema)
    Savant-->>API: 7-Hop Attack DAG + Reasoning + prompt_cache_key
    API-->>UI: event: savant_stage2_done (7/7 Hops, m.chen@acmecorp.io)
    API->>Snap: 1x /v1/systemone (108 MITRE + Grounding Questions)
    Snap-->>API: 108/108 Calibrated Probabilities (1.19s, 0 output tokens)
    API-->>UI: event: complete (FullAnalysisBundle JSON)

    User->>UI: Ask Follow-Up Question in "Cached Q&A" Tab
    UI->>API: POST /api/chat (prompt_cache_key)
    API->>Savant: Same 2.25M Prefix + Question (x-session-id / prompt_cache_key)
    Savant-->>API: Grounded Remediation Answer + cached_tokens metric
    API-->>UI: Render CLI Commands & Cache Hit Telemetry
```

### Frontend Component Responsibilities (`frontend/src/`)
- **`App.tsx`**: Manages top-level `FullAnalysisBundle` state, SSE stream parsing (`/api/analyze/stream`), custom `.log` multipart uploads (`/api/analyze/upload`), optional `X-SubQ-Api-Key` header injection, the 5-card quantitative telemetry strip, and the 2.2s/hop auto-replay interval timer.
- **`components/AttackGraph.tsx`**: Custom `@xyflow/react` DAG canvas (`BreachHopNode`) arranged in a 2-tier 16:9 forensic layout. Dynamically switches border/halo states when **`Why RAG Fails Overlay`** is toggled—highlighting RAG-blind hops (`H0, H1, H2, H3, H5`) in dashed crimson and isolated RAG fragments (`H4, H6`) in amber, with mutating pivot labels on every animated edge.
- **`components/TimelineScrubber.tsx`**: Interactive 21-day replay controller (`Play / Pause`, `Prev / Next`, `H0..H6` chronological pills) plus persistent Patient Zero and Stealth Backdoor callouts.
- **`components/EvidenceInspector.tsx`**: Contrasts each hop's *"Benign Local Cover Story"* against *"Malicious Global Reality"*, displays incoming/outgoing identifier handoffs, and renders copyable verbatim `[LOG-XXXXXX]` raw telemetry records.
- **`components/RagComparison.tsx`**: Side-by-side recall scorecard (`28.6%` vs `100.0%`), 7-hop recovery checklist, structural transitivity diagnosis, and the live Top-15 retrieved chunks table with BM25 rank, Vector rank, and RRF score.
- **`components/SnapMatrix.tsx`**: Renders the **108-cell System-One probability heatmap** (split across 36 positive MITRE gates, 24 negative-control decoys, 36 grounding gates, and 12 executive gates) with hover/click cell inspection, plus Stage-1 14-window noise-stripping bars.
- **`components/TopologyAndReasoning.tsx`**: Serves `/api/diagram` with full-screen zoom lightbox, Savant's `visual_architecture_finding`, and Savant's raw Chain-of-Thought `savant_reasoning` trace.
- **`components/ForensicChat.tsx`**: One-click DFIR prompt chips + free-form analyst interrogation backed by `prompt_cache_key`, paired with Savant's copy-ready AWS CLI / `kubectl` containment playbook.

---

## 8. File-by-File Codebase Reference

| Path | Role |
| :--- | :--- |
| `main.py` | Single-command Uvicorn launcher serving both FastAPI (`/api/*`) and compiled React SPA (`/`) on port `8000` |
| `backend/config.py` | `.env` loader, dynamic `X-SubQ-Api-Key` override resolver, and explicit versioned model IDs |
| `backend/models.py` | Pydantic data contracts + `ATTACK_RECONSTRUCTION_JSON_SCHEMA` (`strict: True` compliant) |
| `backend/subq_client.py` | Async HTTP client for Snap `/v1/systemone` and Savant `/v1/chat/completions` (streaming & non-streaming) |
| `backend/generator/diagram_generator.py` | Pillow renderer for `backend/data/vpc_topology.png` containing `pcx-09f4e2` & `nat-077e1a` visual clues |
| `backend/generator/apt_generator.py` | Deterministic 21-day multi-plane telemetry generator scalable to 4M+ tokens |
| `backend/pipeline/snap_packer.py` | Stage 1 parallel 14-window SubQ Snap 1.3 triage & steady-state heartbeat stripper |
| `backend/pipeline/savant_reconstructor.py` | Stage 2 single-pass SubQ Savant 1.4 DAG reconstructor & prompt-cached follow-up Q&A |
| `backend/pipeline/snap_verifier.py` | Stage 3 single-call 108-question SubQ Snap 1.3 MITRE, negative-control & citation verifier |
| `backend/pipeline/rag_baseline.py` | Empirical Hybrid BM25Okapi + TruncatedSVD Dense Vector + Reciprocal Rank Fusion baseline |
| `backend/pipeline/orchestrator.py` | End-to-end pipeline coordinator, custom upload wrapper, and `golden_replay.json` serializer |
| `backend/app.py` | FastAPI endpoints (`/api/status`, `/api/replay`, `/api/diagram`, `/api/analyze/stream`, `/api/analyze/upload`, `/api/chat`) |
| `backend/data/golden_replay.json` | Captured real live **2,249,059-token** `subq-savant-1.4` + `subq-snap-1.3` trace |
| `scripts/generate_dataset.py` | CLI utility to materialize raw/packed `.log` dumps and `vpc_topology.png` |
| `scripts/run_benchmark.py` | CLI benchmark harness printing quantitative Savant+Snap vs Hybrid RAG metrics |
| `tests/test_breachreplay.py` | Unit tests verifying diagram generation, chaff-filter needle safety, strict JSON schema, and RAG failure |
