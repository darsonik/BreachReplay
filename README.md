# BreachReplay — Zero-RAG Full-Incident Attack Chain Reconstructor

> **Built for [The Contextmaxxing Competition](https://subq.ai/contextmax) (`#BuiltWithSavant #contest`)**  
> Powered by **SubQ Savant 1.4** (`subq-savant-1.4`, 4M-token context window) + **SubQ Snap 1.3** (`subq-snap-1.3`, System-One Decisions API).  
> **Deep-Dive Engineering Doc:** See [**ARCHITECTURE.md**](./ARCHITECTURE.md) for full data-flow diagrams, mathematical RAG failure analysis, and SubQ API contracts.

**BreachReplay** feeds **weeks of multi-source enterprise security telemetry** (Okta SSO, GitHub Enterprise Audit, Self-Hosted CI Runners, AWS CloudTrail, SSM, EKS Kubernetes Audit, Linux EDR, IAM Policy Snapshots, RDS Aurora Audit, S3 Data Events, VPC Flow Logs, and Route53 DNS) **plus the enterprise Cloud & VPC Topology Diagram PNG** into **one single SubQ Savant 1.4 request** to reconstruct "low-and-slow" APT intrusions end-to-end—with **zero chunking and zero RAG**.

---

## Why Vector + BM25 RAG Structurally Fails on APT Intrusions

Retrieval-Augmented Generation assumes **local semantic salience**: that malicious events look suspicious in isolation or share tokens/embeddings with the final alert.

In real "low-and-slow" cloud intrusions (**Operation Silent Siphon**, our 21-day multi-plane breach benchmark), **every single hop uses valid credentials and routine administrative APIs**, and **the linking identifier mutates at every boundary** (*Identifier Transitivity Failure*):

| Hop | Day | Plane | Locally Benign Cover Story | Identifier Mutation (Why Top-$k$ RAG Breaks) |
| :--- | :--- | :--- | :--- | :--- |
| **H0 · Patient Zero** | Day 01 | Physical Badge + Okta SSO | Routine OAuth refresh token grant (`m.chen@acmecorp.io`) | Residential IP `73.162.44.19` 4m05s after SFO airport shuttle badge-out $\rightarrow$ `okta-dv-8812` |
| **H1 · CI Foothold** | Day 03 | GitHub Audit + CI Runner | `maint/cache-tune` workflow tweak on `acmecorp/data-pipelines` | `okta-dv-8812` $\rightarrow$ `gha-runner-07` (`10.24.18.92`) background daemon |
| **H2 · Secret Harvest** | Day 07 | AWS STS + SSM | Normal `role/ci-artifact-reader` assumption reading parameter store | `10.24.18.92` $\rightarrow$ `ASIA57Q9K2L8M4VX19P` $\rightarrow$ decrypted EKS bootstrap kubeconfig |
| **H3 · Lateral Pivot** | Day 11 | VPC Peering + EKS + EDR | `metrics-sidecar-7f9b` pod deployed in `analytics-prod` | Crosses undocumented VPC peering `pcx-09f4e2` (`10.24.18.92` $\rightarrow$ `10.42.119.14`, PID `4182`) |
| **H4 · Persistence** | Day 14 | AWS IAM + EventBridge | Minor `StringLike` condition update during maintenance window | `10.42.119.14` widens `role/prod-backup-replicator` trust to `metrics-chk-*` + `03:15 UTC` rule |
| **H5 · PII Staging** | Day 18 | Aurora RDS + S3 DR | Nightly `03:15 UTC` backup job writing Parquet shards to DR bucket | `prod-backup-replicator` stages 1.84M PII rows to hidden DLP-unindexed `.chk/` prefix |
| **H6 · Exfiltration** | Day 21 | NAT Gateway + Route53 DNS | Outbound HTTPS + DNS traffic from shared NAT Gateway VIP `10.42.0.5` | `nat-077e1a` SNAT masks all 48 pods into `10.42.0.5` $\rightarrow$ `*.telemetry-cdn-sync.net` |

When SOC Alert `ALT-2026-9941` fires on Day 21 (`10.42.0.5 -> telemetry-cdn-sync.net`), a Hybrid **BM25 + 128-D Dense Vector (Reciprocal Rank Fusion)** pipeline hits an **SNAT Attribution Wall**: `10.42.0.5` is shared by 48 pods and routine CDN traffic, and upstream hops (`m.chen@acmecorp.io`, `okta-dv-8812`, `gha-runner-07`, `ASIA57Q9K2L8M4VX19P`, `pcx-09f4e2`) share **zero tokens and zero embedding similarity** with `10.42.0.5` or `telemetry-cdn-sync.net`.

---

## How BreachReplay Uses SubQ Savant 1.4 + SubQ Snap 1.3

BreachReplay pairs Subquadratic's **System-One Decision Engine (`subq-snap-1.3`)** with its **4M-Context Reasoning Model (`subq-savant-1.4`)** across three stages—using explicit versioned model IDs so each draws from its own **Separate** rate-limit pool:

1. **Stage 1 — Parallel Context Triage & Noise Packing (`subq-snap-1.3` via `POST /v1/systemone`):**
   - Evaluates 14 chronological telemetry windows alongside the **Cloud & VPC Topology PNG** using typed `noul`, `score`, and `choice` gates.
   - Strips ~36.5% pure steady-state infrastructure heartbeat chaff (`KUBE_PROBE /healthz`, `ALB_HEALTH /ping`, `PROM_SCRAPE`, `CW_METRICS NOMINAL_IDLE`) in ~8 seconds while preserving **100% of operational & security causality** (~2.1M–2.4M high-signal tokens).
2. **Stage 2 — Single-Pass Full-Incident Attack DAG Reconstruction (`subq-savant-1.4` via `POST /v1/chat/completions`):**
   - Feeds the **entire 2.1M+ token packed 21-day incident dump + VPC Topology Diagram PNG** (`image_url` base64 PNG) in **one single request** with strict JSON Schema Structured Outputs (`strict: true`, `temperature: 1`).
   - Resolves the 7-hop transitive chain backward from `10.42.0.5` across SNAT, hidden `.chk/` S3 staging, widened IAM trust conditions, undocumented VPC peering `pcx-09f4e2` (spotted visually on the architecture diagram!), SSM decryption, and GitHub workflow poisoning all the way to Patient Zero (`m.chen@acmecorp.io`)—citing verbatim `[LOG-XXXXXX]` IDs.
   - Pins `prompt_cache_key` (`x-session-id`) so follow-up DFIR analyst questions and counterfactual queries hit Savant's **Prompt Cache** without re-prefilling millions of tokens.
3. **Stage 3 — 108-Question MITRE ATT&CK & Citation Grounding Matrix (`subq-snap-1.3` via `POST /v1/systemone`):**
   - Runs **108 structured questions in a single `/v1/systemone` call (~1.3 seconds, `output_tokens: 0`)**:
     - **36 Positive MITRE ATT&CK Technique Gates** (`noul` probabilities confirming true techniques)
     - **24 Negative-Control MITRE Decoy Gates** (`noul` probabilities rejecting absent techniques like Ransomware, Kerberoasting, RDP, and false-positive WAF/Qualys alerts—proving calibrated discrimination rather than rubber-stamping)
     - **36 Verbatim Log-ID & Topology Grounding Checks** (verifying zero hallucinated log IDs, timestamps, IPs, or ARNs)
     - **12 Executive Severity & Root-Cause `score` / `choice` Judgments**

---

## Live Empirical Benchmark (`SubQ Savant 1.4 + Snap 1.3` vs. `Hybrid Vector + BM25 RAG`)

| Metric | Hybrid BM25 + 128-D Vector RRF (Top-15 Chunks) | BreachReplay (`SubQ Snap 1.3` + `SubQ Savant 1.4`) |
| :--- | :--- | :--- |
| **Raw Multi-Source Telemetry** | 3,325,152 tokens (40,343 log events) | 3,325,152 tokens (40,343 log events + VPC PNG) |
| **Context Visible to Model** | ~28,500 tokens (15 $\times$ ~1.9K-token chunks) | **2,249,059 SubQ prompt tokens in ONE request** (-36.5% chaff via Snap in 8.12s) |
| **7-Hop Attack Chain Recall** | **28.6%** (2/7 isolated fragments; 5 hops missed) | **100.0% (7/7 causal hops linked end-to-end)** |
| **Patient Zero (`m.chen@acmecorp.io`)** | **MISSED** (Blocked behind SNAT `10.42.0.5`) | **FOUND** (`2026-11-20T02:14:09Z` `[LOG-000181]`, 4m05s post airport badge-out) |
| **Visual Topology Drift (`pcx-09f4e2`)** | **MISSED** (Text-only chunking blind to diagram) | **FOUND** (Correlated PNG peering route with `TCP/6443` VPC flow) |
| **Snap `/v1/systemone` Verification** | N/A | **108 / 108 checks verified in 1.19s (`1,188 ms`, `output_tokens = 0`)** |

---

## Quickstart (Runs Out-of-the-Box in 60 Seconds)

BreachReplay ships with **both** a pre-recorded **Verified Live SubQ API Trace** (`backend/data/golden_replay.json`, so judges and viewers can explore the 2.1M+ token reconstruction immediately without configuring keys) **and** full **Live SubQ API Execution** when `SUBQ_API_KEY` is provided.

### Prerequisites
- Python 3.11+ with [`uv`](https://docs.astral.sh/uv/)
- Node.js 18+ (only required if rebuilding the React Flow frontend; production assets build to `frontend/dist`)

### 1. Install & Build
```bash
# Install Python backend & ML retrieval baseline dependencies
uv sync

# Build the interactive React Flow SOC frontend
cd frontend
npm install
npm run build
cd ..
```

### 2. Configure `SUBQ_API_KEY` (Optional for Replay Mode · Required for Live Mode)
```bash
cp .env.example .env
# Edit .env and set SUBQ_API_KEY=your_key_from_console_subq_ai
# (You can also paste an API key directly inside the BreachReplay UI top bar!)
```

### 3. Launch BreachReplay
```bash
uv run python main.py
```
Open **http://127.0.0.1:8000** in your browser:
- Click **"Why RAG Fails Overlay"** in the header to highlight the exact 5 upstream hops missed by Hybrid Vector+BM25 RAG in crimson on the interactive React Flow DAG.
- Click **"Replay 21-Day Intrusion"** on the bottom timeline scrubber to step chronologically from Day 01 Patient Zero (`H0`) to Day 21 SNAT Exfiltration (`H6`) while inspecting verbatim `[LOG-XXXXXX]` citations.
- Open the **"Snap 108-Check"** tab to inspect all 108 calibrated `noul`/`choice`/`score` probabilities returned by `subq-snap-1.3` in ~1.3s.
- Open **"VPC & CoT"** to view the Enterprise Cloud & VPC Topology PNG alongside Savant's Chain-of-Thought forensic trace.
- Open **"Cached Q&A"** to run prompt-cached (`prompt_cache_key`) follow-up analyst queries and copy prioritized AWS CLI / `kubectl` containment commands.
- Click **"Upload Logs"** (or **"Test Sample Contractor Breach"**) to run live reconstruction on custom incident dumps.

### CLI Benchmark & Dataset Reproduction
```bash
# Generate the 3.5M-token raw / 2.2M-token packed 21-day APT dataset & VPC PNG
uv run python scripts/generate_dataset.py --raw-tokens 3500000 --packed-tokens 2200000 --write-files

# Run the live end-to-end SubQ Snap 1.3 + Savant 1.4 vs Hybrid RAG benchmark
uv run python -u scripts/run_benchmark.py --raw-tokens 3500000 --packed-tokens 2200000
```

---

## Repository Architecture

```text
BreachReplay/
├── backend/
│   ├── app.py                      # FastAPI server, SSE live stream, custom upload & static UI host
│   ├── config.py                   # Environment config & explicit versioned SubQ model IDs
│   ├── models.py                   # Pydantic schemas & strict JSON Schema for Savant Structured Outputs
│   ├── subq_client.py              # Async httpx client for /v1/systemone (Snap) & /v1/chat/completions (Savant)
│   ├── generator/
│   │   ├── apt_generator.py        # Deterministic 21-day multi-plane APT telemetry generator
│   │   └── diagram_generator.py    # Pillow Enterprise Cloud & VPC Topology PNG generator
│   ├── pipeline/
│   │   ├── snap_packer.py          # Stage 1: Parallel 14-window SubQ Snap 1.3 triage & chaff stripping
│   │   ├── savant_reconstructor.py # Stage 2: Single-pass 2.1M+ token Savant DAG + prompt-cached Q&A
│   │   ├── snap_verifier.py        # Stage 3: 108-question single-call Snap MITRE & grounding verifier
│   │   ├── rag_baseline.py         # Empirical Hybrid BM25Okapi + 128-D SVD Vector RRF baseline
│   │   └── orchestrator.py         # End-to-end pipeline coordinator & golden trace persistence
│   └── data/
│       ├── golden_replay.json      # Real captured 2.1M+ token SubQ Savant 1.4 + Snap 1.3 trace
│       ├── vpc_topology.png        # Generated Cloud & VPC Architecture Diagram
│       └── sample_custom_dump.log  # Sample custom contractor intrusion log for upload testing
├── frontend/                       # React 19 + TypeScript + Vite + Tailwind v4 + React Flow (@xyflow/react)
├── scripts/
│   ├── generate_dataset.py         # CLI dataset & diagram generator
│   └── run_benchmark.py            # CLI live benchmark runner
└── tests/
    └── test_breachreplay.py        # Automated unit tests for generator, strict schema, Snap & RAG baseline
```
