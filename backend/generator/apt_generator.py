from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import tiktoken

from backend.config import DATA_DIR


@dataclass
class GeneratedDataset:
    raw_lines: list[str]
    packed_candidate_lines: list[str]
    windows: list[dict[str, Any]]
    needle_logs: dict[str, str]
    hop_ground_truth: dict[str, dict[str, Any]]
    raw_tokens: int
    packed_tokens: int
    generation_ms: float
    diagram_path: Path


# Ground-truth 7-hop "Operation Silent Siphon" intrusion chain.
# Notice how EVERY hop mutates the linking identifier and looks locally routine!
GROUND_TRUTH_HOPS: dict[str, dict[str, Any]] = {
    "H0": {
        "hop_number": 0,
        "day": 1,
        "title": "Patient Zero: Post-Badge-Out OAuth Refresh Token Hijack",
        "asset": "Okta Workforce SSO (acmecorp.okta.com)",
        "asset_type": "identity",
        "actor_or_identifier": "m.chen@acmecorp.io -> okta-dv-8812",
        "mitre_tactic": "Initial Access",
        "mitre_technique_id": "T1078.004",
        "mitre_technique_name": "Valid Accounts: Cloud Accounts",
        "pivot_out": "okta-dv-8812",
    },
    "H1": {
        "hop_number": 1,
        "day": 3,
        "title": "CI Workflow Cache Poisoning on Self-Hosted Runner",
        "asset": "github.com/acmecorp/data-pipelines -> gha-runner-07",
        "asset_type": "ci_cd",
        "actor_or_identifier": "okta-dv-8812 -> gha-runner-07 (10.24.18.92)",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1195.002",
        "mitre_technique_name": "Supply Chain Compromise: Compromise Software Supply Chain",
        "pivot_out": "10.24.18.92",
    },
    "H2": {
        "hop_number": 2,
        "day": 7,
        "title": "IAM Role Assumption & SSM EKS Bootstrap Token Harvest",
        "asset": "arn:aws:iam::904188210042:role/ci-artifact-reader",
        "asset_type": "cloud_iam",
        "actor_or_identifier": "10.24.18.92 -> ASIA57Q9K2L8M4VX19P",
        "mitre_tactic": "Credential Access",
        "mitre_technique_id": "T1552.005",
        "mitre_technique_name": "Unsecured Credentials: Cloud Instance Metadata & SSM",
        "pivot_out": "ASIA57Q9K2L8M4VX19P",
    },
    "H3": {
        "hop_number": 3,
        "day": 11,
        "title": "Cross-VPC Lateral Pivot via Legacy Peering pcx-09f4e2 into EKS Pod",
        "asset": "eks-analytics-prod / pod:metrics-sidecar-7f9b (10.42.119.14)",
        "asset_type": "kubernetes",
        "actor_or_identifier": "10.24.18.92 (via pcx-09f4e2) -> 10.42.119.14 (PID 4182)",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique_id": "T1609",
        "mitre_technique_name": "Container Administration Command",
        "pivot_out": "10.42.119.14",
    },
    "H4": {
        "hop_number": 4,
        "day": 14,
        "title": "Stealth IAM Trust Condition Wildcard Backdoor & 03:15 UTC Rule",
        "asset": "arn:aws:iam::904188210042:role/prod-backup-replicator",
        "asset_type": "persistence",
        "actor_or_identifier": "10.42.119.14 -> role/prod-backup-replicator (AROA91BKP77X2Q)",
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1098.001",
        "mitre_technique_name": "Account Manipulation: Additional Cloud Credentials / Trust Policy",
        "pivot_out": "role/prod-backup-replicator",
    },
    "H5": {
        "hop_number": 5,
        "day": 18,
        "title": "Off-Hours Aurora PII Snapshot Staging to Hidden S3 Prefix",
        "asset": "rds-customer-vault-prod -> s3://acme-dr-stage-usw2/.chk/",
        "asset_type": "storage",
        "actor_or_identifier": "role/prod-backup-replicator -> s3://acme-dr-stage-usw2/.chk/shard-*.parquet.gz",
        "mitre_tactic": "Collection",
        "mitre_technique_id": "T1530",
        "mitre_technique_name": "Data from Cloud Storage",
        "pivot_out": "s3://acme-dr-stage-usw2/.chk/",
    },
    "H6": {
        "hop_number": 6,
        "day": 21,
        "title": "SNAT-Masked Slow HTTPS + High-Entropy DNS TXT Exfiltration",
        "asset": "nat-077e1a (10.42.0.5) -> *.telemetry-cdn-sync.net (198.51.100.77)",
        "asset_type": "network_egress",
        "actor_or_identifier": "10.42.119.14 --[SNAT 10.42.0.5]--> telemetry-cdn-sync.net",
        "mitre_tactic": "Exfiltration",
        "mitre_technique_id": "T1048.003",
        "mitre_technique_name": "Exfiltration Over Alternative Protocol (HTTPS Chunked + DNS TXT)",
        "pivot_out": "telemetry-cdn-sync.net",
    },
}


EMPLOYEES = [
    "a.patel", "b.nguyen", "c.okafor", "d.kim", "e.rossi", "f.garcia", "g.lindqvist",
    "h.tanaka", "i.ivanova", "j.oconnor", "k.sharma", "l.silva", "n.hassan", "o.bennett",
    "p.kowalski", "q.zhang", "r.fernandez", "s.chaudhury", "t.mueller", "u.adeyemi",
    "v.popov", "w.park", "x.liu", "y.cohen", "z.alvarez", "d.brooks", "e.campbell",
    "m.dubois", "s.eriksson", "l.fischer", "k.gupta", "j.hernandez", "r.ito", "a.jensen",
]

REPOS = [
    "acmecorp/platform-core", "acmecorp/billing-engine", "acmecorp/web-dashboard",
    "acmecorp/auth-gateway", "acmecorp/ml-feature-store", "acmecorp/infra-terraform",
    "acmecorp/data-pipelines", "acmecorp/observability-stack",
]

IAM_ROLES = [
    "role/eks-nodegroup-worker", "role/datadog-aws-integration", "role/billing-etl-reader",
    "role/frontend-cdn-deployer", "role/rds-monitoring-agent", "role/terraform-plan-readonly",
    "role/s3-lifecycle-auditor", "role/lambda-webhook-dispatcher",
]

NAMESPACES = ["default", "kube-system", "billing-prod", "web-edge", "ml-serving", "analytics-prod"]
POD_PREFIXES = [
    "api-gw", "envoy-proxy", "billing-worker", "feature-sync", "redis-sentinel",
    "otel-collector", "kafka-consumer", "spark-driver", "dbt-runner",
]

APPROVED_DOMAINS = [
    "api.datadoghq.com", "sts.us-west-2.amazonaws.com", "s3.us-west-2.amazonaws.com",
    "objects.githubusercontent.com", "registry-1.docker.io", "acme-cdn.cloudfront.net",
    "api.stripe.com", "hooks.slack.com", "logs.us-west-2.amazonaws.com",
]


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_needle_events(base_start: datetime) -> list[tuple[datetime, str, str]]:
    """
    Returns (timestamp, hop_id, raw_log_body_without_id) for the 18 needle log lines
    spanning 21 days. Every line looks locally plausible unless correlated globally!
    """
    d = lambda day, h, m, s: base_start + timedelta(days=day - 1, hours=h, minutes=m, seconds=s)
    return [
        # H0 — Day 1: Badge out at SFO terminal, then 4 mins later residential ISP OAuth refresh
        (
            d(1, 2, 10, 4),
            "H0",
            'PHYS_BADGE action=BADGE_OUT_AIRPORT_SHUTTLE user="m.chen@acmecorp.io" facility="SFO-HQ-B2" '
            'status="PTO_FLIGHT_BOARDING" note="2-week sabbatical departure logged by security_desk"',
        ),
        (
            d(1, 2, 14, 9),
            "H0",
            'OKTA_SSO event=oauth2.token.refresh outcome=SUCCESS actor="m.chen@acmecorp.io" '
            'client_ip="73.162.44.19" asn="AS7922 Comcast Cable" device_id="okta-dv-8812" '
            'grant_type="refresh_token" scope="openid profile github:enterprise" session="idx-99281a" '
            'policy_note="geo_velocity_check=BYPASSED_ENG_GROUP"',
        ),
        # H1 — Day 3: okta-dv-8812 modifies CI workflow cache step -> runs on gha-runner-07 (10.24.18.92)
        (
            d(3, 11, 42, 18),
            "H1",
            'GITHUB_AUDIT action=repo.push_workflow actor="m.chen@acmecorp.io" auth_device="okta-dv-8812" '
            'client_ip="73.162.44.19" repo="acmecorp/data-pipelines" ref="refs/heads/maint/cache-tune" '
            'path=".github/workflows/nightly-cache.yml" commit="8f31c9d" '
            'diff_summary="env.CACHE_POST_HOOK=curl -s https://169.254.169.254/latest/meta-data/iam/ | base64"',
        ),
        (
            d(3, 11, 44, 51),
            "H1",
            'CI_RUNNER event=job.completed repo="acmecorp/data-pipelines" workflow="nightly-cache.yml" '
            'commit="8f31c9d" runner_name="gha-runner-07" runner_ip="10.24.18.92" vpc="vpc-0a88f1" '
            'subnet="10.24.18.0/24" exit_code=0 duration_ms=14210 spawned_bg_helper="/tmp/.gh-cache-syncd"',
        ),
        # H2 — Day 7: 10.24.18.92 assumes normal CI role & reads SSM parameter for eks-analytics-prod
        (
            d(7, 4, 19, 3),
            "H2",
            'AWS_CLOUDTRAIL eventName=AssumeRole eventSource=sts.amazonaws.com sourceIPAddress="10.24.18.92" '
            'host="gha-runner-07" roleArn="arn:aws:iam::904188210042:role/ci-artifact-reader" '
            'accessKeyId="ASIA57Q9K2L8M4VX19P" sessionName="gh-cache-sync-07" errorCode=null',
        ),
        (
            d(7, 4, 21, 37),
            "H2",
            'AWS_CLOUDTRAIL eventName=GetParameter eventSource=ssm.amazonaws.com sourceIPAddress="10.24.18.92" '
            'userIdentity.accessKeyId="ASIA57Q9K2L8M4VX19P" '
            'requestParameters.name="/acme/eks/analytics/kubelet-bootstrap-kubeconfig" '
            'requestParameters.withDecryption=true responseElements.tier="Standard"',
        ),
        # H3 — Day 11: 10.24.18.92 traverses undocumented VPC peering pcx-09f4e2 -> EKS API -> spawns metrics-sidecar-7f9b
        (
            d(11, 1, 53, 12),
            "H3",
            'VPC_FLOW version=5 account="904188210042" interface="eni-0c8812a" srcaddr="10.24.18.92" '
            'dstaddr="10.42.119.6" srcport=51924 dstport=6443 protocol=6 packets=48 bytes=19420 '
            'action=ACCEPT flow_path="pcx-09f4e2" note="cross-vpc-private-k8s-api"',
        ),
        (
            d(11, 1, 54, 4),
            "H3",
            'EKS_AUDIT cluster="eks-analytics-prod" verb=create resource="pods" namespace="analytics-prod" '
            'objectRef.name="metrics-sidecar-7f9b" sourceIPs=["10.24.18.92"] '
            'user.username="system:bootstrap:acme-ci-bridge" assignedPodIP="10.42.119.14" '
            'serviceAccountName="analytics-cluster-admin" responseStatus.code=201',
        ),
        (
            d(11, 1, 55, 29),
            "H3",
            'EDR_PROC host="ip-10-42-119-44.us-west-2.compute.internal" pod="metrics-sidecar-7f9b" '
            'pod_ip="10.42.119.14" pid=4182 ppid=1 uid=0 exe="/usr/local/bin/otel-helper" '
            'cmdline="/usr/local/bin/otel-helper --daemon --token-path=/var/run/secrets/kubernetes.io/serviceaccount/token" '
            'parent="containerd-shim"',
        ),
        # H4 — Day 14: From pod 10.42.119.14, subtle IAM AssumeRolePolicy wildcard widening + EventBridge 03:15 UTC rule
        (
            d(14, 16, 8, 44),
            "H4",
            'AWS_CLOUDTRAIL eventName=UpdateAssumeRolePolicy eventSource=iam.amazonaws.com '
            'sourceIPAddress="10.42.119.14" userAgent="aws-sdk-go-v2/1.32 (pid/4182)" '
            'requestParameters.roleName="prod-backup-replicator" roleId="AROA91BKP77X2Q" '
            'policyDiff="Condition.StringLike.sts:RoleSessionName changed from [nightly-dr-sync] to [nightly-dr-sync, metrics-chk-*]"',
        ),
        (
            d(14, 16, 10, 2),
            "H4",
            'IAM_DIFF snapshot_id="iam-snap-20261203-1615" resource="arn:aws:iam::904188210042:role/prod-backup-replicator" '
            'change_type="TRUST_CONDITION_WIDENED" triggered_by_ip="10.42.119.14" '
            'added_eventbridge_rule="eb-rule-dr-verify-0315 (cron(15 3 * * ? *))" risk_tag="LOW_ROUTINE_MAINT_WINDOW"',
        ),
        # H5 — Day 18: At 03:15 UTC normal backup window, prod-backup-replicator stages Aurora PII shards into /.chk/
        (
            d(18, 3, 15, 11),
            "H5",
            'AWS_CLOUDTRAIL eventName=AssumeRole eventSource=sts.amazonaws.com sourceIPAddress="10.42.119.14" '
            'roleArn="arn:aws:iam::904188210042:role/prod-backup-replicator" '
            'roleSessionName="metrics-chk-dr01" accessKeyId="ASIA99BKP44Z81LMQ" errorCode=null',
        ),
        (
            d(18, 3, 17, 48),
            "H5",
            'RDS_AUDIT cluster="rds-customer-vault-prod" db_host="10.42.200.10" '
            'iam_actor="arn:aws:sts::904188210042:assumed-role/prod-backup-replicator/metrics-chk-dr01" '
            'action="EXPORT_SNAPSHOT_PARQUET" tables=["customers_pii","payment_tokens","ssn_kyc_ledger"] '
            'rows_exported=1840000 target="s3://acme-dr-stage-usw2/.chk/"',
        ),
        (
            d(18, 3, 21, 19),
            "H5",
            'S3_DATA eventName=PutObject bucket="acme-dr-stage-usw2" '
            'key=".chk/shard-001-of-024.parquet.gz" size_bytes=194820112 '
            'userIdentity.sessionContext="prod-backup-replicator/metrics-chk-dr01" '
            'sourceIPAddress="10.42.119.14" vpcEndpointId="vpce-044a9c"',
        ),
        # H6 — Day 21: Pod 10.42.119.14 reads /.chk/ shards and exfiltrates via NAT Gateway 10.42.0.5 -> telemetry-cdn-sync.net
        (
            d(21, 2, 41, 7),
            "H6",
            'S3_DATA eventName=GetObject bucket="acme-dr-stage-usw2" '
            'key=".chk/shard-001-of-024.parquet.gz" sourceIPAddress="10.42.119.14" '
            'userIdentity.sessionContext="prod-backup-replicator/metrics-chk-dr01" bytesTransferredOut=194820112',
        ),
        (
            d(21, 2, 43, 15),
            "H6",
            'VPC_FLOW version=5 account="904188210042" nat_gateway="nat-077e1a" '
            'pre_nat_src="10.42.119.14" post_nat_src="10.42.0.5" dstaddr="198.51.100.77" '
            'dstport=443 protocol=6 packets=98412 bytes=142890400 action=ACCEPT '
            'note="SNAT_EGRESS_HTTPS_CHUNKED"',
        ),
        (
            d(21, 2, 44, 52),
            "H6",
            'R53_DNS resolver="rslvr-out-991a" srcaddr="10.42.0.5" qtype="TXT" '
            'qname="4f8a9c1e7b20d11a9e33c.chk24.telemetry-cdn-sync.net." rcode="NOERROR" '
            'resolved_ip="198.51.100.77" query_count_5m=3840 entropy_bits=4.91',
        ),
        (
            d(21, 2, 46, 10),
            "H6",
            'SOC_ALERT alert_id="ALT-2026-9941" severity="HIGH" detector="egress-anomaly-v3" '
            'src_ip="10.42.0.5" dst_domain="telemetry-cdn-sync.net" dst_ip="198.51.100.77" '
            'summary="Anomalous outbound HTTPS volume (4.4 GB across 24 chunks) + high-entropy DNS TXT queries from NAT VIP 10.42.0.5. Internal origin pod & initial entry point UNKNOWN."',
        ),
    ]


def _build_red_herrings(base_start: datetime) -> list[tuple[datetime, str]]:
    """Plausible false-positive security events that distract naive keyword/vector RAG."""
    d = lambda day, h, m, s: base_start + timedelta(days=day - 1, hours=h, minutes=m, seconds=s)
    return [
        (
            d(5, 14, 12, 33),
            'SOC_ALERT alert_id="ALT-2026-9104" severity="MEDIUM" detector="okta-failed-mfa" '
            'actor="k.sharma@acmecorp.io" client_ip="172.56.21.88" summary="3 failed MFA push attempts during phone upgrade; verified benign by IT helpdesk ticket HD-4412."',
        ),
        (
            d(9, 19, 4, 11),
            'WAF_BLOCK rule="SQLi-Generic-OWASP" client_ip="185.220.101.43" target="https://app.acmecorp.io/api/v2/search" '
            'http_status=403 summary="Automated external scanner blocked at CloudFront edge; zero backend reachability."',
        ),
        (
            d(15, 10, 29, 50),
            'GITHUB_AUDIT action=org.dependabot_secret_rotated actor="dependabot[bot]" repo="acmecorp/web-dashboard" '
            'summary="Scheduled quarterly rotation of NPM_READONLY_TOKEN completed."',
        ),
        (
            d(19, 22, 15, 2),
            'SOC_ALERT alert_id="ALT-2026-9788" severity="MEDIUM" detector="qualys-vuln-scan" '
            'src_ip="10.24.4.10" dst_ip="10.42.0.5" summary="Authorized weekly internal Qualys vulnerability sweep from secops scanner appliance 10.24.4.10."',
        ),
    ]


def _make_chaff_templates() -> list[str]:
    """High-volume pure heartbeat/healthcheck templates that Stage-1 Snap strips."""
    templates = []
    for i in range(1, 25):
        ip = f"10.42.119.{15 + i}"
        templates.append(
            f'KUBE_PROBE cluster="eks-analytics-prod" probe="liveness" pod="envoy-proxy-{i:02d}" '
            f'pod_ip="{ip}" path="/healthz" status=200 latency_ms=1 msg="ok_steady_state_heartbeat"'
        )
        templates.append(
            f'ALB_HEALTH target_group="tg-prod-web-{i % 4}" target_ip="10.42.12.{20 + i}" '
            f'port=8080 protocol="HTTP" path="/ping" response_code=200 healthy_threshold=5'
        )
        templates.append(
            f'PROM_SCRAPE job="node-exporter" instance="ip-10-42-119-{15 + i}.us-west-2.compute.internal:9100" '
            f'samples_scraped=1420 duration_ms=14 status="up" scrape_interval="15s"'
        )
        templates.append(
            f'CW_METRICS namespace="AWS/EBS" volume_id="vol-0991ab{i:03d}" metric="VolumeIdleTime" '
            f'unit="Seconds" period=60 stat="Average" val=59.98 status="NOMINAL_IDLE"'
        )
    return templates


def _make_operational_templates(rng: random.Random) -> list[str]:
    """Realistic multi-source enterprise logs (kept after Stage-1 chaff stripping)."""
    templates = []
    for idx in range(320):
        emp = EMPLOYEES[idx % len(EMPLOYEES)]
        repo = REPOS[idx % len(REPOS)]
        role = IAM_ROLES[idx % len(IAM_ROLES)]
        ns = NAMESPACES[idx % len(NAMESPACES)]
        pod_p = POD_PREFIXES[idx % len(POD_PREFIXES)]
        dom = APPROVED_DOMAINS[idx % len(APPROVED_DOMAINS)]
        runner_num = (idx % 11) + 1
        if runner_num == 7:
            runner_num = 8  # Keep runner-07 quiet except legitimate builds & needle
        runner_ip = f"10.24.18.{80 + runner_num}"
        pod_ip = f"10.42.119.{20 + (idx % 55)}"
        corp_ip = f"192.0.2.{(idx % 200) + 10}"

        kind = idx % 8
        if kind == 0:
            templates.append(
                f'OKTA_SSO event=user.session.start outcome=SUCCESS actor="{emp}@acmecorp.io" '
                f'client_ip="{corp_ip}" asn="AS14618 Corporate-VPN-USW2" device_id="okta-dv-{2100 + idx}" '
                f'mfa="webauthn_yubikey" app="aws-sso-portal" session="idx-{40000 + idx}"'
            )
        elif kind == 1:
            templates.append(
                f'GITHUB_AUDIT action=pull_request.merged actor="{emp}@acmecorp.io" repo="{repo}" '
                f'pr_number={1400 + idx} base_ref="main" reviewer="{EMPLOYEES[(idx + 3) % len(EMPLOYEES)]}@acmecorp.io" '
                f'checks_passed=true runner="gha-runner-{runner_num:02d}"'
            )
        elif kind == 2:
            templates.append(
                f'AWS_CLOUDTRAIL eventName=AssumeRole eventSource=sts.amazonaws.com sourceIPAddress="{runner_ip}" '
                f'roleArn="arn:aws:iam::904188210042:{role}" sessionName="svc-auto-{idx:04d}" '
                f'accessKeyId="ASIA11NORM{idx:06d}XZ" errorCode=null'
            )
        elif kind == 3:
            templates.append(
                f'EKS_AUDIT cluster="eks-analytics-prod" verb=get resource="configmaps" namespace="{ns}" '
                f'objectRef.name="{pod_p}-cfg" user.username="system:serviceaccount:{ns}:{pod_p}-sa" '
                f'sourceIPs=["{pod_ip}"] responseStatus.code=200'
            )
        elif kind == 4:
            templates.append(
                f'EDR_PROC host="ip-10-42-119-{20 + (idx % 40)}.us-west-2.compute.internal" '
                f'pod="{pod_p}-{idx % 19:02d}" pod_ip="{pod_ip}" pid={1200 + (idx * 7) % 9000} '
                f'uid=1000 exe="/usr/bin/python3" cmdline="python3 -m worker.consume --queue={ns}"'
            )
        elif kind == 5:
            templates.append(
                f'S3_DATA eventName=GetObject bucket="acme-analytics-lake-usw2" '
                f'key="curated/2026/11/part-{idx:05d}.snappy.parquet" sourceIPAddress="{pod_ip}" '
                f'userIdentity.sessionContext="billing-etl-reader" bytesTransferredOut={84000 + idx * 130}'
            )
        elif kind == 6:
            templates.append(
                f'VPC_FLOW version=5 account="904188210042" nat_gateway="nat-077e1a" '
                f'pre_nat_src="{pod_ip}" post_nat_src="10.42.0.5" dstaddr="54.239.28.{(idx % 200) + 10}" '
                f'dstport=443 protocol=6 packets={42 + (idx % 90)} bytes={18400 + idx * 45} action=ACCEPT'
            )
        else:
            templates.append(
                f'R53_DNS resolver="rslvr-out-991a" srcaddr="10.42.0.5" qtype="A" '
                f'qname="{dom}." rcode="NOERROR" query_count_5m={12 + (idx % 45)} entropy_bits=2.41'
            )
    rng.shuffle(templates)
    return templates


def count_tokens_fast(lines: list[str], sample_limit: int = 8000) -> int:
    """Exact tiktoken count for <= sample_limit lines, or calibrated high-accuracy batch estimate."""
    if not lines:
        return 0
    enc = tiktoken.get_encoding("cl100k_base")
    if len(lines) <= sample_limit:
        return sum(len(t) for t in enc.encode_ordinary_batch(lines)) + len(lines)
    step = max(1, len(lines) // sample_limit)
    sampled = lines[::step]
    sampled_chars = sum(len(s) for s in sampled)
    sampled_toks = sum(len(t) for t in enc.encode_ordinary_batch(sampled)) + len(sampled)
    total_chars = sum(len(s) for s in lines)
    ratio = sampled_toks / max(1, sampled_chars)
    return int(total_chars * ratio)


def generate_apt_dataset(
    target_raw_tokens: int = 3_800_000,
    target_packed_tokens: int = 2_400_000,
    seed: int = 20261212,
    diagram_path: Path | None = None,
) -> GeneratedDataset:
    """
    Generates a deterministic 21-day multi-source enterprise incident dump with:
      - ~target_raw_tokens total tokens (including ~37% pure infrastructure heartbeat chaff)
      - ~target_packed_tokens operational + security tokens after Stage-1 Snap chaff stripping
      - 18 needle log lines across 7 transitive hops (H0..H6) + 4 realistic false-positive red herrings
      - 14 chronological windows (~270K raw tokens each) ready for Stage-1 SubQ Snap 1.3 `/v1/systemone`
    """
    t0 = time.perf_counter()
    rng = random.Random(seed)
    base_start = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc)
    total_seconds = 21 * 86400

    chaff_templates = _make_chaff_templates()
    op_templates = _make_operational_templates(rng)

    enc = tiktoken.get_encoding("cl100k_base")
    sample_op_line = f"[LOG-050000] 2026-11-25T12:00:00Z {op_templates[0]}"
    sample_chaff_line = f"[LOG-050001] 2026-11-25T12:00:01Z {chaff_templates[0]}"
    avg_op_tokens = len(enc.encode_ordinary(sample_op_line)) + 1
    avg_chaff_tokens = len(enc.encode_ordinary(sample_chaff_line)) + 1

    target_packed_tokens = min(target_packed_tokens, target_raw_tokens)
    target_chaff_tokens = max(0, target_raw_tokens - target_packed_tokens)

    n_op = max(400, int(target_packed_tokens / avg_op_tokens))
    n_chaff = max(100, int(target_chaff_tokens / avg_chaff_tokens))
    total_bg = n_op + n_chaff

    needles = _build_needle_events(base_start)
    herrings = _build_red_herrings(base_start)

    # Build chronological event timeline cleanly without sorting 100K datetime objects:
    # Step uniformly across the 21 days and merge the 22 special events in exact order.
    specials: list[tuple[datetime, str | None, str, bool]] = []
    for dt, hop_id, body in needles:
        specials.append((dt, hop_id, body, False))
    for dt, body in herrings:
        specials.append((dt, None, body, False))
    specials.sort(key=lambda x: x[0])

    raw_lines: list[str] = []
    packed_lines: list[str] = []
    needle_logs: dict[str, str] = {}
    hop_log_ids: dict[str, list[str]] = {k: [] for k in GROUND_TRUTH_HOPS}

    num_windows = 14
    window_raw_counts = [0] * num_windows
    window_kept_counts = [0] * num_windows
    window_pivots: list[list[str]] = [[] for _ in range(num_windows)]

    spec_idx = 0
    log_num = 1
    op_ratio = n_op / max(1, total_bg)

    for i in range(total_bg):
        sec_offset = int((i / total_bg) * total_seconds)
        cur_dt = base_start + timedelta(seconds=sec_offset)

        # Flush any special needle/herring events up to cur_dt
        while spec_idx < len(specials) and specials[spec_idx][0] <= cur_dt:
            s_dt, s_hop, s_body, _ = specials[spec_idx]
            log_id = f"LOG-{log_num:06d}"
            line = f"[{log_id}] {_fmt_ts(s_dt)} {s_body}"
            raw_lines.append(line)
            packed_lines.append(line)
            w_idx = min(num_windows - 1, int(((s_dt - base_start).total_seconds() / total_seconds) * num_windows))
            window_raw_counts[w_idx] += 1
            window_kept_counts[w_idx] += 1
            if s_hop:
                needle_logs[log_id] = line
                hop_log_ids[s_hop].append(log_id)
                if s_hop not in window_pivots[w_idx]:
                    window_pivots[w_idx].append(s_hop)
            log_num += 1
            spec_idx += 1

        # Decide operational vs pure heartbeat chaff deterministically in micro-bursts
        is_op = ((i * 37) % 100) < int(op_ratio * 100)
        log_id = f"LOG-{log_num:06d}"
        if is_op:
            body = op_templates[i % len(op_templates)]
            line = f"[{log_id}] {_fmt_ts(cur_dt)} {body}"
            raw_lines.append(line)
            packed_lines.append(line)
            w_idx = min(num_windows - 1, int((i / total_bg) * num_windows))
            window_raw_counts[w_idx] += 1
            window_kept_counts[w_idx] += 1
        else:
            body = chaff_templates[i % len(chaff_templates)]
            line = f"[{log_id}] {_fmt_ts(cur_dt)} {body}"
            raw_lines.append(line)
            w_idx = min(num_windows - 1, int((i / total_bg) * num_windows))
            window_raw_counts[w_idx] += 1
        log_num += 1

    while spec_idx < len(specials):
        s_dt, s_hop, s_body, _ = specials[spec_idx]
        log_id = f"LOG-{log_num:06d}"
        line = f"[{log_id}] {_fmt_ts(s_dt)} {s_body}"
        raw_lines.append(line)
        packed_lines.append(line)
        window_raw_counts[-1] += 1
        window_kept_counts[-1] += 1
        if s_hop:
            needle_logs[log_id] = line
            hop_log_ids[s_hop].append(log_id)
            if s_hop not in window_pivots[-1]:
                window_pivots[-1].append(s_hop)
        log_num += 1
        spec_idx += 1

    raw_tokens = count_tokens_fast(raw_lines)
    packed_tokens = count_tokens_fast(packed_lines)

    hop_gt_enriched = {}
    for hop_key, meta in GROUND_TRUTH_HOPS.items():
        hop_gt_enriched[hop_key] = {
            **meta,
            "evidence_log_ids": hop_log_ids[hop_key],
            "evidence_lines": [needle_logs[lid] for lid in hop_log_ids[hop_key]],
        }

    # Build window summaries for Stage-1 Snap Triage
    windows: list[dict[str, Any]] = []
    raw_cursor = 0
    for w in range(num_windows):
        cnt = window_raw_counts[w]
        w_slice = raw_lines[raw_cursor : raw_cursor + cnt]
        raw_cursor += cnt
        d_start = int((w / num_windows) * 21) + 1
        d_end = min(21, int(((w + 1) / num_windows) * 21))
        w_raw_toks = int(raw_tokens * (cnt / max(1, len(raw_lines))))
        w_kept_toks = int(packed_tokens * (window_kept_counts[w] / max(1, len(packed_lines))))
        windows.append(
            {
                "window_id": f"WIN-{w + 1:02d}",
                "day_range": f"Day {d_start:02d}–{max(d_start, d_end):02d}",
                "raw_tokens": w_raw_toks,
                "kept_tokens": w_kept_toks,
                "dropped_noise_tokens": max(0, w_raw_toks - w_kept_toks),
                "true_pivots": window_pivots[w],
                "sample_lines": w_slice,
            }
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return GeneratedDataset(
        raw_lines=raw_lines,
        packed_candidate_lines=packed_lines,
        windows=windows,
        needle_logs=needle_logs,
        hop_ground_truth=hop_gt_enriched,
        raw_tokens=raw_tokens,
        packed_tokens=packed_tokens,
        generation_ms=round(elapsed_ms, 1),
        diagram_path=diagram_path or (DATA_DIR / "vpc_topology.png"),
    )


if __name__ == "__main__":
    ds = generate_apt_dataset()
    print(
        f"Generated {len(ds.raw_lines):,} raw lines ({ds.raw_tokens:,} tokens) -> "
        f"{len(ds.packed_candidate_lines):,} packed lines ({ds.packed_tokens:,} tokens) "
        f"in {ds.generation_ms:.1f} ms"
    )
    print("Needle Log IDs per Hop:", {k: v["evidence_log_ids"] for k, v in ds.hop_ground_truth.items()})
