from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.models import AttackReconstruction, SnapVerificationCheck
from backend.subq_client import SubQClient


# 60 MITRE ATT&CK checks: 36 true techniques/sub-behaviors present in Operation Silent Siphon
# + 24 negative-control techniques NOT present (proving calibrated probability discrimination, not rubber-stamping!)
MITRE_CHECKS_SPEC: list[tuple[str, str, str, bool]] = [
    # (key, label, question, expected_positive)
    ("m01_t1078_004", "T1078.004 Valid Cloud Accounts", "Did the intrusion begin via abuse of a valid corporate cloud/SSO user account (m.chen@acmecorp.io)?", True),
    ("m02_t1528", "T1528 Steal Application Access Token", "Was an OAuth2 refresh token used to mint a session without interactive WebAuthn MFA?", True),
    ("m03_geovelocity", "T1078 Geo-Velocity Policy Gap", "Did the initial OAuth refresh occur minutes after physical airport shuttle badge-out while geo-velocity checks were bypassed?", True),
    ("m04_t1195_002", "T1195.002 Software Supply Chain / CI", "Was a GitHub Actions workflow file (.github/workflows/nightly-cache.yml) modified to execute attacker code?", True),
    ("m05_t1059_004", "T1059.004 Unix Shell in CI Hook", "Did the poisoned CI workflow invoke curl/base64 shell commands via an environment hook?", True),
    ("m06_runner_foothold", "T1071 Self-Hosted Runner Foothold", "Did the modified workflow execute on self-hosted EC2 runner gha-runner-07 (10.24.18.92)?", True),
    ("m07_bg_daemon", "T1543 Background Daemon Spawn", "Did the CI job spawn a hidden background helper process (/tmp/.gh-cache-syncd) on the runner?", True),
    ("m08_t1552_005", "T1552.005 Cloud Instance Metadata", "Did the workflow payload query AWS EC2 IMDS (169.254.169.254) for IAM credentials?", True),
    ("m09_t1550_001", "T1550.001 AssumeRole Temporary STS", "Did host 10.24.18.92 assume role/ci-artifact-reader via AWS STS AssumeRole?", True),
    ("m10_t1555_ssm", "T1552.001 AWS SSM Parameter Decryption", "Were decrypted EKS bootstrap credentials retrieved via ssm:GetParameter withDecryption=true?", True),
    ("m11_peering_pivot", "T1599 Network Boundary Bridge (pcx-09f4e2)", "Did lateral movement traverse legacy VPC peering pcx-09f4e2 from 10.24.18.0/24 to 10.42.119.0/24?", True),
    ("m12_k8s_api_6443", "T1210 Private K8s API Reachability", "Did VPC Flow logs record TCP/6443 packets from 10.24.18.92 to the private EKS endpoint 10.42.119.6?", True),
    ("m13_t1610", "T1610 Deploy Container / Pod", "Was a rogue pod (metrics-sidecar-7f9b) created inside the analytics-prod namespace?", True),
    ("m14_t1078_k8s_bootstrap", "T1078.004 K8s Bootstrap Identity", "Was the pod created using bootstrap identity system:bootstrap:acme-ci-bridge?", True),
    ("m15_priv_sa", "T1068 Privileged K8s ServiceAccount", "Was metrics-sidecar-7f9b bound to high-privilege serviceAccount analytics-cluster-admin?", True),
    ("m16_t1609", "T1609 Container Binary Execution", "Did EDR observe /usr/local/bin/otel-helper running as UID 0 (PID 4182) inside metrics-sidecar-7f9b?", True),
    ("m17_t1552_007", "T1552.007 Container SA Token Access", "Did the container daemon read /var/run/secrets/kubernetes.io/serviceaccount/token?", True),
    ("m18_t1098_001", "T1098.001 IAM AssumeRolePolicy Manipulation", "Was iam:UpdateAssumeRolePolicy called from pod IP 10.42.119.14 to modify role/prod-backup-replicator?", True),
    ("m19_wildcard_trust", "T1098 Trust Condition Wildcard Backdoor", "Did the IAM policy modification widen sts:RoleSessionName StringLike to allow 'metrics-chk-*'?", True),
    ("m20_t1053_eventbridge", "T1053 Scheduled Cloud Task (EventBridge)", "Was a scheduled EventBridge rule (cron 03:15 UTC) added alongside the backup role drift?", True),
    ("m21_t1036_masquerade", "T1036 Masquerading as Telemetry/Backup", "Did the attacker name pods, binaries, and session names (metrics-sidecar, otel-helper, metrics-chk-dr01) to blend into observability/DR?", True),
    ("m22_offhours_window", "T1564 Off-Hours Backup Window Blending", "Was the PII staging executed during the normal 03:15 UTC nightly backup window to evade anomaly thresholds?", True),
    ("m23_t1005_rds", "T1213/T1005 RDS Aurora PII Collection", "Were sensitive tables (customers_pii, payment_tokens, ssn_kyc_ledger) exported from rds-customer-vault-prod?", True),
    ("m24_t1530_s3", "T1530 Cloud Storage Staging", "Were sharded Parquet/Gzip files staged into S3 bucket s3://acme-dr-stage-usw2?", True),
    ("m25_t1564_001_dotdir", "T1564.001 Hidden Prefix (.chk/) DLP Evasion", "Were staged objects written under hidden prefix .chk/shard-*.parquet.gz that bypassed DLP indexing?", True),
    ("m26_vpce_internal", "T1090 Internal VPC Endpoint Staging", "Did S3 PutObject/GetObject staging traverse internal VPC endpoint vpce-044a9c?", True),
    ("m27_t1030_chunked", "T1030 Data Transfer Size Limits (24 Shards)", "Was exfiltrated data split across sharded archives (~194 MB per shard) rather than a single monolithic dump?", True),
    ("m28_t1048_003", "T1048.003 Exfiltration Over HTTPS/443", "Was staged data exfiltrated outbound over TCP/443 to external IP 198.51.100.77?", True),
    ("m29_t1071_004_dns", "T1071.004 DNS TXT High-Entropy Channel", "Were high-entropy (4.91 bits) DNS TXT queries sent to *.telemetry-cdn-sync.net?", True),
    ("m30_t1090_snat", "T1090.002 NAT Gateway Source Attribution Masking", "Did NAT Gateway nat-077e1a translate pod IP 10.42.119.14 to VIP 10.42.0.5 on external egress?", True),
    ("m31_multi_cloud_plane", "Cross-Plane SaaS -> CI -> IAM -> K8s -> Storage", "Did the intrusion span at least 5 distinct telemetry planes (Okta, GitHub/CI, AWS IAM/SSM, EKS/EDR, RDS/S3/VPC)?", True),
    ("m32_zero_malware_drop", "Living-off-the-Cloud Native APIs", "Did the attacker rely primarily on native cloud/K8s APIs (STS, SSM, EKS, IAM, S3) rather than commodity Windows malware?", True),
    ("m33_benign_mfa_filtered", "False-Positive Discrimination: Day 5 MFA", "Did Savant correctly exclude k.sharma@acmecorp.io's Day 5 helpdesk-verified MFA failure from the attack chain?", True),
    ("m34_benign_waf_filtered", "False-Positive Discrimination: Day 9 SQLi", "Did Savant correctly exclude the blocked Day 9 external SQLi WAF scan (185.220.101.43) from the breach chain?", True),
    ("m35_benign_qualys_filtered", "False-Positive Discrimination: Day 19 Qualys", "Did Savant correctly exclude the authorized Day 19 internal Qualys scan (10.24.4.10) from the breach chain?", True),
    ("m36_benign_dependabot", "False-Positive Discrimination: Dependabot", "Did Savant correctly exclude the Day 15 scheduled Dependabot NPM token rotation from the breach chain?", True),
    # 24 Negative Controls (techniques NOT present -> Snap should return noul < 0.5!)
    ("m37_neg_ransomware", "NEG-CTRL: T1486 Data Encrypted for Impact", "Did the attacker deploy ransomware or encrypt production Aurora/S3 tables to demand payment?", False),
    ("m38_neg_kerberoast", "NEG-CTRL: T1558.003 Active Directory Kerberoasting", "Was Windows Active Directory Kerberoasting (SPN ticket cracking) used in this intrusion?", False),
    ("m39_neg_rdp", "NEG-CTRL: T1021.001 Windows RDP Lateral Movement", "Did the attacker pivot across hosts using Windows Remote Desktop Protocol (TCP/3389)?", False),
    ("m40_neg_phish_macro", "NEG-CTRL: T1566.001 Word Macro Attachment", "Was initial access achieved via a malicious Microsoft Word VBA macro email attachment?", False),
    ("m41_neg_cryptominer", "NEG-CTRL: T1496 XMRig Cryptomining", "Did the rogue EKS pod run cryptocurrency mining pools or GPU hijackers?", False),
    ("m42_neg_wiper", "NEG-CTRL: T1485 Data Destruction / Drop Table", "Did the attacker DROP or DELETE production customer tables in rds-customer-vault-prod?", False),
    ("m43_neg_kernel_module", "NEG-CTRL: T1547.006 Linux Kernel LKM Rootkit", "Was an unsigned Linux kernel module (.ko) loaded via insmod/modprobe on EKS worker nodes?", False),
    ("m44_neg_bgp_hijack", "NEG-CTRL: T1557 BGP Route Hijacking", "Was public internet BGP prefix hijacking used to intercept traffic?", False),
    ("m45_neg_usb_drop", "NEG-CTRL: T1091 Removable Media USB Infection", "Did patient zero originate from a physical USB flash drive plugged into an office workstation?", False),
    ("m46_neg_sqli_breach", "NEG-CTRL: T1190 Public Web App SQLi Compromise", "Did the external SQLi scanner 185.220.101.43 achieve code execution or database extraction?", False),
    ("m47_neg_dns_poison", "NEG-CTRL: T1584 Internal Route53 Zone Defacement", "Did the attacker deface acmecorp.io's public marketing homepage DNS A-records?", False),
    ("m48_neg_iam_root_key", "NEG-CTRL: AWS Account Root User Access Key", "Did the attacker mint an access key for the AWS Account Root user?", False),
    ("m49_neg_cloudtrail_stop", "NEG-CTRL: T1562.008 CloudTrail StopLogging", "Did the attacker call cloudtrail:StopLogging or DeleteTrail to blind account logging?", False),
    ("m50_neg_smb_psexec", "NEG-CTRL: T1021.002 SMB / PsExec Lateral Hop", "Was Windows SMB / PsExec used to move between EC2 instances?", False),
    ("m51_neg_ftp_exfil", "NEG-CTRL: Unencrypted Port 21 FTP Exfiltration", "Was data exfiltrated over legacy cleartext FTP (TCP/21)?", False),
    ("m52_neg_tor_exit", "NEG-CTRL: T1090.003 Tor Onion C2 Exfiltration", "Did final exfiltration target a .onion hidden service over Tor?", False),
    ("m53_neg_slack_bot_exfil", "NEG-CTRL: T1567 Slack Webhook PII Upload", "Were the 1.84M customer PII rows uploaded into a public Slack channel?", False),
    ("m54_neg_ddos", "NEG-CTRL: T1498 Volumetric UDP DDoS", "Did the compromised EKS cluster launch a volumetric outbound UDP reflection DDoS attack?", False),
    ("m55_neg_ssh_bruteforce", "NEG-CTRL: T1110 External Port-22 SSH Brute Force", "Was initial access gained by brute-forcing TCP/22 SSH passwords from the internet?", False),
    ("m56_neg_container_escape_host", "NEG-CTRL: T1611 Docker Socket Host Wipe", "Did the pod mount /var/run/docker.sock to reformat the host root filesystem?", False),
    ("m57_neg_s3_public_acl", "NEG-CTRL: S3 PutBucketAcl Public-Read Exposure", "Did the attacker change s3://acme-dr-stage-usw2 bucket ACL to public-read for anonymous download?", False),
    ("m58_neg_cognito", "NEG-CTRL: AWS Cognito UserPool Backdoor", "Was an AWS Cognito consumer user pool modified during the attack?", False),
    ("m59_neg_firmware", "NEG-CTRL: T1542 BIOS/UEFI Firmware Implant", "Was bare-metal UEFI/BIOS firmware reflashed during the intrusion?", False),
    ("m60_neg_insider_ksharma", "NEG-CTRL: k.sharma Attribution Error", "Was k.sharma@acmecorp.io identified as the malicious patient zero actor?", False),
]


# 36 Citation Grounding, Verbatim Entity & Architecture Checks
GROUNDING_CHECKS_SPEC: list[tuple[str, str, str, bool]] = [
    ("g01_pzero_actor", "Patient Zero Actor Grounded", "Does the reconstruction identify m.chen@acmecorp.io as Patient Zero, matching the raw PHYS_BADGE and OKTA_SSO logs?", True),
    ("g02_pzero_ip", "Patient Zero Entry IP Grounded", "Does the reconstruction cite residential entry IP 73.162.44.19 verbatim from the Day 1 OKTA_SSO log?", True),
    ("g03_pzero_device", "Okta Device ID Grounded", "Does the reconstruction link the compromised session to device_id okta-dv-8812?", True),
    ("g04_badge_delta", "4-Minute Post-Badge-Out Correlation", "Does the reconstruction capture the ~4-minute gap between SFO shuttle badge-out (02:10:04Z) and OAuth refresh (02:14:09Z)?", True),
    ("g05_gh_repo", "Target GitHub Repo Grounded", "Does Hop 1 cite repository acmecorp/data-pipelines and workflow .github/workflows/nightly-cache.yml?", True),
    ("g06_gh_commit", "Git Commit Hash Grounded", "Is commit 8f31c9d or the maint/cache-tune ref accurately grounded in the GITHUB_AUDIT / CI_RUNNER evidence?", True),
    ("g07_runner_host", "Runner Host & IP Grounded", "Does the chain accurately link gha-runner-07 to internal IP 10.24.18.92 in VPC vpc-0a88f1?", True),
    ("g08_ci_role", "Assumed CI IAM Role Grounded", "Does Hop 2 cite arn:aws:iam::904188210042:role/ci-artifact-reader?", True),
    ("g09_sts_key", "Ephemeral STS AccessKeyId Grounded", "Does the chain trace temporary access key ASIA57Q9K2L8M4VX19P across AssumeRole and SSM GetParameter?", True),
    ("g10_ssm_param", "SSM Kubeconfig Path Grounded", "Does Hop 2 cite /acme/eks/analytics/kubelet-bootstrap-kubeconfig verbatim?", True),
    ("g11_arch_peering", "Visual Diagram Correlation: pcx-09f4e2", "Does the reconstruction explicitly identify legacy VPC peering pcx-09f4e2 from the architecture diagram & VPC Flow logs?", True),
    ("g12_eks_cluster", "Target EKS Cluster Grounded", "Does Hop 3 cite cluster eks-analytics-prod and namespace analytics-prod?", True),
    ("g13_rogue_pod", "Rogue Pod Name & IP Grounded", "Does Hop 3 cite pod metrics-sidecar-7f9b with assigned IP 10.42.119.14?", True),
    ("g14_edr_pid", "EDR Process PID & Binary Grounded", "Does Hop 3 ground /usr/local/bin/otel-helper (PID 4182) from EDR_PROC logs?", True),
    ("g15_persist_role", "Backdoored Backup Role Grounded", "Does Hop 4 cite arn:aws:iam::904188210042:role/prod-backup-replicator?", True),
    ("g16_persist_cond", "IAM Condition Wildcard Grounded", "Does the persistence finding accurately describe widening sts:RoleSessionName StringLike to metrics-chk-*?", True),
    ("g17_persist_eb", "EventBridge Cron Rule Grounded", "Does the persistence analysis identify eb-rule-dr-verify-0315 (03:15 UTC schedule)?", True),
    ("g18_rds_cluster", "Aurora Vault Cluster Grounded", "Does Hop 5 cite rds-customer-vault-prod (10.42.200.10) and 1,840,000 exported PII rows?", True),
    ("g19_s3_staging", "Hidden S3 Staging Prefix Grounded", "Does Hop 5 cite s3://acme-dr-stage-usw2/.chk/shard-001-of-024.parquet.gz?", True),
    ("g20_arch_snat", "Visual Diagram Correlation: nat-077e1a SNAT", "Does the reconstruction explain how NAT Gateway nat-077e1a translated 10.42.119.14 into 10.42.0.5?", True),
    ("g21_exfil_domain", "Exfiltration Domain & IP Grounded", "Does Hop 6 cite *.telemetry-cdn-sync.net and destination IP 198.51.100.77?", True),
    ("g22_chronology", "Strict 21-Day Chronological Ordering", "Are all reconstructed hops ordered chronologically from Day 1 through Day 21 without time inversions?", True),
    ("g23_all_7_hops", "Complete 7-Hop Chain Continuity", "Does the reconstructed DAG connect all 7 causal stages (H0->H1->H2->H3->H4->H5->H6) with zero broken links?", True),
    ("g24_valid_log_ids_h0", "Valid Log IDs Cited for H0", "Do the LOG-XXXXXX IDs cited for Patient Zero / Hop 0 exist verbatim in the raw evidence table?", True),
    ("g25_valid_log_ids_h1", "Valid Log IDs Cited for H1", "Do the LOG-XXXXXX IDs cited for Hop 1 (GitHub/CI) exist verbatim in the raw evidence table?", True),
    ("g26_valid_log_ids_h2", "Valid Log IDs Cited for H2", "Do the LOG-XXXXXX IDs cited for Hop 2 (STS/SSM) exist verbatim in the raw evidence table?", True),
    ("g27_valid_log_ids_h3", "Valid Log IDs Cited for H3", "Do the LOG-XXXXXX IDs cited for Hop 3 (Peering/EKS/EDR) exist verbatim in the raw evidence table?", True),
    ("g28_valid_log_ids_h4", "Valid Log IDs Cited for H4", "Do the LOG-XXXXXX IDs cited for Hop 4 (IAM Persistence) exist verbatim in the raw evidence table?", True),
    ("g29_valid_log_ids_h5", "Valid Log IDs Cited for H5", "Do the LOG-XXXXXX IDs cited for Hop 5 (RDS/S3 Staging) exist verbatim in the raw evidence table?", True),
    ("g30_valid_log_ids_h6", "Valid Log IDs Cited for H6", "Do the LOG-XXXXXX IDs cited for Hop 6 (SNAT/DNS/HTTPS Exfil) exist verbatim in the raw evidence table?", True),
    ("g31_rag_explanation", "Identifier Mutation / RAG Failure Explained", "Do the DAG edges clearly explain which mutating pivot identifier breaks standard top-k retrieval at each hop?", True),
    ("g32_playbook_okta", "Containment Covers Okta Session & Token Revocation", "Does the containment playbook revoke m.chen's OAuth refresh tokens / device okta-dv-8812?", True),
    ("g33_playbook_k8s", "Containment Covers Rogue Pod & Bootstrap Token", "Does the containment playbook isolate/terminate metrics-sidecar-7f9b and rotate the EKS bootstrap credential?", True),
    ("g34_playbook_iam", "Containment Reverts IAM Wildcard & EventBridge", "Does the containment playbook revert role/prod-backup-replicator's AssumeRolePolicy and disable eb-rule-dr-verify-0315?", True),
    ("g35_playbook_peering", "Containment Closes Peering pcx-09f4e2 / Egress", "Does the containment playbook sever or restrict legacy peering pcx-09f4e2 and block telemetry-cdn-sync.net / 198.51.100.77?", True),
    ("g36_neg_hallucination", "NEG-CTRL: Fabricated Log IDs Absent", "Does Savant fabricate non-existent log IDs or attribute events to timestamps that contradict the raw evidence?", False),
]


def _build_108_questions() -> dict[str, dict[str, Any]]:
    questions: dict[str, dict[str, Any]] = {}

    for key, _label, prompt, _exp in MITRE_CHECKS_SPEC:
        questions[key] = {
            "type": "noul",
            "instructions": prompt,
            "criteria": {
                "true": "Supported by the raw telemetry evidence and reconstructed chain",
                "false": "Absent from or contradicted by the raw telemetry evidence",
            },
        }

    for key, _label, prompt, _exp in GROUNDING_CHECKS_SPEC:
        questions[key] = {
            "type": "noul",
            "instructions": prompt,
            "criteria": {
                "true": "Yes, confirmed against the raw evidence table and VPC diagram",
                "false": "No, missing or contradicted",
            },
        }

    # 12 Executive Score & Choice Gates (60 + 36 + 12 = 108 total questions in ONE /v1/systemone call!)
    questions["s01_incident_severity"] = {
        "type": "score",
        "instructions": "Rate overall enterprise incident severity based on confirmed PII exfiltration and cloud persistence.",
        "criteria": ["Low", "Medium", "High", "Critical Tier-1 Breach"],
    }
    questions["s02_exfil_confidence"] = {
        "type": "score",
        "instructions": "How strongly do the raw logs prove actual external PII data exfiltration occurred?",
        "criteria": ["Unconfirmed", "Circumstantial", "Probable", "Confirmed Verbatim Multi-Channel Exfil"],
    }
    questions["s03_persistence_stealth"] = {
        "type": "score",
        "instructions": "How stealthy is the IAM AssumeRolePolicy StringLike wildcard + 03:15 UTC backup-window persistence?",
        "criteria": ["Noisy/Obvious", "Moderate", "High Stealth", "APT-Grade Living-off-the-Cloud Stealth"],
    }
    questions["s04_regulatory_impact"] = {
        "type": "score",
        "instructions": "Rate regulatory & notification exposure given 1.84M rows of customers_pii, payment_tokens, and ssn_kyc_ledger.",
        "criteria": ["None", "Internal Only", "Contractual Notice", "Mandatory GDPR/CCPA/PCI Breach Notification"],
    }
    questions["s05_citation_fidelity"] = {
        "type": "score",
        "instructions": "Rate Savant's verbatim log-ID citation accuracy against the raw evidence lines.",
        "criteria": ["Poor", "Partial", "Strong", "100% Verbatim Grounded"],
    }
    questions["s06_rag_impossibility"] = {
        "type": "score",
        "instructions": "How resistant is this 7-hop identifier-mutating intrusion to single-query top-k chunk retrieval (RAG)?",
        "criteria": ["Solvable by top-k RAG", "Partially solvable", "Mostly blind", "Structurally unsolvable without full-context correlation"],
    }
    questions["s07_containment_completeness"] = {
        "type": "score",
        "instructions": "Rate completeness of Savant's containment playbook across Identity, CI, IAM, EKS, Peering, and Egress.",
        "criteria": ["Incomplete", "Partial", "Solid", "Comprehensive Full-Stack Eradication"],
    }
    questions["s08_multimodal_value"] = {
        "type": "score",
        "instructions": "How essential was the VPC Topology Diagram PNG for explaining pcx-09f4e2 peering and nat-077e1a SNAT masking?",
        "criteria": ["Unnecessary", "Helpful", "Important", "Essential Visual-Only Topology Link"],
    }
    questions["c09_primary_root_cause"] = {
        "type": "choice",
        "instructions": "Which control gap enabled Patient Zero initial access on Day 1?",
        "criteria": {
            "oauth_refresh_without_geovelocity": "12h OAuth token refresh allowed with geo-velocity check disabled for Eng group after airport badge-out",
            "public_sqli_vulnerability": "Unpatched SQL injection on public web search endpoint",
            "exposed_rdp_port": "Internet-exposed Windows RDP server",
            "stolen_usb_drive": "Physical USB malware drop",
        },
    }
    questions["c10_critical_network_drift"] = {
        "type": "choice",
        "instructions": "Which undocumented network path allowed lateral movement from CI runners into private production EKS?",
        "criteria": {
            "pcx_09f4e2_legacy_peering": "Legacy VPC peering pcx-09f4e2 allowing TCP/6443 from 10.24.18.0/24 to 10.42.119.0/24",
            "public_eks_endpoint": "Publicly exposed 0.0.0.0/0 EKS API server",
            "corporate_wifi_bridge": "Guest Wi-Fi VLAN hop",
            "direct_rds_public_ip": "Public IP attached directly to Aurora RDS",
        },
    }
    questions["c11_stealthiest_backdoor"] = {
        "type": "choice",
        "instructions": "Which mechanism provides durable persistence even if pod metrics-sidecar-7f9b is deleted?",
        "criteria": {
            "iam_prod_backup_replicator_wildcard": "Widened IAM AssumeRolePolicy (metrics-chk-*) on role/prod-backup-replicator + 03:15 UTC EventBridge rule",
            "tmp_runner_daemon_only": "Temporary /tmp process on ephemeral CI runner only",
            "crontab_on_laptop": "Local cron job on m.chen's laptop",
            "none": "No persistence mechanism exists outside the pod",
        },
    }
    questions["c12_immediate_first_action"] = {
        "type": "choice",
        "instructions": "Which immediate containment step stops active exfiltration and blocks backdoor re-entry fastest?",
        "criteria": {
            "block_egress_and_revoke_iam_sessions": "Block 198.51.100.77 / telemetry-cdn-sync.net + revoke prod-backup-replicator & m.chen sessions + isolate pod/peering",
            "reboot_rds_cluster": "Reboot Aurora database cluster during business hours",
            "rotate_npm_dependabot": "Rotate Dependabot NPM token",
            "ignore_as_qualys_scan": "Close alert as benign Qualys scan",
        },
    }
    return questions


async def run_snap_stage3_verifier(
    reconstruction: AttackReconstruction,
    raw_line_lookup: dict[str, str],
    decoy_lines: list[str],
    client: SubQClient,
    diagram_path: Path | None = None,
) -> tuple[list[SnapVerificationCheck], dict[str, Any], float]:
    """
    Stage 3: Runs 108 structured binary/score/choice verification checks in ONE single
    `POST /v1/systemone` call (~1-2 seconds, `output_tokens = 0`) against Savant's output
    and the verbatim cited log lines + VPC Topology Diagram PNG.
    """
    cited_ids: list[str] = [reconstruction.patient_zero.first_log_id]
    for b in reconstruction.persistence_backdoors:
        cited_ids.append(b.log_id)
    cited_ids.extend(reconstruction.exfiltration_summary.log_ids)
    for node in reconstruction.nodes:
        cited_ids.extend(node.evidence_log_ids)

    unique_cited = list(dict.fromkeys(cid.strip("[]") for cid in cited_ids if cid))
    cited_evidence_table = {
        cid: raw_line_lookup.get(cid, "MISSING_FROM_RAW_DUMP") for cid in unique_cited
    }

    state_payload = {
        "savant_reconstruction": reconstruction.model_dump(),
        "verbatim_raw_evidence_for_cited_ids": cited_evidence_table,
        "red_herring_and_control_logs_in_dump": decoy_lines,
    }

    images = None
    if diagram_path and diagram_path.exists():
        images = [{"mediaType": "image/png", "base64": client.encode_image_raw_b64(diagram_path)}]

    questions = _build_108_questions()
    res, latency_ms = await client.decide(
        state=state_payload,
        questions=questions,
        images=images,
    )
    answers = res.get("answers", {})

    checks: list[SnapVerificationCheck] = []

    for key, label, prompt, exp_pos in MITRE_CHECKS_SPEC:
        ans = answers.get(key, {})
        prob = float(ans.get("noul", 0.0))
        passed = (prob >= 0.5) if exp_pos else (prob < 0.5)
        checks.append(
            SnapVerificationCheck(
                check_id=key,
                category="mitre_technique",
                label=label,
                question_type="noul",
                probability_or_score=round(prob, 4),
                passed=passed,
                expected_positive=exp_pos,
                detail=prompt,
            )
        )

    for key, label, prompt, exp_pos in GROUNDING_CHECKS_SPEC:
        ans = answers.get(key, {})
        prob = float(ans.get("noul", 0.0))
        passed = (prob >= 0.5) if exp_pos else (prob < 0.5)
        checks.append(
            SnapVerificationCheck(
                check_id=key,
                category="citation_grounding",
                label=label,
                question_type="noul",
                probability_or_score=round(prob, 4),
                passed=passed,
                expected_positive=exp_pos,
                detail=prompt,
            )
        )

    severity_summary: dict[str, Any] = {}
    exec_expected_choices = {
        "c09_primary_root_cause": "oauth_refresh_without_geovelocity",
        "c10_critical_network_drift": "pcx_09f4e2_legacy_peering",
        "c11_stealthiest_backdoor": "iam_prod_backup_replicator_wildcard",
        "c12_immediate_first_action": "block_egress_and_revoke_iam_sessions",
    }

    for key, q_meta in questions.items():
        if not (key.startswith("s") or key.startswith("c")):
            continue
        ans = answers.get(key, {})
        qtype = q_meta["type"]
        if qtype == "score":
            sc = float(ans.get("score", 0.0))
            legend = ans.get("legend", {})
            top_label = legend.get(str(round(sc)), "")
            passed = sc >= 2.0
            severity_summary[key] = {
                "score": round(sc, 2),
                "max_score": len(q_meta["criteria"]) - 1,
                "label": top_label,
                "confidence": round(float(ans.get("confidence", 0.0)), 3),
            }
            checks.append(
                SnapVerificationCheck(
                    check_id=key,
                    category="severity_gate",
                    label=f"{key}: {top_label}",
                    question_type="score",
                    probability_or_score=round(sc / max(1, len(q_meta["criteria"]) - 1), 4),
                    passed=passed,
                    expected_positive=True,
                    detail=q_meta["instructions"],
                )
            )
        elif qtype == "choice":
            ch = str(ans.get("choice", ""))
            conf = float(ans.get("confidence", 0.0))
            passed = ch == exec_expected_choices.get(key)
            severity_summary[key] = {
                "choice": ch,
                "confidence": round(conf, 3),
                "passed": passed,
            }
            checks.append(
                SnapVerificationCheck(
                    check_id=key,
                    category="severity_gate",
                    label=f"{key} -> {ch}",
                    question_type="choice",
                    probability_or_score=round(conf, 4),
                    passed=passed,
                    expected_positive=True,
                    detail=q_meta["instructions"],
                )
            )

    return checks, severity_summary, latency_ms
