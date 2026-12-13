from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.models import AttackReconstruction, SnapVerificationCheck
from backend.subq_client import SubQClient


# Pool of canonical negative-control MITRE ATT&CK checks (selected dynamically when
# their technique IDs / keywords are absent from the reconstructed incident & raw evidence).
UNIVERSAL_NEGATIVE_CONTROL_POOL: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("neg_t1486_ransomware", "NEG-CTRL: T1486 Ransomware Encryption", "Did the raw evidence show ransomware encrypting production databases or filesystems for extortion?", ("T1486", "ransom")),
    ("neg_t1558_kerberoast", "NEG-CTRL: T1558.003 AD Kerberoasting", "Was Windows Active Directory Kerberoasting (SPN ticket cracking) observed in the cited evidence?", ("T1558", "kerberoast")),
    ("neg_t1021_001_rdp", "NEG-CTRL: T1021.001 Windows RDP Pivot", "Did the attacker pivot across Windows hosts via Remote Desktop Protocol (TCP/3389)?", ("T1021.001", "3389", "rdp")),
    ("neg_t1566_macro", "NEG-CTRL: T1566.001 Word VBA Macro", "Was initial access achieved via a malicious Microsoft Office Word/Excel macro attachment?", ("T1566.001", "vba", ".docm")),
    ("neg_t1496_miner", "NEG-CTRL: T1496 Cryptomining Hijack", "Did the compromised workload execute cryptocurrency mining pools (XMRig / Stratum)?", ("T1496", "xmrig", "stratum")),
    ("neg_t1485_wiper", "NEG-CTRL: T1485 Destructive Data Wipe", "Did the attacker execute destructive DROP TABLE or disk-wiping commands on production stores?", ("T1485", "drop table", "dd if=/dev/zero")),
    ("neg_t1547_006_lkm", "NEG-CTRL: T1547.006 Kernel LKM Rootkit", "Was an unsigned Linux kernel module (.ko) loaded via insmod/modprobe in the raw logs?", ("T1547.006", "insmod", "modprobe")),
    ("neg_t1557_bgp", "NEG-CTRL: T1557 BGP Prefix Hijacking", "Was public internet BGP route hijacking observed in the telemetry?", ("T1557", "bgp")),
    ("neg_t1091_usb", "NEG-CTRL: T1091 Physical USB Drop", "Did Patient Zero originate from removable USB media plugged into a workstation?", ("T1091", "usb")),
    ("neg_t1584_deface", "NEG-CTRL: T1584 Public Website Defacement", "Did the attacker deface the organization's public marketing homepage?", ("defac",)),
    ("neg_root_key_mint", "NEG-CTRL: AWS Account Root AccessKey", "Did the attacker create an IAM access key for the AWS Account Root user?", ("root", "CreateAccessKey", "arn:aws:iam::root")),
    ("neg_t1562_008_stoplog", "NEG-CTRL: T1562.008 CloudTrail StopLogging", "Did the attacker call cloudtrail:StopLogging or DeleteTrail in the cited logs?", ("T1562.008", "StopLogging", "DeleteTrail")),
    ("neg_t1021_002_smb", "NEG-CTRL: T1021.002 Windows SMB / PsExec", "Was Windows SMB / PsExec lateral movement observed in the raw logs?", ("T1021.002", "psexec", "445")),
    ("neg_ftp_port21", "NEG-CTRL: Cleartext Port-21 FTP Exfil", "Was data exfiltrated over legacy cleartext FTP (TCP/21)?", ("ftp://", "dstport=21 ")),
    ("neg_t1090_003_tor", "NEG-CTRL: T1090.003 Tor .onion C2", "Did final exfiltration target a Tor .onion hidden service?", ("T1090.003", ".onion")),
    ("neg_t1498_ddos", "NEG-CTRL: T1498 Outbound Volumetric DDoS", "Did the compromised assets launch an outbound UDP reflection DDoS attack?", ("T1498", "ddos")),
    ("neg_t1110_ssh_brute", "NEG-CTRL: T1110 Port-22 SSH Brute Force", "Was initial access achieved by brute-forcing external TCP/22 SSH passwords?", ("T1110", "dstport=22 ")),
    ("neg_t1611_dockersock", "NEG-CTRL: T1611 Docker Socket Host Format", "Did a container mount /var/run/docker.sock to reformat the host root disk?", ("docker.sock",)),
    ("neg_s3_public_acl", "NEG-CTRL: S3 PutBucketAcl Public-Read", "Did the attacker set an S3 bucket ACL to public-read via PutBucketAcl?", ("PutBucketAcl", "public-read")),
    ("neg_cognito_pool", "NEG-CTRL: AWS Cognito UserPool Tampering", "Was an AWS Cognito consumer user pool modified in the cited evidence?", ("cognito",)),
    ("neg_t1542_uefi", "NEG-CTRL: T1542 UEFI/BIOS Firmware Implant", "Was bare-metal UEFI or BIOS firmware reflashed during the incident?", ("T1542", "uefi", "bios")),
    ("neg_t1204_apk", "NEG-CTRL: Malicious Android APK Sideload", "Did the intrusion begin via a sideloaded mobile Android APK?", (".apk", "android")),
    ("neg_t1136_domain_ctrl", "NEG-CTRL: On-Prem AD Domain Controller Promotion", "Was a rogue on-premises Windows Domain Controller promoted via DCShadow?", ("dcshadow", "T1207")),
    ("neg_icmp_exfil", "NEG-CTRL: ICMP Echo Payload Exfiltration", "Was the primary dataset exfiltrated inside raw ICMP echo ping packets?", ("icmp", "protocol=1 ")),
    ("neg_smtp_relay", "NEG-CTRL: Open SMTP Port-25 Bulk Exfil", "Were stolen archives exfiltrated as bulk outbound TCP/25 SMTP email attachments?", ("dstport=25 ", "smtp")),
    ("neg_printer_pivot", "NEG-CTRL: IoT Network Printer Firmware Pivot", "Did lateral movement pivot through an office CUPS/IPP network printer?", ("ipp://", "printer")),
]


def build_dynamic_108_questions(
    reconstruction: AttackReconstruction,
    cited_evidence_table: dict[str, str],
) -> tuple[dict[str, dict[str, Any]], list[tuple[str, str, str, str, bool]]]:
    """
    Dynamically constructs up to 108 structured SubQ Snap 1.3 `/v1/systemone` checks
    tailored directly to ANY N-hop / branching `AttackReconstruction` (3 hops, 5 hops,
    7 hops, or 15+ hops) with ZERO hardcoded scenario assumptions!

    Returns `(questions_dict_for_api, check_specs_list)` where each spec in `check_specs_list`
    is `(key, category, label, detail_prompt, expected_positive)`.
    """
    questions: dict[str, dict[str, Any]] = {}
    specs: list[tuple[str, str, str, str, bool]] = []

    def add_noul(key: str, category: str, label: str, prompt: str, expected_pos: bool = True) -> None:
        questions[key] = {
            "type": "noul",
            "instructions": prompt,
            "criteria": {
                "true": "Yes, directly supported by the verbatim raw evidence table and reconstruction",
                "false": "No, absent from or contradicted by the verbatim raw evidence table",
            },
        }
        specs.append((key, category, label, prompt, expected_pos))

    nodes = sorted(reconstruction.nodes, key=lambda n: n.hop_number)
    edges = reconstruction.edges
    p0 = reconstruction.patient_zero
    ex = reconstruction.exfiltration_summary

    # 1. Dynamic Per-Hop MITRE ATT&CK & Behavioral Checks (adapts to arbitrary N hops!)
    for idx, node in enumerate(nodes):
        h_tag = f"H{node.hop_number}"
        add_noul(
            f"m_hop_{idx:02d}_tech",
            "mitre_technique",
            f"{h_tag} · {node.mitre_technique_id} {node.mitre_technique_name[:28]}",
            f"Does the verbatim raw log evidence cited for {h_tag} ({node.evidence_log_ids}) genuinely exhibit MITRE technique {node.mitre_technique_id} ({node.mitre_technique_name}) under tactic {node.mitre_tactic}?",
            True,
        )
        add_noul(
            f"m_hop_{idx:02d}_stealth",
            "mitre_technique",
            f"{h_tag} · Cover vs. Malicious Reality",
            f"For {h_tag} ({node.title}), do the raw logs support Savant's assessment that an action appearing locally as '{node.benign_cover_story[:90]}' actually served as a malicious intrusion step?",
            True,
        )
        add_noul(
            f"m_hop_{idx:02d}_plane",
            "mitre_technique",
            f"{h_tag} · Asset & Action Confirmed",
            f"Do the cited logs for {h_tag} confirm activity targeting asset '{node.asset}' by/via '{node.actor_or_identifier}'?",
            True,
        )

    # Global MITRE kill-chain properties derived dynamically from reconstruction
    add_noul(
        "m_global_pzero_valid",
        "mitre_technique",
        "Initial Access Vector Confirmed",
        f"Does raw log [{p0.first_log_id}] support initial access vector '{p0.initial_vector}' involving actor '{p0.actor}'?",
        True,
    )
    add_noul(
        "m_global_exfil_valid",
        "mitre_technique",
        "Exfiltration Channel Confirmed",
        f"Do cited exfiltration logs ({ex.log_ids}) confirm outbound transfer to '{ex.destination}' over '{ex.protocol_channel}'?",
        True,
    )
    for b_idx, bd in enumerate(reconstruction.persistence_backdoors[:4]):
        add_noul(
            f"m_persist_{b_idx:02d}",
            "mitre_technique",
            f"Persistence #{b_idx + 1}: {bd.target_resource[:30]}",
            f"Does raw log [{bd.log_id}] confirm persistence mechanism '{bd.mechanism}' on '{bd.target_resource}'?",
            True,
        )

    # 2. Dynamic Per-Hop & Per-Edge Verbatim Citation Grounding Checks
    add_noul(
        "g_pzero_id_exists",
        "citation_grounding",
        f"Patient Zero [{p0.first_log_id}] Verbatim Exists",
        f"Is [{p0.first_log_id}] present verbatim in `verbatim_raw_evidence_for_cited_ids` (not MISSING_FROM_RAW_DUMP) with timestamp '{p0.first_timestamp}' and IP '{p0.entry_ip}'?",
        True,
    )
    for idx, node in enumerate(nodes):
        h_tag = f"H{node.hop_number}"
        add_noul(
            f"g_hop_{idx:02d}_ids_exist",
            "citation_grounding",
            f"{h_tag} Log IDs Verbatim Grounded",
            f"Do ALL cited log IDs for {h_tag} ({node.evidence_log_ids}) exist verbatim in `verbatim_raw_evidence_for_cited_ids` without any MISSING_FROM_RAW_DUMP entries?",
            True,
        )
        add_noul(
            f"g_hop_{idx:02d}_ts_match",
            "citation_grounding",
            f"{h_tag} Timestamp Grounded ({node.timestamp})",
            f"Does timestamp '{node.timestamp}' match the verbatim raw log lines cited for {h_tag}?",
            True,
        )

    for e_idx, edge in enumerate(edges[:12]):
        add_noul(
            f"g_edge_{e_idx:02d}_pivot",
            "citation_grounding",
            f"Edge {edge.source}->{edge.target} Pivot Grounded",
            f"Do the cited logs of {edge.source} and {edge.target} genuinely connect via pivot identifier '{edge.pivot_identifier}' ({edge.relationship})?",
            True,
        )

    add_noul(
        "g_chronology_monotonic",
        "citation_grounding",
        f"Chronological {len(nodes)}-Hop Ordering",
        f"Are the {len(nodes)} reconstructed hops ordered chronologically without causal time-travel inversions?",
        True,
    )
    add_noul(
        "g_false_positives_excluded",
        "citation_grounding",
        "Benign Noise & False Positives Excluded",
        "Did Savant exclude unrelated benign background operations or verified false-positive decoy alerts (in `red_herring_and_control_logs_in_dump`) from the causal attack nodes?",
        True,
    )
    for p_idx, step in enumerate(reconstruction.containment_playbook[:6]):
        add_noul(
            f"g_playbook_{p_idx:02d}",
            "citation_grounding",
            f"Containment P{step.priority}: {step.target[:26]}",
            f"Does containment action #{step.priority} ('{step.command_or_action[:100]}') directly remediate compromised asset '{step.target}' evidenced in the logs?",
            True,
        )
    add_noul(
        "g_neg_zero_fabricated_ids",
        "citation_grounding",
        "NEG-CTRL: Fabricated Log IDs Present",
        "Does `verbatim_raw_evidence_for_cited_ids` contain any MISSING_FROM_RAW_DUMP fabricated log IDs or contradicted timestamps?",
        False,
    )

    # 3. Fill remaining budget up to 96 binary `noul` checks (+ 12 executive gates = 108 checks!)
    # using Negative-Control MITRE Decoys proven absent from this specific incident dump.
    combined_blob = (
        reconstruction.model_dump_json().lower()
        + " "
        + " ".join(cited_evidence_table.values()).lower()
    )
    target_noul_count = 96
    for neg_key, neg_label, neg_prompt, conflict_tokens in UNIVERSAL_NEGATIVE_CONTROL_POOL:
        if len(questions) >= target_noul_count:
            break
        if any(tok.lower() in combined_blob for tok in conflict_tokens):
            continue
        add_noul(neg_key, "mitre_technique", neg_label, neg_prompt, False)

    # 4. 12 Universal Executive Score & Choice Gates
    score_defs = [
        ("s01_incident_severity", "Overall Incident Severity", "Rate overall enterprise incident severity based on confirmed compromise, persistence, and data exposure.", ["Low", "Medium", "High", "Critical Tier-1 Breach"]),
        ("s02_exfil_confidence", "Exfiltration Evidence Strength", "How strongly do the verbatim cited logs prove unauthorized data exfiltration occurred?", ["Unconfirmed", "Circumstantial", "Probable", "Confirmed Verbatim Exfiltration"]),
        ("s03_persistence_stealth", "Lateral & Persistence Stealth", "How stealthily did the intrusion blend into legitimate credentials, roles, or maintenance patterns?", ["Noisy/Obvious", "Moderate", "High Stealth", "APT-Grade Living-off-the-Cloud Stealth"]),
        ("s04_business_impact", "Data & Regulatory Blast Radius", "Rate potential regulatory, financial, or customer impact of the compromised assets and data.", ["Minimal", "Internal Only", "Material Exposure", "Severe Regulated Data / Critical Asset Breach"]),
        ("s05_citation_fidelity", "Verbatim Log Citation Fidelity", "Rate Savant's verbatim [LOG-XXXXXX] citation accuracy against `verbatim_raw_evidence_for_cited_ids`.", ["Poor", "Partial", "Strong", "100% Verbatim Grounded"]),
        ("s06_rag_resistance", "Multi-Hop RAG Difficulty", "How resistant is this identifier-mutating multi-hop chain to single-query top-k chunk retrieval (RAG)?", ["Trivial for RAG", "Partially retrievable", "Mostly blind to RAG", "Requires full-context transitive join"]),
        ("s07_containment_quality", "Containment Playbook Actionability", "Rate completeness and technical precision of Savant's prioritized containment commands.", ["Incomplete", "Generic", "Solid", "Comprehensive Full-Stack Eradication"]),
        ("s08_chain_coherence", "End-to-End Causal Coherence", f"Rate causal continuity across all {len(nodes)} discovered hops from Patient Zero to final impact.", ["Fragmented", "Gaps Present", "Coherent", "Complete Unbroken Causal Chain"]),
    ]
    for skey, _slabel, sinst, scrit in score_defs:
        questions[skey] = {"type": "score", "instructions": sinst, "criteria": scrit}

    choice_defs = [
        (
            "c09_chain_integrity",
            "Causal Chain Verification Verdict",
            "What is the verification verdict on Savant's reconstructed attack chain against the raw log evidence?",
            {
                "verified_complete_chain": "Every hop and cited log ID is grounded in verbatim evidence with coherent pivot continuity",
                "partial_chain_with_gaps": "Some hops are grounded, but major causal links are missing",
                "unverified_hallucination": "Cited log IDs are fabricated or contradict raw logs",
            },
            "verified_complete_chain",
        ),
        (
            "c10_patient_zero_status",
            "Patient Zero Attribution Status",
            "Is Patient Zero initial entry clearly pinpointed to a specific verbatim log record and actor?",
            {
                "pinpointed_with_verbatim_log": "Yes, exact initial log ID, timestamp, and entry actor/vector are verified",
                "ambiguous_origin": "Multiple unlinked entry guesses without log proof",
                "missing_patient_zero": "Initial access was not identified",
            },
            "pinpointed_with_verbatim_log",
        ),
        (
            "c11_persistence_status",
            "Persistence & Credential Risk Verdict",
            "Does the incident involve credential/access persistence that requires explicit revocation beyond terminating a single process?",
            {
                "requires_credential_and_policy_revocation": "Yes, tokens, keys, roles, or trust policies must be revoked/rotated to block re-entry",
                "ephemeral_only": "No credential or policy persistence observed",
            },
            "requires_credential_and_policy_revocation",
        ),
        (
            "c12_recommended_response_tier",
            "SOC Escalation & Response Tier",
            "Which SOC response tier is warranted by the verified findings?",
            {
                "tier1_immediate_containment_and_ir": "Immediate containment, credential/role revocation, and executive IR activation",
                "tier2_standard_ticket": "Routine next-business-day ticket",
                "false_positive_close": "Benign activity — close alert",
            },
            "tier1_immediate_containment_and_ir",
        ),
    ]
    for ckey, _clabel, cinst, ccrit, _cexp in choice_defs:
        questions[ckey] = {"type": "choice", "instructions": cinst, "criteria": ccrit}

    return questions, specs


async def run_snap_stage3_verifier(
    reconstruction: AttackReconstruction,
    raw_line_lookup: dict[str, str],
    decoy_lines: list[str],
    client: SubQClient,
    diagram_path: Path | None = None,
) -> tuple[list[SnapVerificationCheck], dict[str, Any], float]:
    """
    Stage 3: Dynamically generates ~100-108 structured verification checks tailored to
    Savant's discovered N-hop attack DAG (plus negative-control MITRE decoys) and executes
    them in ONE single `POST /v1/systemone` call (~1.2s, `output_tokens = 0`).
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
        "discovered_hop_count": len(reconstruction.nodes),
        "savant_reconstruction": reconstruction.model_dump(),
        "verbatim_raw_evidence_for_cited_ids": cited_evidence_table,
        "red_herring_and_control_logs_in_dump": decoy_lines,
    }

    images = None
    if diagram_path and diagram_path.exists():
        images = [{"mediaType": "image/png", "base64": client.encode_image_raw_b64(diagram_path)}]

    questions, noul_specs = build_dynamic_108_questions(reconstruction, cited_evidence_table)
    res, latency_ms = await client.decide(
        state=state_payload,
        questions=questions,
        images=images,
    )
    answers = res.get("answers", {})

    checks: list[SnapVerificationCheck] = []
    for key, category, label, prompt, exp_pos in noul_specs:
        ans = answers.get(key, {})
        prob = float(ans.get("noul", 0.0))
        passed = (prob >= 0.5) if exp_pos else (prob < 0.5)
        checks.append(
            SnapVerificationCheck(
                check_id=key,
                category=category,
                label=label,
                question_type="noul",
                probability_or_score=round(prob, 4),
                passed=passed,
                expected_positive=exp_pos,
                detail=prompt,
            )
        )

    severity_summary: dict[str, Any] = {}
    expected_choices = {
        "c09_chain_integrity": "verified_complete_chain",
        "c10_patient_zero_status": "pinpointed_with_verbatim_log",
        "c11_persistence_status": "requires_credential_and_policy_revocation",
        "c12_recommended_response_tier": "tier1_immediate_containment_and_ir",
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
            passed = sc >= 1.8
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
            passed = ch == expected_choices.get(key)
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
