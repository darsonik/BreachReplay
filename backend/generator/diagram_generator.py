from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

from backend.config import DATA_DIR


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ["consolab.ttf", "arialbd.ttf", "segoeuib.ttf", "DejaVuSansMono-Bold.ttf"]
        if bold
        else ["consola.ttf", "arial.ttf", "segoeui.ttf", "DejaVuSansMono.ttf"]
    )
    for name in candidates:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def generate_vpc_diagram(output_path: Path | None = None) -> Path:
    """
    Renders an enterprise Cloud & VPC Architecture PNG containing crucial visual-only
    network topology context that Savant 1.4 and Snap 1.3 correlate with raw logs:
      1. Undocumented Legacy VPC Peering `pcx-09f4e2` allowing TCP/6443 & SSM from
         `ci-runners-subnet (10.24.18.0/24)` directly into `eks-analytics-prod (10.42.119.0/24)`.
      2. Private EKS pods (`10.42.119.0/24`) routing all outbound internet/DNS egress
         through NAT Gateway `nat-077e1a` (`10.42.0.5`), masking pod IPs in final egress alerts.
    """
    out = output_path or (DATA_DIR / "vpc_topology.png")
    out.parent.mkdir(parents=True, exist_ok=True)

    W, H = 1440, 880
    img = Image.new("RGB", (W, H), "#090d16")
    draw = ImageDraw.Draw(img)

    # Subtle cyber grid background
    for x in range(0, W, 40):
        draw.line([(x, 0), (x, H)], fill="#111827", width=1)
    for y in range(0, H, 40):
        draw.line([(0, y), (W, y)], fill="#111827", width=1)

    f_title = _load_font(22, bold=True)
    f_sub = _load_font(14, bold=False)
    f_zone = _load_font(16, bold=True)
    f_box = _load_font(14, bold=True)
    f_mono = _load_font(12, bold=False)
    f_alert = _load_font(13, bold=True)

    # Header bar
    draw.rectangle([(0, 0), (W, 68)], fill="#0f172a", outline="#1e293b", width=2)
    draw.text(
        (28, 14),
        "ACMECORP CLOUD & IDENTITY TOPOLOGY  //  AWS US-WEST-2  (ARCH SNAPSHOT REV 2026.11)",
        fill="#f8fafc",
        font=f_title,
    )
    draw.text(
        (28, 42),
        "CONFIDENTIAL INFRASTRUCTURE DIAGRAM — CORRELATE SUBNET CIDRS, PEERING ROUTES & NAT GATEWAYS WITH AUDIT TELEMETRY",
        fill="#94a3b8",
        font=f_sub,
    )

    def box(
        xy: tuple[int, int, int, int],
        title: str,
        lines: list[str],
        border: str = "#3b82f6",
        fill: str = "#111c33",
        title_color: str = "#e2e8f0",
    ) -> None:
        draw.rounded_rectangle(xy, radius=10, fill=fill, outline=border, width=2)
        draw.text((xy[0] + 14, xy[1] + 10), title, fill=title_color, font=f_box)
        y_off = xy[1] + 34
        for line in lines:
            draw.text((xy[0] + 14, y_off), line, fill="#cbd5e1", font=f_mono)
            y_off += 18

    # Zone 1: Corporate Identity & SaaS Control Plane (Left)
    draw.rounded_rectangle(
        (24, 92, 410, 848), radius=14, fill="#0b1324", outline="#334155", width=2
    )
    draw.text(
        (42, 108),
        "ZONE A: IDENTITY & SAAS CONTROL PLANE",
        fill="#60a5fa",
        font=f_zone,
    )

    box(
        (44, 150, 390, 310),
        "Okta Workforce SSO (acmecorp.okta.com)",
        [
            "IdP Federation -> AWS IAM & GitHub Ent",
            "Token TTL: 12h OAuth Refresh Allowed",
            "Registered Devices: okta-dv-*",
            "Geo-Velocity Alert: DISABLED for Eng Group",
            "Users: 85 Workforce (@acmecorp.io)",
        ],
        border="#38bdf8",
        fill="#0f213a",
    )

    box(
        (44, 350, 390, 520),
        "GitHub Enterprise (github.com/acmecorp)",
        [
            "SSO Linked via Okta SAML + OAuth",
            "Repos: platform-core, data-pipelines",
            "Workflows: .github/workflows/*.yml",
            "Dispatches Jobs -> Self-Hosted Runners",
            "OIDC / Runner Secret Sync to AWS",
        ],
        border="#818cf8",
        fill="#161b38",
    )

    box(
        (44, 560, 390, 815),
        "AWS IAM Account 9041-8821-0042",
        [
            "Role: role/ci-artifact-reader",
            "  Trusted by: gha-runner-* EC2 Profile",
            "  Perms: ssm:GetParameter*, kms:List*",
            "",
            "Role: role/prod-backup-replicator",
            "  Trusted by: EventBridge + EKS Admin SA",
            "  Perms: rds:Copy*, s3:PutObject (DR)",
            "  Schedule: 03:15 UTC Nightly Snapshot",
        ],
        border="#a78bfa",
        fill="#1b1636",
    )

    # Zone 2: Shared CI/CD VPC (Center-Top)
    draw.rounded_rectangle(
        (445, 92, 935, 420), radius=14, fill="#0b1526", outline="#2dd4bf", width=2
    )
    draw.text(
        (465, 108),
        "ZONE B: VPC vpc-0a88f1 (ci-shared-usw2 | 10.24.0.0/16)",
        fill="#2dd4bf",
        font=f_zone,
    )

    box(
        (468, 150, 912, 315),
        "Subnet: ci-runners-private (10.24.18.0/24)",
        [
            "EC2 Fleet: gha-runner-01 .. gha-runner-12",
            "Key Host: gha-runner-07 -> IP 10.24.18.92",
            "Instance Profile: role/ci-artifact-reader",
            "SSM Parameter Access: /acme/eks/analytics/*",
            "Outbound: VPC Endpoints + Peering pcx-09f4e2",
        ],
        border="#14b8a6",
        fill="#0d262b",
    )

    draw.text(
        (468, 338),
        "NOTE: Security Group audit logs do NOT record intra-peering",
        fill="#94a3b8",
        font=f_mono,
    )
    draw.text(
        (468, 356),
        "route table descriptions — verify pcx-09f4e2 path below.",
        fill="#94a3b8",
        font=f_mono,
    )

    # CRITICAL VISUAL-ONLY CLUE: Legacy VPC Peering Banner between Zone B and Zone C
    draw.rounded_rectangle(
        (468, 434, 912, 514),
        radius=10,
        fill="#3b1219",
        outline="#f43f5e",
        width=3,
    )
    draw.text(
        (484, 444),
        "LEGACY VPC PEERING: pcx-09f4e2  [UNMONITORED DRIFT]",
        fill="#fda4af",
        font=f_alert,
    )
    draw.text(
        (484, 466),
        "Route: 10.24.18.0/24 (ci-runners) <--> 10.42.119.0/24 (eks-prod)",
        fill="#ffe4e6",
        font=f_mono,
    )
    draw.text(
        (484, 486),
        "Allows TCP/6443 (K8s API) & TCP/443 directly without Bastion!",
        fill="#fb7185",
        font=f_mono,
    )

    # Vertical connectors showing peering bridge
    draw.line([(690, 315), (690, 434)], fill="#f43f5e", width=4)
    draw.line([(690, 514), (690, 566)], fill="#f43f5e", width=4)

    # Zone 3: Production Analytics VPC (Center-Bottom & Right)
    draw.rounded_rectangle(
        (445, 530, 1416, 848), radius=14, fill="#0d1326", outline="#f59e0b", width=2
    )
    draw.text(
        (465, 544),
        "ZONE C: VPC vpc-0f91c4 (analytics-prod-usw2 | 10.42.0.0/16)",
        fill="#fbbf24",
        font=f_zone,
    )

    box(
        (468, 574, 912, 742),
        "Subnet: eks-workers-private (10.42.119.0/24)",
        [
            "Cluster: eks-analytics-prod (Private Endpoint)",
            "Namespace: analytics-prod (48 Active Pods)",
            "Sidecar Range: 10.42.119.10 - 10.42.119.80",
            "Pod: metrics-sidecar-7f9b -> IP 10.42.119.14",
            "Default Route 0.0.0.0/0 -> nat-077e1a (10.42.0.5)",
        ],
        border="#f59e0b",
        fill="#241a0d",
    )

    box(
        (468, 756, 912, 834),
        "Subnet: rds-vault-isolated (10.42.200.0/24)",
        [
            "Aurora Cluster: rds-customer-vault-prod (10.42.200.10)",
            "Snapshots read by: role/prod-backup-replicator",
        ],
        border="#eab308",
        fill="#1f1a0e",
    )

    # Right Upper: DR S3 Staging & Cloud Storage
    draw.rounded_rectangle(
        (965, 92, 1416, 514), radius=14, fill="#0b1524", outline="#38bdf8", width=2
    )
    draw.text(
        (985, 108),
        "ZONE D: STORAGE & PUBLIC EGRESS",
        fill="#38bdf8",
        font=f_zone,
    )

    box(
        (985, 150, 1396, 305),
        "S3 Bucket: s3://acme-dr-stage-usw2",
        [
            "Purpose: Disaster Recovery Snapshot Staging",
            "Writer: role/prod-backup-replicator",
            "VPC Endpoint: vpce-044a9c (from 10.42.0.0/16)",
            "Hidden Prefix Risk: /.chk/* unindexed by DLP",
            "Contains: Sharded Customer PII Parquet/Gzip",
        ],
        border="#0ea5e9",
        fill="#0d2238",
    )

    box(
        (985, 330, 1396, 495),
        "External Internet / Authoritative DNS",
        [
            "Approved CDN: *.cloudfront.net, *.datadoghq.com",
            "Unverified Domain Seen at Egress:",
            "  -> *.telemetry-cdn-sync.net (198.51.100.77)",
            "Channels: HTTPS/443 Chunked + Route53 TXT",
            "SOC Alert Triggered ONLY on 10.42.0.5 Egress!",
        ],
        border="#ef4444",
        fill="#2e1218",
        title_color="#fca5a5",
    )

    box(
        (985, 574, 1396, 834),
        "Subnet: prod-public-egress (10.42.0.0/24)",
        [
            "NAT Gateway: nat-077e1a",
            "Internal VIP: 10.42.0.5  |  EIP: 52.38.194.11",
            "SNAT Translation: Masks ALL 10.42.119.0/24",
            "  EKS Pod IPs into single source IP 10.42.0.5!",
            "",
            "Route53 Resolver: rslvr-out-991a",
            "  Forwards 10.42.119.0/24 DNS queries",
            "  Logs source as 10.42.0.5 after NAT!",
        ],
        border="#fb923c",
        fill="#29170e",
    )

    # Draw directional flow lines across zones
    # Okta -> GitHub -> CI Runners
    draw.line([(390, 230), (430, 230), (430, 420), (390, 420)], fill="#38bdf8", width=2)
    draw.line([(390, 430), (468, 235)], fill="#818cf8", width=3)
    # EKS -> S3 DR bucket
    draw.line([(912, 620), (950, 620), (950, 230), (985, 230)], fill="#0ea5e9", width=3)
    # EKS -> NAT Gateway 10.42.0.5 -> External Internet
    draw.line([(912, 690), (985, 690)], fill="#fb923c", width=3)
    draw.line([(1190, 574), (1190, 495)], fill="#ef4444", width=4)

    img.save(out, format="PNG", optimize=True)
    return out


if __name__ == "__main__":
    p = generate_vpc_diagram()
    print(f"Generated VPC topology diagram at {p} ({p.stat().st_size:,} bytes)")
