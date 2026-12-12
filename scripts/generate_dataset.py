from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.config import DATA_DIR
from backend.generator.apt_generator import generate_apt_dataset
from backend.generator.diagram_generator import generate_vpc_diagram


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate BreachReplay 21-day APT dataset & VPC topology PNG")
    parser.add_argument("--raw-tokens", type=int, default=3_600_000)
    parser.add_argument("--packed-tokens", type=int, default=2_300_000)
    parser.add_argument("--write-files", action="store_true", help="Write raw and packed .log files to backend/data/")
    args = parser.parse_args()

    diag_path = generate_vpc_diagram()
    print(f"[1/2] Generated VPC & IAM Topology PNG -> {diag_path} ({diag_path.stat().st_size:,} bytes)")

    ds = generate_apt_dataset(
        target_raw_tokens=args.raw_tokens,
        target_packed_tokens=args.packed_tokens,
        diagram_path=diag_path,
    )
    print(
        f"[2/2] Generated {len(ds.raw_lines):,} raw log lines (~{ds.raw_tokens:,} tokens) | "
        f"{len(ds.packed_candidate_lines):,} operational lines (~{ds.packed_tokens:,} tokens) "
        f"in {ds.generation_ms:.1f} ms"
    )

    if args.write_files:
        raw_out = DATA_DIR / "generated_raw_incident.log"
        packed_out = DATA_DIR / "generated_packed_incident.log"
        raw_out.write_text("\n".join(ds.raw_lines), encoding="utf-8")
        packed_out.write_text("\n".join(ds.packed_candidate_lines), encoding="utf-8")
        print(f"      Wrote {raw_out} ({raw_out.stat().st_size / (1024 * 1024):.2f} MiB)")
        print(f"      Wrote {packed_out} ({packed_out.stat().st_size / (1024 * 1024):.2f} MiB)")


if __name__ == "__main__":
    main()
