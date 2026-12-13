from __future__ import annotations

import unittest

from backend.generator.apt_generator import generate_apt_dataset
from backend.generator.diagram_generator import generate_vpc_diagram
from backend.models import ATTACK_RECONSTRUCTION_JSON_SCHEMA, AttackReconstruction
from backend.pipeline.orchestrator import load_golden_replay
from backend.pipeline.rag_baseline import run_hybrid_rag_baseline
from backend.pipeline.snap_packer import is_pure_heartbeat_line
from backend.pipeline.snap_verifier import build_dynamic_108_questions


class BreachReplayCoreTests(unittest.TestCase):
    def test_vpc_diagram_generation(self) -> None:
        path = generate_vpc_diagram()
        self.assertTrue(path.exists())
        self.assertGreater(path.stat().st_size, 50_000)

    def test_apt_dataset_and_hybrid_rag_failure(self) -> None:
        ds = generate_apt_dataset(target_raw_tokens=1_200_000, target_packed_tokens=750_000)
        self.assertEqual(len(ds.hop_ground_truth), 7)
        self.assertEqual(len(ds.needle_logs), 18)
        self.assertGreater(len(ds.raw_lines), len(ds.packed_candidate_lines))

        # Ensure 0% of needle logs are ever misclassified as pure heartbeat chaff
        for lid, needle_line in ds.needle_logs.items():
            self.assertFalse(
                is_pure_heartbeat_line(needle_line),
                f"Needle log {lid} must never be classified as heartbeat chaff!",
            )

        rag = run_hybrid_rag_baseline(ds)
        self.assertFalse(
            rag.patient_zero_identified,
            "Top-k Hybrid Vector+BM25 RAG should fail to connect SNAT 10.42.0.5 back to Patient Zero H0",
        )
        self.assertLess(rag.hop_recall_pct, 45.0)

    def test_strict_json_schema_compliance(self) -> None:
        def check_strict_obj(schema_node: dict) -> None:
            if schema_node.get("type") == "object":
                self.assertIs(schema_node.get("additionalProperties"), False)
                props = set(schema_node.get("properties", {}).keys())
                reqs = set(schema_node.get("required", []))
                self.assertEqual(props, reqs)
                for sub in schema_node.get("properties", {}).values():
                    check_strict_obj(sub)
            elif schema_node.get("type") == "array":
                check_strict_obj(schema_node.get("items", {}))

        check_strict_obj(ATTACK_RECONSTRUCTION_JSON_SCHEMA)

    def test_snap_dynamic_n_hop_verification_questions(self) -> None:
        golden = load_golden_replay()
        self.assertIsNotNone(golden)
        assert golden is not None

        # Test dynamic check generation on full reconstruction
        qs_full, _specs = build_dynamic_108_questions(
            golden.reconstruction, golden.raw_evidence_lookup
        )
        self.assertGreaterEqual(len(qs_full), 70)
        self.assertLessEqual(len(qs_full), 108)
        self.assertLessEqual(len(qs_full), 256)  # SubQ Snap 1.3 limit

        # Test dynamic check generation on a 3-hop truncated incident
        three_hop_rec: AttackReconstruction = golden.reconstruction.model_copy(deep=True)
        three_hop_rec.nodes = three_hop_rec.nodes[:3]
        three_hop_rec.edges = three_hop_rec.edges[:2]
        qs_three, _specs3 = build_dynamic_108_questions(
            three_hop_rec, golden.raw_evidence_lookup
        )
        self.assertGreaterEqual(len(qs_three), 45)
        self.assertLessEqual(len(qs_three), 108)


if __name__ == "__main__":
    unittest.main()
