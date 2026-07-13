from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fuzz_seed_gen.cli import _run_pipeline
from fuzz_seed_gen.config import PipelineConfig
from vehfuzz.corpus.corpus import load_seed_messages


def _build_demo_package(target_dir: Path) -> Path:
    fixture = ROOT / "fixtures" / "demo_trace.jsonl"
    return _run_pipeline(
        input_path=fixture,
        sample_id="demo_trace",
        out_dir=target_dir,
        config=PipelineConfig(),
    )


class KnowledgePackageLoaderTests(unittest.TestCase):
    def test_uds_request_seeds_load_with_meta_and_grade_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")

            seeds = load_seed_messages(
                config_dir=tmp_path,
                seed_cfg={
                    "type": "knowledge_package",
                    "path": str(package_dir),
                    "filter": {
                        "protocol": "uds",
                        "direction": "request",
                        "grades": ["high", "medium"],
                    },
                },
            )

            self.assertGreater(len(seeds), 0)
            for seed in seeds:
                self.assertEqual(seed.meta["format"], "knowledge_package")
                self.assertIn("seed_id", seed.meta)
                self.assertIn("grade", seed.meta)
                self.assertEqual(seed.meta["direction"], "tester_to_ecu")
                self.assertEqual(seed.meta["protocol"], "UDS")
                self.assertTrue(seed.meta["message_class_id"].startswith("uds_req_"))
                self.assertEqual(seed.data, bytes.fromhex(_payload_hex_from_meta(package_dir, seed)))

            grade_priority = {"high": 0, "medium": 1, "low": 2}
            grades_in_order = [seed.meta["grade"] for seed in seeds]
            self.assertEqual(
                grades_in_order,
                sorted(grades_in_order, key=grade_priority.get),
            )

    def test_response_filter_returns_response_direction_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")

            seeds = load_seed_messages(
                config_dir=tmp_path,
                seed_cfg={
                    "type": "knowledge_package",
                    "path": str(package_dir),
                    "filter": {
                        "protocol": "uds",
                        "direction": "response",
                        "grades": ["high", "medium"],
                    },
                },
            )
            self.assertGreater(len(seeds), 0)
            self.assertTrue(all(s.meta["direction"] == "ecu_to_tester" for s in seeds))
            self.assertTrue(all(s.meta["message_class_id"].startswith("uds_resp_") for s in seeds))

    def test_message_classes_whitelist_overrides_protocol_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")

            seeds = load_seed_messages(
                config_dir=tmp_path,
                seed_cfg={
                    "type": "knowledge_package",
                    "path": str(package_dir),
                    "filter": {
                        "message_classes": ["uds_req_001"],
                        "grades": ["high", "medium"],
                    },
                },
            )
            self.assertGreater(len(seeds), 0)
            self.assertTrue(all(s.meta["message_class_id"] == "uds_req_001" for s in seeds))

    def test_multi_protocol_package_requires_protocol_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")

            with self.assertRaises(ValueError) as ctx:
                load_seed_messages(
                    config_dir=tmp_path,
                    seed_cfg={
                        "type": "knowledge_package",
                        "path": str(package_dir),
                        "filter": {"direction": "request"},
                    },
                )
            self.assertIn("multiple protocols", str(ctx.exception))

    def test_empty_match_raises_with_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")

            with self.assertRaises(ValueError) as ctx:
                load_seed_messages(
                    config_dir=tmp_path,
                    seed_cfg={
                        "type": "knowledge_package",
                        "path": str(package_dir),
                        "filter": {"protocol": "lin", "direction": "request"},
                    },
                )
            self.assertIn("matched no seeds", str(ctx.exception))


def _payload_hex_from_meta(package_dir: Path, seed) -> str:
    bin_path = Path(seed.meta["source"])
    if bin_path.exists():
        return bin_path.read_bytes().hex()
    # Fallback (shouldn't happen for a freshly-built package)
    return seed.data.hex()


if __name__ == "__main__":
    unittest.main()
