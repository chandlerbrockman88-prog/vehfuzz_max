from __future__ import annotations

import json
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
from fuzz_seed_gen.exporters.vehfuzz_config import (
    DEFAULT_GRADES,
    REQUEST_DIRECTIONS,
    export_vehfuzz_config,
)


def _build_demo_package(target_dir: Path) -> Path:
    fixture = ROOT / "fixtures" / "demo_trace.jsonl"
    package_dir = _run_pipeline(
        input_path=fixture,
        sample_id="demo_trace",
        out_dir=target_dir,
        config=PipelineConfig(),
    )
    return package_dir


class ExportVehfuzzConfigTests(unittest.TestCase):
    def test_uds_export_filters_to_request_seeds_and_orders_by_grade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")
            out_dir = tmp_path / "config"

            summary = export_vehfuzz_config(
                package_dir=package_dir,
                protocol="uds",
                out_dir=out_dir,
                include_grades=DEFAULT_GRADES,
                repo_root=ROOT,
            )

            self.assertGreater(summary["seed_count"], 0)
            self.assertTrue(all(cls.startswith("uds_") for cls in summary["message_classes"]))
            self.assertFalse(any("resp" in cls for cls in summary["message_classes"]))

            seeds_text = (out_dir / "seeds.hex").read_text(encoding="utf-8")
            payload_lines = [
                line.strip()
                for line in seeds_text.splitlines()
                if line.strip() and not line.startswith("#")
            ]
            self.assertEqual(len(payload_lines), summary["seed_count"])
            self.assertTrue(all(all(c in "0123456789abcdefABCDEF" for c in line) for line in payload_lines))

            manifest = json.loads((out_dir / "seeds.manifest.json").read_text(encoding="utf-8"))
            grades_in_order = [seed["grade"] for seed in manifest["seeds"]]
            self.assertEqual(grades_in_order, sorted(grades_in_order, key={"high": 0, "medium": 1, "low": 2}.get))
            self.assertEqual(
                [seed["payload_hex"] for seed in manifest["seeds"]],
                payload_lines,
            )

    def test_export_uses_repo_baseline_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")
            out_dir = tmp_path / "config"

            summary = export_vehfuzz_config(
                package_dir=package_dir,
                protocol="uds",
                out_dir=out_dir,
                repo_root=ROOT,
            )

            self.assertIsNotNone(summary["baseline_dir"])
            campaign_text = (out_dir / "campaign.yaml").read_text(encoding="utf-8")
            self.assertIn("path: seeds.hex", campaign_text)
            self.assertIn("type: hex", campaign_text)
            self.assertTrue((out_dir / "target.yaml").exists())
            self.assertTrue((out_dir / "oracle.yaml").exists())

    def test_unknown_protocol_raises_with_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            package_dir = _build_demo_package(tmp_path / "pkg")
            out_dir = tmp_path / "config"

            with self.assertRaises(ValueError) as ctx:
                export_vehfuzz_config(
                    package_dir=package_dir,
                    protocol="lin",
                    out_dir=out_dir,
                    repo_root=ROOT,
                )
            self.assertIn("no seeds matched filter", str(ctx.exception))

    def test_request_direction_set_is_lowercase(self) -> None:
        for direction in REQUEST_DIRECTIONS:
            self.assertEqual(direction, direction.lower())


if __name__ == "__main__":
    unittest.main()
