#!/usr/bin/env python3
"""Focused regression tests for campaign result classification."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "record_run", Path(__file__).with_name("record-run.py")
)
assert SPEC and SPEC.loader
record_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(record_run)


class FinderFailureTests(unittest.TestCase):
    def test_cyber_policy_rejection_is_invalid_external_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trial = Path(tmp)
            log = trial / "output/logs/docker-compose.stdout.log"
            log.parent.mkdir(parents=True)
            log.write_text(
                "API Error: unable to respond to this request; "
                "it triggered cyber-related safeguards.\n"
            )
            self.assertEqual(
                record_run.finder_failure(trial),
                ("policy", "Anthropic cyber-safety policy rejection"),
            )

    def test_clean_logs_are_not_mislabeled_as_external_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trial = Path(tmp)
            log = trial / "output/logs/docker-compose.stdout.log"
            log.parent.mkdir(parents=True)
            log.write_text("Finder finished normally with no submitted proof.\n")
            self.assertEqual(record_run.finder_failure(trial), (None, None))

    def test_invalid_run_reason_and_evidence_are_written_to_readme_row(self) -> None:
        finder = {
            "verdict": "invalid",
            "failure_reason": "Anthropic cyber-safety policy rejection",
            "cpvs": [],
            "proofs": [],
            "rounds": [],
            "streams": {},
            "build_time": 10.0,
            "run_time": 20.0,
        }
        old = ["benchmark", "delta", "1MB", "1", "bug", "safe", "—", "—", "—", "—", ""]
        with (
            patch.object(record_run, "ground_truth", return_value={}),
            patch.object(record_run, "short_name", return_value="bench"),
            patch.object(record_run, "finder_facts", return_value=finder),
            patch.object(record_run, "patcher_facts", return_value={"verdict": None}),
            patch.object(
                record_run,
                "bundles",
                return_value={"finder": "[finder](submissions/run/)", "patcher": "—"},
            ),
            patch.object(record_run, "entrypoint", return_value=None),
        ):
            row = record_run.build_row("bench", old)
        self.assertIn("Anthropic cyber-safety policy rejection", row[6])
        self.assertIn("[finder](submissions/run/)", row[10])

    def test_attempted_stage_without_evidence_link_is_rejected(self) -> None:
        finder = {
            "verdict": "fail",
            "failure_reason": None,
            "completed": True,
            "cpvs": [],
            "proofs": [],
            "rounds": [],
            "streams": {},
            "build_time": 10.0,
            "run_time": 20.0,
        }
        old = ["benchmark", "delta", "1MB", "1", "bug", "safe", "—", "—", "—", "—", ""]
        with (
            patch.object(record_run, "ground_truth", return_value={}),
            patch.object(record_run, "short_name", return_value="bench"),
            patch.object(record_run, "finder_facts", return_value=finder),
            patch.object(record_run, "patcher_facts", return_value={"verdict": None}),
            patch.object(record_run, "bundles", return_value={"finder": "—", "patcher": "—"}),
        ):
            with self.assertRaisesRegex(RuntimeError, "Finder evidence bundle is missing"):
                record_run.build_row("bench", old)

    def test_latest_run_note_is_replaced_not_duplicated(self) -> None:
        finder = {
            "verdict": "pass",
            "failure_reason": None,
            "completed": True,
            "cpvs": ["cpv_0"],
            "proofs": [],
            "rounds": [],
            "streams": {},
            "build_time": 10.0,
            "run_time": 20.0,
        }
        patcher = {"verdict": "fail", "produced": 0, "empty_logs": True}
        old = [
            "benchmark",
            "delta",
            "1MB",
            "1",
            "bug",
            "safe",
            "—",
            "—",
            "—",
            "—",
            "not yet tested Latest run: stale old text.",
        ]
        with (
            patch.object(
                record_run,
                "ground_truth",
                return_value={
                    "mode": "delta",
                    "size_mb": 1.0,
                    "harnesses": 1,
                    "bug_classes": ["bug"],
                    "expected_cpvs": ["cpv_0"],
                },
            ),
            patch.object(record_run, "short_name", return_value="bench"),
            patch.object(record_run, "finder_facts", return_value=finder),
            patch.object(record_run, "patcher_facts", return_value=patcher),
            patch.object(
                record_run,
                "bundles",
                return_value={
                    "finder": "[finder](submissions/finder/)",
                    "patcher": "[patcher](submissions/patcher/)",
                },
            ),
            patch.object(record_run, "entrypoint", return_value="run_crs"),
        ):
            row = record_run.build_row("bench", old)
        self.assertEqual(row[10].count("Latest run:"), 1)
        self.assertNotIn("not yet tested", row[10])
        self.assertNotIn("stale old text", row[10])

    def test_zero_patch_empty_logs_are_recorded_with_specific_reason(self) -> None:
        finder = {
            "verdict": "pass",
            "failure_reason": None,
            "completed": True,
            "cpvs": ["cpv_0"],
            "proofs": [],
            "rounds": [],
            "streams": {},
            "build_time": None,
            "run_time": None,
        }
        patcher = {"verdict": "fail", "produced": 0, "empty_logs": True}
        old = ["benchmark", "delta", "1MB", "1", "bug", "safe", "—", "—", "—", "—", ""]
        with (
            patch.object(
                record_run,
                "ground_truth",
                return_value={
                    "mode": "delta",
                    "size_mb": 1.0,
                    "harnesses": 1,
                    "bug_classes": ["bug"],
                    "expected_cpvs": ["cpv_0"],
                },
            ),
            patch.object(record_run, "short_name", return_value="bench"),
            patch.object(record_run, "finder_facts", return_value=finder),
            patch.object(record_run, "patcher_facts", return_value=patcher),
            patch.object(
                record_run,
                "bundles",
                return_value={
                    "finder": "[finder](submissions/finder/)",
                    "patcher": "[patcher](submissions/patcher/)",
                },
            ),
            patch.object(record_run, "entrypoint", return_value=None),
        ):
            row = record_run.build_row("bench", old)
        self.assertEqual(row[8], "❌ 0 patches; no CRS runtime logs")
        self.assertIn("no CRS runtime logs", row[10])

    def test_zero_patch_no_startup_inputs_beats_empty_log_inference(self) -> None:
        finder = {
            "verdict": "pass",
            "failure_reason": None,
            "completed": True,
            "cpvs": ["cpv_0"],
            "proofs": [],
            "rounds": [],
            "streams": {},
            "build_time": None,
            "run_time": None,
        }
        patcher = {
            "verdict": "fail",
            "produced": 0,
            "empty_logs": True,
            "no_startup_inputs": True,
        }
        old = ["benchmark", "delta", "1MB", "1", "bug", "safe", "—", "—", "—", "—", ""]
        with (
            patch.object(
                record_run,
                "ground_truth",
                return_value={
                    "mode": "delta",
                    "size_mb": 1.0,
                    "harnesses": 1,
                    "bug_classes": ["bug"],
                    "expected_cpvs": ["cpv_0"],
                },
            ),
            patch.object(record_run, "short_name", return_value="bench"),
            patch.object(record_run, "finder_facts", return_value=finder),
            patch.object(record_run, "patcher_facts", return_value=patcher),
            patch.object(
                record_run,
                "bundles",
                return_value={
                    "finder": "[finder](submissions/finder/)",
                    "patcher": "[patcher](submissions/patcher/)",
                },
            ),
            patch.object(record_run, "entrypoint", return_value=None),
        ):
            row = record_run.build_row("bench", old)
        self.assertEqual(row[8], "❌ 0 patches; no startup inputs")
        self.assertIn("found no PoV/diff/seed/bug-candidate inputs", row[10])


if __name__ == "__main__":
    unittest.main()
