"""Independent behavior expectations; expected labels are never inferred."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmark_cases import (ALLOWED, CONFLICT, DENIED, INSUFFICIENT, SUPPORTED,
                             run_benchmark, scenarios, score_rows)


class BenchmarkContractTests(unittest.TestCase):
    def test_answer_key_is_external_and_case_ids_are_opaque(self):
        suite = scenarios()
        self.assertGreaterEqual(len(suite), 24)
        identifiers = []
        for entry in suite:
            doc = entry["doc"]
            identifiers.append(doc["case_id"])
            self.assertRegex(doc["case_id"], r"^C\d{3}$")
            self.assertNotIn("expected", doc)
            self.assertNotIn("ground_truth", doc)
            self.assertNotIn("name", doc)
            self.assertNotIn("scenario", doc)
            self.assertEqual(doc["dataset"], "synthetic")
            self.assertEqual(doc["evidence"], [])
        self.assertEqual(len(identifiers), len(set(identifiers)))

    def test_cases_are_independent_mutable_documents(self):
        original = scenarios()
        before = copy.deepcopy(original[1]["doc"])
        original[0]["doc"]["policy"]["rules"][0]["actions"].append("invalid")
        self.assertEqual(original[1]["doc"], before)
        self.assertNotIn("invalid", scenarios()[0]["doc"]["policy"]["rules"][0]["actions"])

    def test_all_outcome_classes_have_authored_examples(self):
        statuses = {status for case in scenarios() for status in case["expected"].values()}
        self.assertEqual(statuses, {SUPPORTED, ALLOWED, DENIED, INSUFFICIENT, CONFLICT})

    def test_positive_abstention_counts_against_full_set_recall(self):
        rows = [
            {"ground_truth": "violation", "expected": SUPPORTED, "actual": SUPPORTED},
            {"ground_truth": "violation", "expected": INSUFFICIENT, "actual": INSUFFICIENT},
            {"ground_truth": "non_violation", "expected": ALLOWED, "actual": ALLOWED},
            {"ground_truth": "undetermined", "expected": CONFLICT, "actual": CONFLICT},
        ]
        scored = score_rows(rows)
        self.assertEqual(scored["recall_including_abstention"], 0.5)
        self.assertEqual(scored["expected_status_accuracy"], 1.0)
        self.assertEqual(scored["precision"], 1.0)
        self.assertEqual(scored["decision_coverage"], 0.5)
        self.assertEqual(scored["confusion"]["positive_abstentions"], 1)
        self.assertEqual(scored["confusion"]["false_negative_including_abstention"], 1)

    def test_false_positives_use_all_known_negative_examples(self):
        rows = [
            {"ground_truth": "non_violation", "expected": ALLOWED, "actual": SUPPORTED},
            {"ground_truth": "non_violation", "expected": DENIED, "actual": DENIED},
            {"ground_truth": "non_violation", "expected": INSUFFICIENT, "actual": INSUFFICIENT},
        ]
        scored = score_rows(rows)
        self.assertEqual(scored["false_positive_rate"], 0.333333)
        self.assertEqual(scored["confusion"]["false_positive"], 1)
        self.assertEqual(scored["confusion"]["true_negative"], 1)
        self.assertEqual(scored["confusion"]["negative_abstentions"], 1)
        self.assertIsNone(scored["recall_including_abstention"])

    def test_empty_metrics_do_not_fabricate_perfect_scores(self):
        scored = score_rows([])
        for key in ("precision", "recall_including_abstention", "false_positive_rate", "decision_coverage", "expected_status_accuracy"):
            self.assertIsNone(scored[key])

    def test_engine_matches_every_independent_status(self):
        report = run_benchmark()
        mismatches = [row for row in report["rows"] if not row["matches_expected"]]
        self.assertEqual(mismatches, [], json.dumps(mismatches, indent=2))
        self.assertTrue(report["passed"])
        self.assertFalse(report["model_evaluated"])
        self.assertEqual(report["independently_verified_findings"], 0)
        self.assertEqual(report["metrics"]["error_count"], 0)

    def test_function_and_object_authorization_failures_are_distinguished(self):
        from authz_core import analyze_case, load_case, write_synthetic_bundle

        suite = scenarios()
        with tempfile.TemporaryDirectory(prefix="authz54-category-test-") as directory:
            for index, expected_category in ((0, "BOLA"), (5, "BFLA")):
                with self.subTest(category=expected_category):
                    path = write_synthetic_bundle(suite[index]["doc"], Path(directory) / str(index))
                    report = analyze_case(load_case(path), base_dir=path.parent)
                    probe = next(item for item in report["assessments"] if item["observation_id"] == "O002")
                    self.assertEqual(probe["status"], SUPPORTED)
                    self.assertEqual(probe["category"], expected_category)

    def test_written_results_preserve_full_coverage_and_labels(self):
        with tempfile.TemporaryDirectory(prefix="authz54-benchmark-test-") as directory:
            report = run_benchmark(Path(directory))
            stored = json.loads((Path(directory) / "benchmark-results.json").read_text(encoding="utf-8"))
        self.assertEqual(report, stored)
        expected_count = sum(len(case["expected"]) for case in scenarios())
        self.assertEqual(report["metrics"]["assessment_count"], expected_count)
        self.assertEqual(len(report["rows"]), expected_count)
        self.assertLess(report["metrics"]["recall_including_abstention"], 1.0)
        self.assertGreater(report["metrics"]["confusion"]["positive_abstentions"], 0)


if __name__ == "__main__":
    unittest.main()
