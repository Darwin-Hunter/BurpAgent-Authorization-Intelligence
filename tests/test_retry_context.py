"""Regression tests for the observed 5.4.2 semantic-retry sequence.

The supplied log records EXPECTED_ACCESS followed by INVALID_JSON for O002 and
O003. It does not contain the invalid raw answers or their token counts. The
malformed strings below reconstruct that failure class; they are not a replay
of the user's unavailable raw model text or evidence of token exhaustion.
All responses are scripted and no local or remote model is contacted.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

PACKAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE))

import authz_behavior as behavior
from authz54 import run_analysis
from authz_transport import ModelText


def wire_data(payload):
    if "input" in payload:
        return json.loads(payload["input"])
    return json.loads(next(message["content"] for message in reversed(payload["messages"])
                           if message["role"] == "user"))


def proposal_for(data, assessment):
    row = data["observations"][0]
    tier = min(check["dependency_tier"] for check in row["checks"])
    check = next(check["id"] for check in row["checks"] if check["dependency_tier"] == tier)
    return {"observation_id": row["observation_id"], "assessment": assessment,
            "evidence_ids": row["observation_evidence_ids"][:1], "check_ids": [check]}


def answer_for(data, assessment):
    return json.dumps({"reviews": [proposal_for(data, assessment)]})


class RetryContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="authz543-retry-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.result = run_analysis(self.root, PACKAGE / "examples/demo/case.json", adaptive=False)
        self.unchanged = copy.deepcopy(self.result)
        _, self.mapping = behavior.model_input(self.result)
        self.inverse = {alias: original for original, alias in self.mapping["observations"].items()}

    def one_probe(self):
        result = copy.deepcopy(self.result)
        result["assessments"] = [row for row in result["assessments"] if row["observation_id"] == "O002"]
        return result

    def run_observed_sequence(self, *, corrected_retry=False):
        requests = []
        original_proposals = {}
        first_assessments = {"O004": "INSUFFICIENT_EVIDENCE", "O002": "EXPECTED_ACCESS",
                             "O003": "EXPECTED_ACCESS", "O005": "EXPECTED_ACCESS", "O006": "DENIAL_OBSERVED"}

        def client(payload, remaining):
            self.assertIn("input", payload)
            self.assertEqual(payload["reasoning"], "off")
            self.assertGreater(remaining, 0)
            data = wire_data(payload)
            row = data["observations"][0]
            original = self.inverse[row["observation_id"]]
            requests.append((original, copy.deepcopy(data)))
            if "retry_feedback" in data:
                self.assertIn(original, {"O002", "O003"})
                self.assertEqual(data["previous_proposal"], original_proposals[original])
                self.assertEqual(set(data["previous_proposal"]),
                                 {"observation_id", "assessment", "evidence_ids", "check_ids"})
                self.assertEqual(data["retry_feedback"]["code"], "MODEL_CONSISTENCY")
                issues = data["retry_feedback"]["issues"]
                self.assertEqual([issue["code"] for issue in issues], ["EXPECTED_ACCESS_NOT_ALLOWED"])
                self.assertEqual(issues[0]["facts"], {"function_policy": "ALLOW", "object_policy": "DENY"})
                if corrected_retry:
                    return answer_for(data, "SUPPORTED_POLICY_VIOLATION")
                # Synthetic malformed text, not the unavailable user response.
                return '{"reviews":['
            self.assertNotIn("previous_proposal", data)
            proposal = proposal_for(data, first_assessments[original])
            original_proposals[original] = copy.deepcopy(proposal)
            return json.dumps({"reviews": [proposal]})

        report = behavior.review_model(self.result, client=client, transport="native")
        return report, requests, original_proposals

    def assert_private_classifier_fields_absent(self, value):
        forbidden = {"agrees_with_classifier", "classifier_verdict", "classifier_status",
                     "expected_assessment", "correct_assessment", "engine_verdict"}
        if isinstance(value, dict):
            self.assertFalse(forbidden.intersection(value))
            for child in value.values():
                self.assert_private_classifier_fields_absent(child)
        elif isinstance(value, list):
            for child in value:
                self.assert_private_classifier_fields_absent(child)

    def test_observed542_sequence_retains_three_successes_and_both_rejected_proposals(self):
        report, requests, originals = self.run_observed_sequence()
        self.assertEqual(report["status"], "MODEL_PARTIAL_OFFLINE_FALLBACK")
        self.assertEqual(report["calls"], 7)
        self.assertEqual(report["selected_count"], 5)
        self.assertEqual(report["sent_count"], 5)
        self.assertEqual(report["reviewed_count"], 3)
        self.assertEqual(report["failed_count"], 2)
        self.assertEqual(report["selected_not_attempted_count"], 0)
        self.assertEqual(report["structure_valid_count"], 5)
        self.assertEqual(report["consistency_checked_count"], 5)
        self.assertEqual(report["consistency_rejected_count"], 2)
        self.assertEqual(report["consistency_recovered_count"], 0)
        self.assertEqual(report["unresolved_consistency_count"], 2)
        self.assertEqual({review["observation_id"] for review in report["reviews"]}, {"O004", "O005", "O006"})
        for observation_id in ("O002", "O003"):
            row = next(row for row in report["row_results"] if row["observation_id"] == observation_id)
            self.assertEqual(row["status"], "SCHEMA_REJECTED")
            self.assertEqual(row["last_proposal"]["assessment"], "EXPECTED_ACCESS")
            self.assertEqual([attempt["status"] for attempt in row["attempts"]],
                             ["CONSISTENCY_REJECTED", "SCHEMA_REJECTED"])
            self.assertEqual(row["attempts"][0]["proposal"]["assessment"], "EXPECTED_ACCESS")
            self.assertEqual(row["attempts"][1]["validation_error"]["code"], "INVALID_JSON")
            self.assertEqual(row["attempts"][1]["output_limit_evidence"], "NOT_REPORTED")
            self.assertNotIn("proposal", row["attempts"][1])
        self.assertEqual(len(requests), 7)
        self.assertEqual(len(originals), 5)
        self.assertEqual(self.result, self.unchanged)

    def test_retry_context_uses_exact_aliases_and_clears_at_next_observation(self):
        _, requests, originals = self.run_observed_sequence()
        self.assertEqual([original for original, _ in requests],
                         ["O004", "O002", "O002", "O003", "O003", "O005", "O006"])
        for original, data in requests:
            self.assert_private_classifier_fields_absent(data)
            if "retry_feedback" in data:
                previous = data["previous_proposal"]
                self.assertEqual(previous, originals[original])
                self.assertEqual(previous["observation_id"], self.mapping["observations"][original])
                self.assertEqual(previous["evidence_ids"], [self.mapping["evidence"]["E-" + original]])
                encoded = json.dumps(previous)
                self.assertNotIn(original, encoded)
                self.assertNotIn("E-" + original, encoded)
            else:
                self.assertNotIn("previous_proposal", data)
        self.assertEqual(self.result, self.unchanged)

    def test_corrected_scripted_retry_is_accepted_without_erasing_initial_history(self):
        report, requests, _ = self.run_observed_sequence(corrected_retry=True)
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["calls"], 7)
        self.assertEqual(report["reviewed_count"], 5)
        self.assertEqual(report["consistency_recovered_count"], 2)
        self.assertEqual(report["unresolved_consistency_count"], 0)
        for observation_id in ("O002", "O003"):
            row = next(row for row in report["row_results"] if row["observation_id"] == observation_id)
            self.assertEqual(row["attempts"][0]["proposal"]["assessment"], "EXPECTED_ACCESS")
            self.assertEqual(row["attempts"][0]["consistency"]["status"], "ISSUES_FOUND")
            self.assertEqual(row["attempts"][1]["proposal"]["assessment"], "SUPPORTED_POLICY_VIOLATION")
            accepted = next(review for review in report["reviews"] if review["observation_id"] == observation_id)
            self.assertEqual(accepted["assessment"], "SUPPORTED_POLICY_VIOLATION")
        self.assertEqual(len(requests), 7)
        self.assertEqual(self.result, self.unchanged)

    def test_retry_may_choose_conservative_disagreement_without_forced_engine_label(self):
        count = 0

        def client(payload, remaining):
            nonlocal count
            count += 1
            data = wire_data(payload)
            self.assert_private_classifier_fields_absent(data)
            if count == 2:
                self.assertEqual(data["previous_proposal"]["assessment"], "EXPECTED_ACCESS")
            return answer_for(data, "EXPECTED_ACCESS" if count == 1 else "INSUFFICIENT_EVIDENCE")

        report = behavior.review_model(self.one_probe(), client=client, transport="native")
        self.assertEqual(report["calls"], 2)
        self.assertEqual(report["reviewed_count"], 1)
        self.assertEqual(report["consistency_recovered_count"], 1)
        self.assertEqual(report["reviews"][0]["assessment"], "INSUFFICIENT_EVIDENCE")
        self.assertFalse(report["reviews"][0]["agrees_with_classifier"])
        self.assertEqual(report["attempts"][0]["proposal"]["assessment"], "EXPECTED_ACCESS")

    def test_native_valid_json_at_or_above_requested_cap_remains_acceptable(self):
        for token_count in (1024, 1025):
            with self.subTest(token_count=token_count):
                def client(payload, remaining):
                    return ModelText(answer_for(wire_data(payload), "SUPPORTED_POLICY_VIOLATION"),
                                     {"output_tokens": token_count, "final_message_count": 1})

                report = behavior.review_model(self.one_probe(), tokens=1024, client=client, transport="native")
                self.assertEqual(report["calls"], 1)
                self.assertEqual(report["reviewed_count"], 1)
                self.assertEqual(report["attempts"][0]["output_limit_evidence"], "AT_REQUESTED_CAP_ONLY")
                self.assertEqual(report["attempts"][0]["status"], "STRUCTURE_VALID")

    def test_output_count_diagnostics_distinguish_below_cap_and_unknown_types(self):
        for token_count, expected in ((120, "BELOW_REQUESTED_CAP"), (None, "NOT_REPORTED"),
                                      (False, "NOT_REPORTED"), ("1024", "NOT_REPORTED")):
            with self.subTest(token_count=token_count):
                def client(payload, remaining):
                    return ModelText(answer_for(wire_data(payload), "SUPPORTED_POLICY_VIOLATION"),
                                     {"output_tokens": token_count})

                report = behavior.review_model(self.one_probe(), tokens=1024, client=client, transport="native")
                self.assertEqual(report["calls"], 1)
                self.assertEqual(report["reviewed_count"], 1)
                self.assertEqual(report["attempts"][0]["output_limit_evidence"], expected)

    def test_server_reported_length_is_distinct_from_inferred_token_cap(self):
        requests = []

        def client(payload, remaining):
            data = wire_data(payload)
            requests.append(data)
            self.assertNotIn("previous_proposal", data)
            answer = answer_for(data, "SUPPORTED_POLICY_VIOLATION")
            if len(requests) == 1:
                return ModelText(answer, {"finish_reason": "length", "output_tokens": 1024})
            return ModelText(answer, {"finish_reason": "stop", "output_tokens": 100})

        report = behavior.review_model(self.one_probe(), tokens=1024, client=client, transport="structured")
        self.assertEqual(report["calls"], 2)
        self.assertEqual(report["reviewed_count"], 1)
        self.assertEqual(report["attempts"][0]["output_limit_evidence"], "SERVER_REPORTED")
        self.assertEqual(report["attempts"][0]["validation_error"]["code"], "OUTPUT_LIMIT")
        self.assertEqual(report["attempts"][1]["output_limit_evidence"], "BELOW_REQUESTED_CAP")
        self.assertNotIn("proposal", report["attempts"][0])

    def test_invalid_json_stays_invalid_json_regardless_of_native_output_count(self):
        for token_count, expected in ((1024, "AT_REQUESTED_CAP_ONLY"), (18, "BELOW_REQUESTED_CAP"),
                                      (None, "NOT_REPORTED")):
            with self.subTest(token_count=token_count):
                def client(payload, remaining):
                    self.assertNotIn("previous_proposal", wire_data(payload))
                    return ModelText("This synthetic complete sentence is not a JSON object.",
                                     {"output_tokens": token_count})

                report = behavior.review_model(self.one_probe(), tokens=1024, client=client, transport="native")
                self.assertEqual(report["calls"], 2)
                self.assertEqual(report["reviewed_count"], 0)
                for attempt in report["attempts"]:
                    self.assertEqual(attempt["status"], "SCHEMA_REJECTED")
                    self.assertEqual(attempt["validation_error"]["code"], "INVALID_JSON")
                    self.assertEqual(attempt["output_limit_evidence"], expected)
                    self.assertNotIn("proposal", attempt)


if __name__ == "__main__":
    unittest.main()
