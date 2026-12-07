"""Timeout and recovery diagnostics use fake clients and clocks; no live model."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

import authz54 as app
import authz_behavior as behavior
from authz_core import write_synthetic_bundle
from authz_transport import ModelHTTPError
from benchmark_cases import _base, _observation


def valid_reply(payload):
    data = json.loads(payload["input"] if "input" in payload else payload["messages"][-1]["content"])
    row = data["observations"][0]
    first = min(row["checks"], key=lambda check: check["dependency_tier"])
    return json.dumps({"reviews": [{"observation_id": row["observation_id"],
                                   "assessment": "INSUFFICIENT_EVIDENCE",
                                   "evidence_ids": [row["evidence"][0]["id"]],
                                   "check_ids": [first["id"]]}]})


class TimeoutDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        doc = _base()
        doc["observations"].append(_observation("O003", "U003", role="probe"))
        path = write_synthetic_bundle(doc, self.root / "case")
        self.result = app.run_analysis(self.root, path, adaptive=False)

    def tearDown(self):
        self.temporary.cleanup()

    def test_direct_and_wrapped_timeout_have_timeout_diagnostics(self):
        for exception in (TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out"))):
            with self.subTest(kind=type(exception).__name__):
                client = mock.Mock(side_effect=exception)
                report = behavior.review_model(self.result, client=client)
                self.assertEqual(report["status"], "MODEL_TIMEOUT_OFFLINE_FALLBACK")
                self.assertEqual(report["stop_reason"], "TIMEOUT")
                self.assertEqual(report["attempts"][0]["status"], "TIMEOUT")
                self.assertEqual(report["row_results"][0]["status"], "TIMEOUT")
                self.assertEqual(report["calls"], 1)
                self.assertEqual(report["sent_count"], 1)
                self.assertEqual(report["failed_count"], 1)
                self.assertEqual(report["selected_not_attempted_count"], 1)
                self.assertIn("inference", report["help"])
                self.assertNotIn("Start LM Studio", report["help"])

    def test_partial_timeout_retains_completed_row(self):
        calls = []

        def client(payload, remaining):
            calls.append(payload)
            if len(calls) == 2:
                raise TimeoutError("timed out")
            return valid_reply(payload)

        report = behavior.review_model(self.result, client=client)
        self.assertEqual(report["status"], "MODEL_PARTIAL_OFFLINE_FALLBACK")
        self.assertEqual(report["stop_reason"], "TIMEOUT")
        self.assertEqual(report["reviewed_count"], 1)
        self.assertEqual(report["failed_count"], 1)
        self.assertEqual(report["sent_count"], 2)
        self.assertEqual(report["selected_not_attempted_count"], 0)
        self.assertEqual(report["row_results"][0]["status"], "STRUCTURE_VALID")
        self.assertEqual(report["row_results"][1]["status"], "TIMEOUT")

    def test_successful_http_recovery_keeps_history_without_current_http_error(self):
        def client(payload, remaining):
            if "messages" in payload:
                raise ModelHTTPError(404)
            return valid_reply(payload)

        report = behavior.review_model(self.result, client=client, transport="auto")
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["calls"], 3)
        self.assertNotIn("http_status", report)
        self.assertNotIn("help", report)
        self.assertEqual(report["attempts"][0]["http_status"], 404)
        self.assertEqual(report["row_results"][0]["http_status"], 404)
        self.assertTrue(report["row_results"][0]["http_recovered"])

    def test_partial_schema_failure_does_not_surface_recovered_http_error(self):
        native_calls = [0]

        def client(payload, remaining):
            if "messages" in payload:
                raise ModelHTTPError(404)
            native_calls[0] += 1
            return valid_reply(payload) if native_calls[0] == 1 else "not JSON"

        report = behavior.review_model(self.result, client=client, transport="auto")
        self.assertEqual(report["status"], "MODEL_PARTIAL_OFFLINE_FALLBACK")
        self.assertEqual(report["reviewed_count"], 1)
        self.assertEqual(report["failed_count"], 1)
        self.assertNotIn("http_status", report)
        self.assertNotIn("help", report)
        self.assertEqual(report["attempts"][0]["http_status"], 404)

    def test_timeout_replaces_recoverable_http_diagnosis(self):
        def client(payload, remaining):
            if "messages" in payload:
                raise ModelHTTPError(404)
            raise urllib.error.URLError(TimeoutError("timed out"))

        report = behavior.review_model(self.result, client=client, transport="auto")
        self.assertEqual(report["status"], "MODEL_TIMEOUT_OFFLINE_FALLBACK")
        self.assertEqual(report["stop_reason"], "TIMEOUT")
        self.assertNotIn("http_status", report)
        self.assertIn("inference", report["help"])
        self.assertEqual(report["attempts"][0]["http_status"], 404)

    def test_terminal_authentication_error_remains_current(self):
        report = behavior.review_model(self.result, client=mock.Mock(side_effect=ModelHTTPError(401)))
        self.assertEqual(report["status"], "MODEL_HTTP_FAILED_OFFLINE_FALLBACK")
        self.assertEqual(report["stop_reason"], "HTTP_FAILED")
        self.assertEqual(report["http_status"], 401)
        self.assertIn("LM_API_TOKEN", report["help"])
        self.assertEqual(report["calls"], 1)

    def test_late_valid_reply_is_retained_with_explicit_overrun(self):
        result = copy.deepcopy(self.result)
        result["assessments"] = [row for row in result["assessments"] if row["observation_id"] != "O003"]
        clock = [0.0]

        def client(payload, remaining):
            self.assertEqual(remaining, 1.0)
            clock[0] = 2.25
            return valid_reply(payload)

        with mock.patch.object(behavior.time, "monotonic", side_effect=lambda: clock[0]):
            report = behavior.review_model(result, timeout=1, client=client)
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["reviewed_count"], 1)
        self.assertTrue(report["deadline_overrun"])
        self.assertEqual(report["deadline_overrun_seconds"], 1.25)
        self.assertEqual(report["elapsed_seconds"], 2.25)
        self.assertEqual(report["time_budget_seconds"], 1)
        self.assertTrue(any("late valid replies are retained" in note for note in report["notes"]))

    def test_budget_exhaustion_skips_later_rows_and_retains_first(self):
        clock = [0.0]

        def client(payload, remaining):
            clock[0] = 2.0
            return valid_reply(payload)

        with mock.patch.object(behavior.time, "monotonic", side_effect=lambda: clock[0]):
            report = behavior.review_model(self.result, timeout=1, client=client)
        self.assertEqual(report["status"], "MODEL_PARTIAL_OFFLINE_FALLBACK")
        self.assertEqual(report["stop_reason"], "TIME_BUDGET_EXHAUSTED")
        self.assertEqual(report["calls"], 1)
        self.assertEqual(report["reviewed_count"], 1)
        self.assertEqual(report["failed_count"], 0)
        self.assertEqual(report["selected_not_attempted_count"], 1)
        self.assertEqual(report["not_sent_count"], 1)
        self.assertTrue(report["deadline_overrun"])
        self.assertIn("shared review budget", report["help"])

    def test_on_time_response_has_no_overrun(self):
        with mock.patch.object(behavior.time, "monotonic", return_value=0.0):
            report = behavior.review_model(self.result, timeout=1, client=lambda p, t: valid_reply(p))
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertFalse(report["deadline_overrun"])
        self.assertEqual(report["deadline_overrun_seconds"], 0.0)


if __name__ == "__main__":
    unittest.main()
