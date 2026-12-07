"""V5.4.1 regressions for the observed model-reference validation failure.

The supplied user log reached JSON/reference validation on both attempts. It
does not identify a particular bad field, and does not establish truncation.
These tests exercise that failure class separately from length/reasoning cases.
No tests in this module call a live model or an external HTTP endpoint.
"""
from __future__ import annotations

import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

PACKAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE))

import authz_behavior as behavior
from authz54 import run_analysis


def input_data(payload):
    if "input" in payload:
        return json.loads(payload["input"])
    users = [item for item in payload["messages"] if item["role"] == "user"]
    return json.loads(users[-1]["content"])


def reply_document(data):
    observation = data["observations"][0]
    minimum_tier = min(item["dependency_tier"] for item in observation["checks"])
    check = next(item for item in observation["checks"] if item["dependency_tier"] == minimum_tier)
    return {"reviews": [{
        "observation_id": observation["observation_id"],
        "assessment": "INSUFFICIENT_EVIDENCE",
        "evidence_ids": [observation["evidence"][0]["id"]],
        "check_ids": [check["id"]],
    }]}


def good_reply(payload):
    return json.dumps(reply_document(input_data(payload)))


class FakeHTTPResponse:
    status = 200

    def __init__(self, document):
        self.stream = io.BytesIO(json.dumps(document).encode("utf-8"))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.stream.close()

    def read(self, length=-1):
        return self.stream.read(length)


class ModelRepairTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="authz541-model-repair-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        result = run_analysis(root, PACKAGE / "examples" / "demo" / "case.json")
        # Three distinct probe records are enough to demonstrate per-row
        # isolation and preservation of success around one failed row.
        probes = [row for row in result["assessments"] if row["role"] == "probe"][:3]
        self.assertEqual(len(probes), 3)
        selected_ids = {row["observation_id"] for row in probes}
        self.result = copy.deepcopy(result)
        self.result["assessments"] = [row for row in self.result["assessments"]
                                      if row["role"] != "probe" or row["observation_id"] in selected_ids]
        self.result["plans"] = [row for row in self.result["plans"] if row["observation_id"] in selected_ids]

    def one_row_input(self):
        data, _ = behavior.model_input(self.result)
        data = copy.deepcopy(data)
        data["observations"] = data["observations"][:1]
        return data

    def test_structured_wire_schema_is_tied_to_exact_single_observation(self):
        data = self.one_row_input()
        row = data["observations"][0]
        payload = behavior.make_payload(data, transport="structured")
        wire = input_data(payload)
        self.assertEqual(len(wire["observations"]), 1)
        response_format = payload["response_format"]
        self.assertEqual(response_format["type"], "json_schema")
        definition = response_format["json_schema"]
        self.assertTrue(definition["strict"])
        schema = definition["schema"]
        self.assertFalse(schema["additionalProperties"])
        reviews = schema["properties"]["reviews"]
        self.assertEqual((reviews["minItems"], reviews["maxItems"]), (1, 1))
        item = reviews["items"]
        self.assertFalse(item["additionalProperties"])
        self.assertEqual(set(item["required"]), {"observation_id", "assessment", "evidence_ids", "check_ids"})
        properties = item["properties"]
        self.assertEqual(properties["observation_id"]["enum"], [row["observation_id"]])
        evidence = properties["evidence_ids"]
        checks = properties["check_ids"]
        self.assertEqual((evidence["minItems"], evidence["maxItems"]), (1, 1))
        self.assertEqual((checks["minItems"], checks["maxItems"]), (1, 1))
        self.assertEqual(set(evidence["items"]["enum"]), {entry["id"] for entry in row["evidence"]})
        tier = min(entry["dependency_tier"] for entry in row["checks"])
        expected_checks = {entry["id"] for entry in row["checks"] if entry["dependency_tier"] == tier}
        self.assertEqual(set(checks["items"]["enum"]), expected_checks)

    def test_native_requests_also_contain_only_one_observation(self):
        seen = []

        def client(payload, timeout):
            self.assertIn("input", payload)
            self.assertNotIn("messages", payload)
            self.assertEqual(payload["reasoning"], "off")
            self.assertEqual(len(input_data(payload)["observations"]), 1)
            seen.append(payload)
            return good_reply(payload)

        report = behavior.review_model(self.result, client=client, transport="native")
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(len(seen), 3)
        self.assertEqual(report["reviewed_count"], 3)
        self.assertEqual(report["failed_count"], 0)
        self.assertEqual(report["sent_count"], 3)

    def test_cross_observation_evidence_has_precise_validation_error(self):
        full, _ = behavior.model_input(self.result)
        data = copy.deepcopy(full)
        data["observations"] = data["observations"][:1]
        permitted = {entry["id"] for entry in data["observations"][0]["evidence"]}
        foreign = next(entry["id"] for row in full["observations"][1:]
                       for entry in row["evidence"] if entry["id"] not in permitted)
        answer = reply_document(data)
        answer["reviews"][0]["evidence_ids"] = [foreign]
        with self.assertRaises(behavior.ModelValidationError) as context:
            behavior.validate_model_reply(json.dumps(answer), data)
        error = context.exception
        self.assertIn("evidence_ids", error.field)
        self.assertEqual(set(error.allowed), permitted)
        self.assertTrue(error.code)

    def test_duplicate_evidence_ids_are_rejected_without_silent_deduplication(self):
        data = self.one_row_input()
        answer = reply_document(data)
        value = answer["reviews"][0]["evidence_ids"][0]
        answer["reviews"][0]["evidence_ids"] = [value, value]
        with self.assertRaises(behavior.ModelValidationError) as context:
            behavior.validate_model_reply(json.dumps(answer), data)
        self.assertIn("evidence_ids", context.exception.field)

    def test_foreign_observation_id_is_not_rebound_to_requested_row(self):
        data = self.one_row_input()
        answer = reply_document(data)
        answer["reviews"][0]["observation_id"] = "O-UNREQUESTED"
        with self.assertRaises(behavior.ModelValidationError) as context:
            behavior.validate_model_reply(json.dumps(answer), data)
        self.assertIn("observation_id", context.exception.field)

    def test_repeated_bad_reference_receives_error_feedback_and_preserves_other_rows(self):
        sent = []
        by_wire_id = {}
        failed_wire_id = None

        def client(payload, timeout):
            nonlocal failed_wire_id
            data = input_data(payload)
            self.assertEqual(len(data["observations"]), 1)
            wire_id = data["observations"][0]["observation_id"]
            by_wire_id.setdefault(wire_id, []).append(data)
            if len(by_wire_id) == 2 and failed_wire_id is None:
                failed_wire_id = wire_id
            answer = reply_document(data)
            if wire_id == failed_wire_id:
                answer["reviews"][0]["evidence_ids"] = ["E-FOREIGN"]
            sent.append((wire_id, copy.deepcopy(data)))
            return json.dumps(answer)

        original = copy.deepcopy(self.result)
        report = behavior.review_model(self.result, client=client, transport="structured")
        self.assertEqual(self.result, original)
        self.assertEqual(report["status"], "MODEL_PARTIAL_OFFLINE_FALLBACK")
        self.assertEqual(report["reviewed_count"], 2)
        self.assertEqual(report["failed_count"], 1)
        self.assertEqual(report["selected_count"], 3)
        self.assertEqual(report["sent_count"], 3)
        self.assertEqual(report["not_sent_count"], 0)
        self.assertEqual(len(report["reviews"]), 2)
        self.assertEqual(report["calls"], 4)
        failed_attempts = by_wire_id[failed_wire_id]
        self.assertEqual(len(failed_attempts), 2)
        feedback = failed_attempts[1]["retry_feedback"]
        self.assertIn("evidence_ids", feedback["field"])
        allowed = {entry["id"] for entry in failed_attempts[1]["observations"][0]["evidence"]}
        self.assertEqual(set(feedback["allowed"]), allowed)
        self.assertTrue(feedback["code"])
        self.assertEqual(len(report["row_results"]), 3)
        retried = next(row for row in report["row_results"] if len(row["attempts"]) == 2)
        trace = [attempt for attempt in report["attempts"] if attempt["observation_id"] == retried["observation_id"]]
        self.assertTrue(trace[0]["response_sha256"])
        self.assertEqual(trace[0]["response_sha256"], trace[1]["response_sha256"])
        self.assertFalse(trace[0]["repeated_response"])
        self.assertTrue(trace[1]["repeated_response"])
        # A schema failure may not replace the deterministic analysis, even
        # when the other rows supplied structurally valid model opinions.
        self.assertEqual([row["status"] for row in self.result["assessments"]],
                         [row["status"] for row in original["assessments"]])

    def test_retry_can_recover_only_the_failed_row(self):
        calls = []

        def client(payload, timeout):
            data = input_data(payload)
            answer = reply_document(data)
            if not calls:
                answer["reviews"][0]["check_ids"] = ["CHECK-NOT-SUPPLIED"]
            calls.append(data)
            return json.dumps(answer)

        report = behavior.review_model(self.result, client=client, transport="structured")
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["reviewed_count"], 3)
        self.assertEqual(report["calls"], 4)
        self.assertEqual(calls[0]["observations"], calls[1]["observations"])
        self.assertIn("check_ids", calls[1]["retry_feedback"]["field"])

    def test_reasoning_only_native_envelope_is_not_read_as_final_answer(self):
        secret = "REASONING_TEXT_MUST_NOT_BE_PARSED_AS_A_FINAL_REVIEW"
        with self.assertRaises(behavior.ModelResponseError) as context:
            behavior.decode_model_response({"output": [{"type": "reasoning", "content": secret}]}, "native")
        self.assertEqual(context.exception.code, "REASONING_ONLY")
        self.assertNotIn(secret, str(context.exception))

    def test_reasoning_only_compat_envelope_is_not_read_as_final_answer(self):
        secret = "REASONING_TEXT_MUST_NOT_BE_PARSED_AS_A_FINAL_REVIEW"
        document = {"choices": [{"message": {"role": "assistant", "content": None,
                                              "reasoning_content": secret}, "finish_reason": "stop"}]}
        with self.assertRaises(behavior.ModelResponseError) as context:
            behavior.decode_model_response(document, "structured")
        self.assertEqual(context.exception.code, "REASONING_ONLY")
        self.assertNotIn(secret, str(context.exception))

    def test_final_message_is_preserved_without_copying_reasoning(self):
        final = json.dumps(reply_document(self.one_row_input()))
        secret = "HIDDEN_REASONING_MARKER"
        native = behavior.decode_model_response({"output": [
            {"type": "reasoning", "content": secret}, {"type": "message", "content": final}]}, "native")
        compat = behavior.decode_model_response({"choices": [{"message": {
            "role": "assistant", "content": final, "reasoning_content": secret}, "finish_reason": "stop"}]}, "structured")
        for parsed in (native, compat):
            self.assertEqual(str(parsed), final)
            self.assertNotIn(secret, json.dumps(parsed.metadata))
            self.assertTrue(parsed.metadata["reasoning_present"])

    def test_native_tool_call_envelopes_cannot_hide_behind_a_valid_final_message(self):
        final = json.dumps(reply_document(self.one_row_input()))
        for kind in ("tool_call", "invalid_tool_call"):
            with self.subTest(output_type=kind):
                document = {"output": [
                    {"type": "message", "content": final},
                    {"type": kind, "name": "unrequested-tool", "arguments": "{}"},
                ]}
                with self.assertRaises(behavior.ModelResponseError) as context:
                    behavior.decode_model_response(document, "native")
                self.assertTrue(context.exception.code)

    def test_nonfinal_compat_finish_reasons_reject_even_valid_json_content(self):
        final = json.dumps(reply_document(self.one_row_input()))
        for reason in ("content_filter", "tool_calls", "function_call"):
            with self.subTest(finish_reason=reason):
                document = {"choices": [{
                    "message": {"role": "assistant", "content": final},
                    "finish_reason": reason,
                }]}
                with self.assertRaises(behavior.ModelResponseError) as context:
                    behavior.decode_model_response(document, "structured")
                self.assertTrue(context.exception.code)

    def test_finish_reason_length_causes_retry_even_when_json_happens_to_close(self):
        calls = []

        def client(payload, timeout):
            data = input_data(payload)
            calls.append(data)
            final = good_reply(payload)
            return behavior.ModelText(final, {"finish_reason": "length" if len(calls) == 1 else "stop"})

        report = behavior.review_model(self.result, client=client, transport="structured")
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["calls"], 4)
        self.assertEqual(report["reviewed_count"], 3)
        self.assertTrue(calls[1]["retry_feedback"]["code"])

    def test_unsupported_compat_endpoint_falls_back_to_native_and_stays_native(self):
        requested = []

        def open_request(request, timeout):
            payload = json.loads(request.data)
            requested.append(request.full_url)
            if request.full_url.endswith("/v1/chat/completions"):
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b"unsupported endpoint"))
            self.assertTrue(request.full_url.endswith("/api/v1/chat"))
            self.assertEqual(payload["reasoning"], "off")
            return FakeHTTPResponse({"output": [{"type": "message", "content": good_reply(payload)}]})

        opener = mock.Mock()
        opener.open.side_effect = open_request
        with mock.patch.object(behavior.urllib.request, "build_opener", return_value=opener):
            report = behavior.review_model(self.result, transport="auto")
        self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(report["reviewed_count"], 3)
        self.assertEqual(len(requested), 4)
        self.assertTrue(requested[0].endswith("/v1/chat/completions"))
        self.assertTrue(all(url.endswith("/api/v1/chat") for url in requested[1:]))

    def test_authentication_failure_never_falls_back_to_another_transport(self):
        requested = []

        def open_request(request, timeout):
            requested.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"unauthorized"))

        opener = mock.Mock()
        opener.open.side_effect = open_request
        with mock.patch.object(behavior.urllib.request, "build_opener", return_value=opener):
            report = behavior.review_model(self.result, transport="auto")
        self.assertTrue(requested)
        self.assertTrue(all(url.endswith("/v1/chat/completions") for url in requested))
        self.assertEqual(report["reviewed_count"], 0)
        self.assertEqual(report["reviews"], [])
        self.assertIn("FALLBACK", report["status"])


if __name__ == "__main__":
    unittest.main()
