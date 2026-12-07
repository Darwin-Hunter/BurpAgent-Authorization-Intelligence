"""Strict JSON diagnostics and explicit stateless semantic-retry context.

The real V5.4.2 log did not include the rejected retry text. These tests cover
known parser/adapter behaviors without claiming one caused that user run.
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

from authz54 import run_analysis
from authz_behavior import model_input
from authz_core import CaseError, STATUSES
from authz_transport import (ModelResponseError, ModelValidationError,
                             decode_model_response, make_payload, validate_model_reply)


class JsonDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="authz543-json-")
        self.addCleanup(self.temporary.cleanup)
        result = run_analysis(Path(self.temporary.name), PACKAGE / "examples" / "demo" / "case.json")
        data, _ = model_input(result)
        row = next(row for row in data["observations"]
                   if row["object_policy"] == "DENY" and row["observed_effect"] == "protected_read")
        self.data = copy.deepcopy(data)
        self.data["observations"] = [copy.deepcopy(row)]
        tier = min(check["dependency_tier"] for check in row["checks"])
        check = next(check["id"] for check in row["checks"] if check["dependency_tier"] == tier)
        self.proposal = {"observation_id": row["observation_id"], "assessment": "INSUFFICIENT_EVIDENCE",
                         "evidence_ids": [row["observation_evidence_ids"][0]], "check_ids": [check]}
        self.valid = json.dumps({"reviews": [self.proposal]})

    def diagnostic(self, raw):
        with self.assertRaises(ModelValidationError) as context:
            validate_model_reply(raw, self.data)
        error = context.exception
        self.assertEqual(error.code, "INVALID_JSON")
        result = error.diagnostic()
        self.assertIn("json_diagnostic", result)
        diagnostic = result["json_diagnostic"]
        self.assertEqual(diagnostic["offset_basis"], "normalized_json")
        self.assertEqual(diagnostic["offset_unit"], "characters")
        self.assertLessEqual(diagnostic["normalized_input_chars"], 256 * 1024)
        for key in ("offset", "line", "column"):
            self.assertTrue(diagnostic[key] is None or type(diagnostic[key]) is int)
        self.assertNotIn("snippet", diagnostic)
        self.assertNotIn("raw", diagnostic)
        return result

    def test_native_prompt_defines_both_permissions_for_expected_access(self):
        payload = make_payload(self.data, transport="native")
        prompt = payload["system_prompt"]
        self.assertIn("EXPECTED_ACCESS requires BOTH function_policy ALLOW and object_policy ALLOW", prompt)
        self.assertIn("verified bound protected effect", prompt)
        self.assertIn("function_policy ALLOW alone does not permit access", prompt)
        self.assertEqual(payload["reasoning"], "off")

    def test_retry_preserves_rejected_alias_proposal_without_injecting_an_answer(self):
        previous = copy.deepcopy(self.proposal)
        previous["assessment"] = "EXPECTED_ACCESS"
        original = copy.deepcopy(previous)
        feedback = {"code": "MODEL_CONSISTENCY", "field": "assessment", "issues": []}
        for transport in ("native", "structured"):
            with self.subTest(transport=transport):
                payload = make_payload(self.data, retry=True, transport=transport,
                                       feedback=feedback, previous_proposal=previous)
                data = json.loads(payload["input"] if "input" in payload else payload["messages"][-1]["content"])
                self.assertEqual(data["previous_proposal"], original)
                self.assertEqual(previous, original)
                self.assertEqual(set(data["previous_proposal"]), {"observation_id", "assessment", "evidence_ids", "check_ids"})
                self.assertEqual(set(data["allowed_assessments"]), STATUSES)
                enum = data["response_schema"]["properties"]["reviews"]["items"]["properties"]["assessment"]["enum"]
                self.assertEqual(set(enum), STATUSES)
                for key in ("expected_assessment", "target_assessment", "classifier_assessment", "corrected_assessment"):
                    self.assertNotIn(key, data)
                prompt = payload.get("system_prompt", payload.get("messages", [{}])[0].get("content", ""))
                self.assertIn("rejected model proposal, NOT evidence", prompt)
                self.assertIn("complete replacement response", prompt)

    def test_previous_proposal_must_match_the_same_schema_and_wire_aliases(self):
        variants = []
        for field, value in (("observation_id", "OTHER-OBSERVATION"), ("evidence_ids", ["OTHER-EVIDENCE"]),
                             ("check_ids", ["OTHER-CHECK"]), ("expected_assessment", "SUPPORTED_POLICY_VIOLATION")):
            proposal = copy.deepcopy(self.proposal)
            proposal[field] = value
            variants.append(proposal)
        for previous in variants:
            with self.subTest(previous=previous):
                with self.assertRaises(CaseError):
                    make_payload(self.data, retry=True, previous_proposal=previous)

    def test_previous_proposal_is_retry_only_and_not_inherited_from_input(self):
        with self.assertRaises(CaseError):
            make_payload(self.data, previous_proposal=self.proposal)
        data = copy.deepcopy(self.data)
        data["previous_proposal"] = {"target_assessment": "EXPECTED_ACCESS"}
        data["retry_feedback"] = {"target_assessment": "EXPECTED_ACCESS"}
        generated = json.loads(make_payload(data)["input"])
        self.assertNotIn("previous_proposal", generated)
        self.assertNotIn("retry_feedback", generated)

    def test_whole_bare_and_fenced_json_keep_the_exact_review_values(self):
        for raw in (self.valid, " \n" + self.valid + "\t", "```json\n" + self.valid + "\n```", "```\n" + self.valid + "\n```"):
            with self.subTest(wrapper=raw[:12]):
                self.assertEqual(validate_model_reply(raw, self.data), {"reviews": [self.proposal]})

    def test_syntax_diagnostic_has_bounded_character_position(self):
        raw = '{"reviews": }'
        diagnostic = self.diagnostic(raw)["json_diagnostic"]
        self.assertEqual(diagnostic["kind"], "SYNTAX_ERROR")
        self.assertEqual(diagnostic["reason"], "EXPECTED_VALUE")
        self.assertEqual(diagnostic["offset"], raw.index("}"))
        self.assertEqual(diagnostic["line"], 1)
        self.assertEqual(diagnostic["column"], raw.index("}") + 1)
        self.assertEqual(diagnostic["normalized_input_chars"], len(raw))
        self.assertEqual(diagnostic["framing"], "bare_json")

    def test_fenced_error_positions_refer_to_normalized_json_not_fence(self):
        body = '{\n  "reviews": }'
        diagnostic = self.diagnostic("```json\n" + body + "\n```")["json_diagnostic"]
        self.assertEqual(diagnostic["framing"], "json_fence")
        self.assertEqual(diagnostic["line"], 2)
        self.assertEqual(diagnostic["offset"], body.index("}"))
        self.assertEqual(diagnostic["normalized_input_chars"], len(body))

    def test_duplicate_key_diagnostic_does_not_expose_the_key_or_value(self):
        secret = "DO_NOT_COPY_SECRET_FIELD"
        raw = '{"' + secret + '":"DO_NOT_COPY_SECRET_VALUE","' + secret + '":2,"reviews":[]}'
        result = self.diagnostic(raw)
        diagnostic = result["json_diagnostic"]
        self.assertEqual(diagnostic["kind"], "DUPLICATE_KEY")
        self.assertEqual(diagnostic["reason"], "DUPLICATE_KEY")
        self.assertIsNone(diagnostic["offset"])
        serialized = json.dumps(result)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("DO_NOT_COPY_SECRET_VALUE", serialized)

    def test_nonfinite_constants_are_distinguished_and_never_repaired(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value):
                diagnostic = self.diagnostic('{"reviews":' + value + '}')["json_diagnostic"]
                self.assertEqual(diagnostic["kind"], "NON_FINITE_NUMBER")
                self.assertEqual(diagnostic["reason"], "NON_FINITE_NUMBER")
                self.assertIsNone(diagnostic["line"])

    def test_prose_and_multiple_objects_are_not_salvaged_by_brace_extraction(self):
        prose = "DO_NOT_ECHO_THIS_MODEL_EXPLANATION\n" + self.valid
        result = self.diagnostic(prose)
        self.assertEqual(result["json_diagnostic"]["reason"], "EXPECTED_VALUE")
        self.assertNotIn("DO_NOT_ECHO_THIS_MODEL_EXPLANATION", json.dumps(result))
        diagnostic = self.diagnostic(self.valid + "\n" + self.valid)["json_diagnostic"]
        self.assertEqual(diagnostic["reason"], "EXTRA_DATA")

    def test_trailing_comma_and_bom_are_reported_without_autocorrection(self):
        trailing = self.diagnostic(self.valid[:-1] + ",}")["json_diagnostic"]
        self.assertEqual(trailing["reason"], "EXPECTED_PROPERTY_NAME")
        bom = self.diagnostic("\ufeff" + self.valid)["json_diagnostic"]
        self.assertEqual(bom["reason"], "UNEXPECTED_BOM")

    def test_native_multiple_final_blocks_are_explicitly_ambiguous(self):
        for second in (self.valid, "", "MODEL_EXPLANATION_MUST_NOT_BE_COPIED"):
            with self.subTest(second_type="empty" if not second else "nonempty"):
                response = {"output": [{"type": "message", "content": self.valid},
                                       {"type": "message", "content": second}],
                            "stats": {"total_output_tokens": 32}}
                with self.assertRaises(ModelResponseError) as context:
                    decode_model_response(response, "native")
                self.assertEqual(context.exception.code, "MULTIPLE_FINAL_MESSAGES")
                self.assertEqual(context.exception.metadata["final_message_count"], 2)
                self.assertEqual(context.exception.metadata["output_tokens"], 32)
                self.assertNotIn("MODEL_EXPLANATION_MUST_NOT_BE_COPIED", str(context.exception))


if __name__ == "__main__":
    unittest.main()
