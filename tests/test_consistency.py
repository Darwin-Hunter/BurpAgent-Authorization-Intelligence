"""Independent consistency-rule tests, not model-accuracy or target tests."""
import copy
import json
import unittest

from authz_consistency import RULES_VERSION, check_model_consistency


def row():
    return {"observation_id": "AX1", "action": "read", "tenant_relation": "same_tenant",
            "function_policy": "ALLOW", "object_policy": "DENY", "policy_complete": True,
            "observed_effect": "protected_read", "http_status": 200,
            "evidence_conditions": {"session_valid": True, "identity_verified": True,
                "same_context": True, "object_binding_verified": True, "effect_target_matches": True,
                "effect_verified": True, "denial_verified": False},
            "evidence_gaps": [], "conflicts": [], "valid_control_count": 1,
            "observation_evidence_ids": ["RX-observation"],
            "evidence": [{"id": "RX-observation", "integrity": "MATCHED_RECORD", "roles": ["observation"]},
                         {"id": "RX-policy", "integrity": "MATCHED_RECORD", "roles": ["policy"]},
                         {"id": "RX-control", "integrity": "MATCHED_RECORD", "roles": ["control"]}]}


def review(assessment="SUPPORTED_POLICY_VIOLATION", citation="RX-observation"):
    return {"observation_id": "AX1", "assessment": assessment, "evidence_ids": [citation], "check_ids": ["REPRODUCE"]}


def denial_row():
    value = row()
    value.update(observed_effect="none", http_status=403, valid_control_count=0)
    value["evidence_conditions"].update(effect_verified=False, effect_target_matches=False, denial_verified=True)
    return value


def codes(result):
    return {issue["code"] for issue in result["issues"]}


class ConsistencyTests(unittest.TestCase):
    def assert_passes(self, proposal, facts):
        checked = check_model_consistency(proposal, facts)
        self.assertEqual(checked, {"status": "CHECKS_PASSED", "rules_version": RULES_VERSION, "issues": []})

    def test_user_failure_denial_with_protected_effect_and_policy_only_citation(self):
        checked = check_model_consistency(review("DENIAL_OBSERVED", "RX-policy"), row())
        self.assertEqual(checked["status"], "ISSUES_FOUND")
        self.assertTrue({"DENIAL_CONTRADICTS_RECORDED_EFFECT", "DENIAL_OUTCOME_UNCONFIRMED",
                         "OWN_OBSERVATION_CITATION_MISSING"} <= codes(checked))
        self.assertEqual(next(i for i in checked["issues"] if i["code"] == "DENIAL_CONTRADICTS_RECORDED_EFFECT")["kind"], "contradiction")

    def test_valid_supported_read_and_http403_protected_read(self):
        facts = row()
        for http_status in (200, 403, 500, None):
            with self.subTest(http_status=http_status):
                facts["http_status"] = http_status
                self.assert_passes(review(), facts)

    def test_valid_denial_does_not_need_success_effect_or_positive_control(self):
        self.assert_passes(review("DENIAL_OBSERVED"), denial_row())

    def test_repeated_valid_denial_is_stable_and_can_be_reproduced(self):
        proposal = review("DENIAL_OBSERVED")
        facts = denial_row()
        first = check_model_consistency(proposal, facts)
        for _ in range(3):
            self.assertEqual(check_model_consistency(proposal, facts), first)
        self.assertEqual(first["status"], "CHECKS_PASSED")

    def test_denial_is_allowed_under_allow_policy(self):
        facts = denial_row()
        facts["object_policy"] = "ALLOW"
        self.assert_passes(review("DENIAL_OBSERVED"), facts)

    def test_denial_can_disagree_with_classifier_under_unknown_missing_policy(self):
        facts = denial_row()
        facts.update(function_policy="UNKNOWN", object_policy="UNKNOWN",
                     evidence_gaps=["KNOWN_POLICY", "POLICY_RECORD", "AUTHORIZED_CONTROL"],
                     classifier_status="INSUFFICIENT_EVIDENCE")
        facts["evidence"] = [item for item in facts["evidence"] if "policy" not in item["roles"]]
        self.assert_passes(review("DENIAL_OBSERVED"), facts)

    def test_denial_ignores_only_policy_and_control_conflicts(self):
        facts = denial_row()
        facts["function_policy"] = "CONFLICT"
        facts["conflicts"] = ["POLICY_CONFLICT", "CONTROL_POLICY_CONFLICT", "CONFLICTING_CONTROL", "CONTROL_EVIDENCE_HASH_MISMATCH", "EVIDENCE_HASH_MISMATCH"]
        facts["evidence"][1]["integrity"] = "HASH_MISMATCH"
        self.assert_passes(review("DENIAL_OBSERVED"), facts)

    def test_denial_cannot_ignore_own_capture_conflicts(self):
        for code in ("CONFLICTING_CAPTURE", "CONTRADICTORY_EFFECT"):
            with self.subTest(code=code):
                facts = denial_row(); facts["conflicts"] = [code]
                self.assertIn("DEFINITE_CLAIM_WITH_CONFLICTS", codes(check_model_consistency(review("DENIAL_OBSERVED"), facts)))

    def test_denial_own_tampered_receipt_remains_relevant(self):
        facts = denial_row()
        facts["evidence"][0]["integrity"] = "HASH_MISMATCH"
        facts["conflicts"] = ["EVIDENCE_HASH_MISMATCH"]
        checked = check_model_consistency(review("DENIAL_OBSERVED"), facts)
        self.assertTrue({"CITED_OBSERVATION_RECORD_UNMATCHED", "DEFINITE_CLAIM_WITH_CONFLICTS"} <= codes(checked))

    def test_status_and_policy_denial_alone_do_not_prove_observed_denial(self):
        facts = denial_row()
        facts["evidence_conditions"]["denial_verified"] = None
        checked = check_model_consistency(review("DENIAL_OBSERVED"), facts)
        self.assertIn("DENIAL_OUTCOME_UNCONFIRMED", codes(checked))

    def test_policy_and_cross_tenant_alone_do_not_prove_violation(self):
        facts = row()
        facts.update(tenant_relation="cross_tenant", observed_effect="unknown", valid_control_count=0)
        facts["evidence_conditions"].update(effect_verified=None, effect_target_matches=None)
        checked = check_model_consistency(review(citation="RX-policy"), facts)
        self.assertTrue({"OWN_OBSERVATION_CITATION_MISSING", "PROTECTED_EFFECT_UNCONFIRMED",
                         "AUTHORIZED_CONTROL_UNCONFIRMED"} <= codes(checked))

    def test_allowed_cross_tenant_grant_is_not_forced_to_be_violation(self):
        facts = row(); facts.update(object_policy="ALLOW", tenant_relation="cross_tenant", valid_control_count=0)
        self.assert_passes(review("EXPECTED_ACCESS"), facts)

    def test_writes_need_verified_state_change_on_target(self):
        for action in ("create", "update", "delete", "invoke"):
            with self.subTest(action=action):
                facts = row(); facts.update(action=action, observed_effect="state_change")
                self.assert_passes(review(), facts)
                facts["observed_effect"] = "protected_read"
                self.assertIn("PROTECTED_EFFECT_UNCONFIRMED", codes(check_model_consistency(review(), facts)))

    def test_read_does_not_substitute_state_change_for_read_evidence(self):
        facts = row(); facts["observed_effect"] = "state_change"
        self.assertIn("PROTECTED_EFFECT_UNCONFIRMED", codes(check_model_consistency(review(), facts)))

    def test_definite_outcome_needs_own_matched_receipt(self):
        for assessment in ("DENIAL_OBSERVED", "EXPECTED_ACCESS", "SUPPORTED_POLICY_VIOLATION"):
            facts = denial_row() if assessment == "DENIAL_OBSERVED" else row()
            if assessment == "EXPECTED_ACCESS":
                facts["object_policy"] = "ALLOW"
            for citation in ("RX-policy", "RX-control"):
                with self.subTest(assessment=assessment, citation=citation):
                    self.assertIn("OWN_OBSERVATION_CITATION_MISSING", codes(check_model_consistency(review(assessment, citation), facts)))
            facts["evidence"][0]["integrity"] = "MISSING"
            self.assertIn("CITED_OBSERVATION_RECORD_UNMATCHED", codes(check_model_consistency(review(assessment), facts)))

    def test_unrecognized_or_wrong_citation_role_is_not_accepted(self):
        for roles in ([], ["policy"], ["unknown"], ["observation", "unknown"], "observation"):
            with self.subTest(roles=roles):
                facts = row(); facts["evidence"][0]["roles"] = roles
                self.assertIn("OWN_OBSERVATION_CITATION_MISSING", codes(check_model_consistency(review(), facts)))

    def test_different_observation_receipt_is_not_own_receipt(self):
        facts = row()
        facts["evidence"].append({"id": "RX-other", "integrity": "MATCHED_RECORD", "roles": ["observation"]})
        self.assertIn("OWN_OBSERVATION_CITATION_MISSING", codes(check_model_consistency(review(citation="RX-other"), facts)))

    def test_allow_and_violation_need_matching_policy_receipt(self):
        for assessment in ("EXPECTED_ACCESS", "SUPPORTED_POLICY_VIOLATION"):
            facts = row()
            if assessment == "EXPECTED_ACCESS": facts["object_policy"] = "ALLOW"
            facts["evidence"][1]["integrity"] = "MISSING"
            self.assertIn("POLICY_RECORD_UNCONFIRMED", codes(check_model_consistency(review(assessment), facts)))

    def test_one_known_deny_can_support_violation_with_other_level_unknown(self):
        facts = row(); facts.update(function_policy="DENY", object_policy="UNKNOWN")
        self.assert_passes(review(), facts)

    def test_expected_access_cannot_override_a_known_deny(self):
        self.assertIn("EXPECTED_ACCESS_NOT_ALLOWED", codes(check_model_consistency(review("EXPECTED_ACCESS"), row())))

    def test_violation_cannot_be_inferred_from_allow_or_unknown(self):
        for policy in ("ALLOW", "UNKNOWN"):
            facts = row(); facts["object_policy"] = policy
            self.assertIn("VIOLATION_WITHOUT_DENY_PREMISE", codes(check_model_consistency(review(), facts)))

    def test_bound_identity_context_require_actual_booleans(self):
        for field in ("session_valid", "identity_verified", "same_context", "object_binding_verified"):
            for value in (False, None, 1, "true"):
                with self.subTest(field=field, value=value):
                    facts = row(); facts["evidence_conditions"][field] = value
                    self.assertIn("OBSERVATION_CONTEXT_UNCONFIRMED", codes(check_model_consistency(review(), facts)))

    def test_effect_and_denial_flags_require_actual_booleans(self):
        for field in ("effect_verified", "effect_target_matches"):
            facts = row(); facts["evidence_conditions"][field] = 1
            self.assertIn("PROTECTED_EFFECT_UNCONFIRMED", codes(check_model_consistency(review(), facts)))
        facts = denial_row(); facts["evidence_conditions"]["denial_verified"] = 1
        self.assertIn("DENIAL_OUTCOME_UNCONFIRMED", codes(check_model_consistency(review("DENIAL_OBSERVED"), facts)))
        facts = row(); facts["evidence_conditions"]["denial_verified"] = 1
        self.assertIn("DENIAL_FLAG_TYPE_UNKNOWN", codes(check_model_consistency(review(), facts)))

    def test_control_count_cannot_be_true_or_a_numeric_string(self):
        for count in (0, True, "1", None, -1):
            facts = row(); facts["valid_control_count"] = count
            self.assertIn("AUTHORIZED_CONTROL_UNCONFIRMED", codes(check_model_consistency(review(), facts)))

    def test_all_definite_outcomes_respect_own_context_gaps(self):
        for assessment in ("DENIAL_OBSERVED", "EXPECTED_ACCESS", "SUPPORTED_POLICY_VIOLATION"):
            facts = denial_row() if assessment == "DENIAL_OBSERVED" else row()
            facts["evidence_gaps"] = ["VERIFIED_IDENTITY"]
            self.assertIn("DEFINITE_CLAIM_WITH_EVIDENCE_GAPS", codes(check_model_consistency(review(assessment), facts)))

    def test_conservative_model_disagreements_are_not_rewritten_or_flagged(self):
        for assessment in ("INSUFFICIENT_EVIDENCE", "CONFLICTING_EVIDENCE"):
            self.assert_passes(review(assessment, "RX-policy"), row())

    def test_checker_does_not_read_classifier_status(self):
        facts = row()
        for status in ("EXPECTED_ACCESS", "DENIAL_OBSERVED", "CONFLICTING_EVIDENCE", "anything"):
            facts["status"] = status; facts["classifier_status"] = status
            self.assert_passes(review(), facts)

    def test_results_are_bounded_typed_and_inputs_remain_unchanged(self):
        facts = row(); facts["conflicts"] = ["x" * 10000] * 400
        facts["evidence_conditions"]["identity_verified"] = {"text": "x" * 10000}
        proposal = review("DENIAL_OBSERVED", "RX-policy")
        before = copy.deepcopy((proposal, facts))
        checked = check_model_consistency(proposal, facts)
        self.assertEqual((proposal, facts), before)
        self.assertLess(len(json.dumps(checked)), 5000)
        self.assertNotIn("corrected_assessment", checked)
        self.assertNotIn("ground_truth", checked)
        for issue in checked["issues"]:
            self.assertEqual(set(issue), {"code", "kind", "field", "message", "facts"})
            self.assertIn(issue["kind"], {"contradiction", "unsupported_claim", "citation_gap"})
            self.assertRegex(issue["code"], r"^[A-Z][A-Z0-9_]+$")


if __name__ == "__main__":
    unittest.main()
