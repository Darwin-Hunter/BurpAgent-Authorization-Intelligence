"""Regression tests for evidence integrity, model boundaries and adaptive behavior."""
import contextlib
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import authz54 as app
import authz_behavior as behavior
import authz_core as core
from benchmark_cases import _base, _observation


def structured_reply(payload, assessment="INSUFFICIENT_EVIDENCE"):
    rows = json.loads(payload["input"] if "input" in payload else payload["messages"][-1]["content"])["observations"]
    return json.dumps({"reviews": [{"observation_id": row["observation_id"], "assessment": assessment,
        "evidence_ids": [row["evidence"][0]["id"]], "check_ids": [row["checks"][0]["id"]]} for row in rows]})


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "Local Model"
        self.root.mkdir()
        self.case = core.write_synthetic_bundle(_base(), self.root / "case bundle")
        self.result = app.run_analysis(self.root, self.case)

    def tearDown(self):
        self.temp.cleanup()

    def test_offline_path_makes_no_inference_call(self):
        with mock.patch.object(behavior, "local_call", side_effect=AssertionError("network attempted")):
            result = app.run_analysis(self.root, self.case)
            app.doctor(self.root)
        self.assertEqual(result["model_review"]["calls"], 0)
        self.assertEqual(result["summary"]["independently_verified_findings"], 0)

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(core.CaseError):
                core.parse_json(raw)

    def test_case_rejects_secret_or_unrecognized_fields(self):
        doc = _base(); doc["authorization_header"] = "secret"
        with self.assertRaises(core.CaseError):
            core.validate_case(doc)

    def test_case_rejects_boolean_as_http_integer(self):
        doc = _base(); doc["observations"][1]["http_status"] = True
        with self.assertRaises(core.CaseError):
            core.validate_case(doc)

    def test_invalid_reference_is_rejected(self):
        doc = _base(); doc["observations"][1]["principal_id"] = "unknown"
        with self.assertRaises(core.CaseError):
            core.validate_case(doc)

    def test_traversal_and_windows_absolute_evidence_paths_rejected(self):
        for path in ("../secret.json", "/secret.json", "C:/secret.json", "folder\\secret.json", "a/./x.json"):
            doc = _base(); doc["evidence"] = [{"id": "E-policy", "kind": "policy", "sha256": "0" * 64, "path": path}]
            with self.subTest(path=path), self.assertRaises(core.CaseError):
                core.validate_case(doc)

    def test_symlink_evidence_is_not_followed(self):
        doc = core.load_case(self.case)
        ev = doc["evidence"][1]
        file = self.case.parent / ev["path"]
        target = self.root / "external.json"
        target.write_bytes(file.read_bytes()); file.unlink()
        try:
            file.symlink_to(target)
        except OSError as exc:
            self.skipTest("Host cannot create symlinks: " + type(exc).__name__)
        integrity = core.evidence_integrity(doc, self.case.parent)
        self.assertEqual(integrity[ev["id"]]["status"], "UNSAFE_PATH")

    def test_analyst_template_without_receipts_does_not_invent_findings(self):
        doc = _base(); doc["dataset"] = "analyst"
        result = core.analyze_case(doc)
        self.assertTrue(all(r["status"] == "INSUFFICIENT_EVIDENCE" for r in result["assessments"]))
        with self.assertRaises(core.CaseError):
            core.write_synthetic_bundle(doc, self.root / "should-not-exist")

    def test_feedback_replaces_vote_and_cannot_change_assessment(self):
        first = copy.deepcopy(self.result["assessments"])
        for _ in range(5):
            behavior.record_feedback(self.root, self.result, "O002", "CHECK_SHARING", 1)
        revised = app.run_analysis(self.root, self.case)
        entry = next(x for x in revised["plans"][0]["checks"] if x["id"] == "CHECK_SHARING")
        self.assertEqual(entry["feedback_samples"], 1)
        self.assertEqual(entry["adjustment"], 1)
        self.assertEqual(first, revised["assessments"])
        behavior.record_feedback(self.root, revised, "O002", "CHECK_SHARING", -1)
        again = app.run_analysis(self.root, self.case)
        self.assertEqual(next(c for c in again["plans"][0]["checks"] if c["id"] == "CHECK_SHARING")["adjustment"], -1)

    def test_baseline_ignores_feedback(self):
        behavior.record_feedback(self.root, self.result, "O002", "CHECK_SHARING", 1)
        result = app.run_analysis(self.root, self.case, adaptive=False)
        self.assertTrue(all(c["adjustment"] == 0 for c in result["plans"][0]["checks"]))

    def test_feedback_is_project_and_dataset_scoped(self):
        behavior.record_feedback(self.root, self.result, "O002", "CHECK_SHARING", 1)
        for key, value in (("project_id", "other-project"), ("dataset", "analyst")):
            other = copy.deepcopy(self.result); other[key] = value
            self.assertTrue(all(c["feedback_samples"] == 0 for p in behavior.build_plans(self.root, other) for c in p["checks"]))

    def test_feedback_is_bounded_across_reports(self):
        for i in range(10):
            changed = copy.deepcopy(self.result); changed["source_sha256"] = str(i).zfill(64)
            behavior.record_feedback(self.root, changed, "O002", "CHECK_SHARING", 1)
        result = app.run_analysis(self.root, self.case)
        check = next(c for c in result["plans"][0]["checks"] if c["id"] == "CHECK_SHARING")
        self.assertEqual(check["adjustment"], 2)
        self.assertEqual(check["feedback_samples"], 10)

    def test_unrelated_feedback_is_rejected(self):
        for oid, cid, rating in (("O001", "CHECK_SHARING", 1), ("O002", "CAPTURE_CONTROL", 1), ("O002", "CHECK_SHARING", True)):
            with self.assertRaises(core.CaseError):
                behavior.record_feedback(self.root, self.result, oid, cid, rating)

    def test_identity_dependency_precedes_effect_and_optional_checks(self):
        doc = _base(); doc["observations"][1].update(identity_verified=None, effect="unknown", effect_verified=None, effect_target_id=None)
        path = core.write_synthetic_bundle(doc, self.root / "incomplete")
        result = app.run_analysis(self.root, path)
        checks = result["plans"][0]["checks"]
        self.assertEqual(checks[0]["id"], "VERIFY_IDENTITY")
        self.assertLess(checks[0]["tier"], next(c["tier"] for c in checks if c["id"] == "CHECK_EFFECT"))

    def test_model_input_contains_no_project_paths_or_original_aliases(self):
        data, _ = behavior.model_input(self.result)
        encoded = json.dumps(data)
        for private in (str(self.root), "P001", "C000", "U001", "U002", "X001", "E-policy", "O002"):
            self.assertNotIn(private, encoded)
        self.assertNotIn("SUPPORTED_POLICY_VIOLATION", json.dumps(data["observations"]))

    def test_model_receives_full_contradictions_and_typed_conditions(self):
        doc = _base(); doc["observations"][1].update(identity_verified=None, denial_verified=True)
        path = core.write_synthetic_bundle(doc, self.root / "contradiction")
        result = app.run_analysis(self.root, path)
        data, _ = behavior.model_input(result)
        row = data["observations"][0]
        self.assertIn("CONTRADICTORY_EFFECT", row["conflicts"])
        self.assertIs(row["evidence_conditions"]["denial_verified"], True)

    def test_valid_model_is_advisory_and_disagreement_is_visible(self):
        before = copy.deepcopy(self.result["assessments"])
        model = behavior.review_model(self.result, client=lambda p, t: structured_reply(p))
        self.assertEqual(model["status"], "MODEL_STRUCTURE_VALID")
        self.assertEqual(model["calls"], 1)
        self.assertEqual(model["disagreement_count"], 1)
        self.assertEqual(self.result["assessments"], before)

    def test_invalid_model_output_retries_once_then_falls_back(self):
        model = behavior.review_model(self.result, client=lambda p, t: "not JSON")
        self.assertEqual(model["calls"], 2)
        self.assertEqual(model["status"], "MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK")

    def test_unicode_error_falls_back(self):
        model = behavior.review_model(self.result, client=lambda p, t: "\ud800")
        self.assertEqual(model["calls"], 2)
        self.assertIn("FALLBACK", model["status"])
        self.assertNotIn("\ud800", json.dumps(model))

    def test_connection_failure_has_one_call_and_no_output_loss(self):
        def fail(p, t):
            raise ConnectionError("no server")
        model = behavior.review_model(self.result, client=fail)
        self.assertEqual(model["calls"], 1)
        self.assertEqual(model["status"], "MODEL_CONNECTION_FAILED_OFFLINE_FALLBACK")

    def test_http_authentication_error_preserves_only_status(self):
        def fail(p, t):
            raise behavior.ModelHTTPError(401)
        model = behavior.review_model(self.result, client=fail)
        self.assertEqual(model["status"], "MODEL_HTTP_FAILED_OFFLINE_FALLBACK")
        self.assertEqual(model["http_status"], 401)
        self.assertIn("LM_API_TOKEN", model["help"])

    def test_model_unknown_and_duplicate_citations_are_rejected(self):
        data, _ = behavior.model_input(self.result)
        payload = behavior.make_payload(data)
        for key, value in (("evidence_ids", ["E-invented"]), ("check_ids", ["REPRODUCE", "REPRODUCE"]), ("observation_id", "O999")):
            reply = json.loads(structured_reply(payload)); reply["reviews"][0][key] = value
            with self.assertRaises(core.CaseError):
                behavior.validate_model_reply(json.dumps(reply), data)

    def test_model_cannot_skip_pending_dependency(self):
        doc = _base(); doc["observations"][1].update(identity_verified=None, effect="unknown", effect_verified=None)
        path = core.write_synthetic_bundle(doc, self.root / "dependency")
        data, _ = behavior.model_input(app.run_analysis(self.root, path))
        reply = json.loads(structured_reply(behavior.make_payload(data)))
        reply["reviews"][0]["check_ids"] = ["CHECK_EFFECT"]
        with self.assertRaises(core.CaseError):
            behavior.validate_model_reply(json.dumps(reply), data)

    def test_model_row_limit_reports_omissions(self):
        result = copy.deepcopy(self.result)
        probe = next(r for r in result["assessments"] if r["role"] == "probe")
        plan = result["plans"][0]
        for i in range(10):
            row = copy.deepcopy(probe); row["observation_id"] = f"P{i}"
            result["assessments"].append(row)
            p = copy.deepcopy(plan); p["observation_id"] = row["observation_id"]
            result["plans"].append(p)
        reviewed = behavior.review_model(result, client=lambda p, t: structured_reply(p))
        self.assertEqual(reviewed["sent_count"], 6)
        self.assertEqual(reviewed["not_sent_count"], 5)

    def test_baseline_and_augmented_model_inputs_share_evidence_facts(self):
        a, _ = behavior.model_input(self.result, augmented=False)
        b, _ = behavior.model_input(self.result, augmented=True)
        for row in b["observations"]:
            row.pop("check_guidance")
        self.assertEqual(a["observations"], b["observations"])
        self.assertNotIn("reference_guidance", a)
        self.assertIn("reference_guidance", b)

    def test_comparison_uses_one_snapshot_even_if_case_is_changed(self):
        captured = []
        def reviewer(result, **kwargs):
            captured.append(copy.deepcopy(result["assessments"]))
            self.case.write_text("{bad json}", encoding="utf-8")
            return {"status": "MOCK", "calls": 1}
        with mock.patch.object(app, "review_model", side_effect=reviewer):
            report = app.model_compare(self.root, self.case)
        self.assertEqual(captured[0], captured[1])
        self.assertIsNone(report["ground_truth_accuracy"])

    def test_failed_benchmark_returns_nonzero_and_saves_result(self):
        fake = {"schema": "burpagent-authz-benchmark-v54/1", "passed": False, "metrics": {}, "rows": []}
        with mock.patch.object(app, "run_benchmark", return_value=fake), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = app.main(["--root", str(self.root), "benchmark"])
        self.assertEqual(code, 1)
        self.assertTrue(list((self.root / "authz_v54" / "reports").glob("*.json")))

    def test_large_exported_report_is_readable_for_feedback(self):
        report = copy.deepcopy(self.result)
        # A valid expanded matrix can exceed the smaller input-case bound.
        report["matrix"] = [copy.deepcopy(report["matrix"][0]) for _ in range(5000)]
        for i, row in enumerate(report["matrix"]):
            row["principal_id"] = ("Principal" + str(i)).ljust(64, "x")
            row["object_id"] = ("Object" + str(i)).ljust(64, "x")
            row["tenant_id"] = "T" * 64
            row["object_tenant_id"] = "S" * 64
        paths = app.save_result(self.root, report)
        self.assertGreater(Path(paths["json"]).stat().st_size, core.MAX_BYTES)
        with contextlib.redirect_stdout(io.StringIO()):
            code = app.main(["--root", str(self.root), "feedback", "--result", paths["json"], "--observation", "O002", "--check", "REPRODUCE", "--rating", "useful"])
        self.assertEqual(code, 0)

    def test_native_lm_studio_http_adapter_with_local_stub(self):
        received = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append(payload)
                response = json.dumps({"output": [{"type": "reasoning", "content": "private reasoning ignored"},
                                                   {"type": "message", "content": structured_reply(payload)}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response))); self.end_headers(); self.wfile.write(response)
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with mock.patch.object(behavior, "URL", "http://127.0.0.1:" + str(server.server_port) + "/api/v1/chat"):
                report = behavior.review_model(self.result, transport="native")
            self.assertEqual(report["status"], "MODEL_STRUCTURE_VALID")
            self.assertIs(received[0]["store"], False)
            self.assertEqual(received[0]["reasoning"], "off")
            self.assertNotIn("private reasoning", json.dumps(report))
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)

    def test_redirect_handler_refuses_external_location(self):
        with self.assertRaises(core.CaseError):
            behavior.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "https://example.invalid")


if __name__ == "__main__":
    unittest.main()
