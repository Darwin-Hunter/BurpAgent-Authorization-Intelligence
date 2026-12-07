"""Model consistency diagnostics remain visible in every analyst-facing export."""
from __future__ import annotations

import contextlib
import copy
from html.parser import HTMLParser
import inspect
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

PACKAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE))

import authz54 as app
import authz_behavior as behavior
from authz_core import write_synthetic_bundle
from benchmark_cases import scenarios


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attributes):
        self.tags.append(tag)


class ConsistencyDisplayTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="authz542-display-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.case = write_synthetic_bundle(scenarios()[0]["doc"], self.root / "case")
        self.base = app.run_analysis(self.root, self.case)

    def model_result(self, recover=True):
        result = copy.deepcopy(self.base)
        calls = []

        def client(payload, timeout):
            data = json.loads(payload["input"])
            row = data["observations"][0]
            tier = min(check["dependency_tier"] for check in row["checks"])
            check = next(check["id"] for check in row["checks"] if check["dependency_tier"] == tier)
            bad = not calls or not recover
            answer = {"reviews": [{
                "observation_id": row["observation_id"],
                # The fixture records a protected read, so an observed-denial
                # proposal is inconsistent despite being structurally valid.
                "assessment": "DENIAL_OBSERVED" if bad else "SUPPORTED_POLICY_VIOLATION",
                "evidence_ids": [row["observation_evidence_ids"][0]],
                "check_ids": [check],
            }]}
            calls.append(payload)
            return json.dumps(answer)

        result["model_review"] = behavior.review_model(result, client=client, transport="native")
        self.assertEqual(len(calls), 2)
        return result

    def test_corrected_proposal_remains_visible_in_console_with_its_citation(self):
        result = self.model_result(recover=True)
        model = result["model_review"]
        self.assertEqual(model["consistency_recovered_count"], 1)
        text = app.render_text(result)
        first = model["attempts"][0]
        code = first["consistency"]["issues"][0]["code"]
        self.assertIn("Đề xuất đầu: DENIAL_OBSERVED", text)
        self.assertIn("Được nhận: SUPPORTED_POLICY_VIOLATION", text)
        self.assertIn(first["proposal"]["evidence_ids"][0], text)
        self.assertIn(code, text)
        self.assertIn("CONSISTENCY_REJECTED", text)
        self.assertIn("recovered=1", text)
        self.assertIn("unresolved=0", text)

    def test_corrected_proposal_has_human_readable_html_before_raw_json(self):
        result = self.model_result(recover=True)
        before = copy.deepcopy(result)
        output = app._html(result)
        visible = output.split('<details id="model-json">', 1)[0]
        model_section = visible.split('<section id="model-review">', 1)[1]
        self.assertIn('class="model-table"', model_section)
        self.assertIn("DENIAL_OBSERVED", model_section)
        self.assertIn("SUPPORTED_POLICY_VIOLATION", model_section)
        self.assertIn("CONSISTENCY_REJECTED", model_section)
        self.assertIn("STRUCTURE_VALID", model_section)
        self.assertIn(result["model_review"]["attempts"][0]["consistency"]["issues"][0]["code"], model_section)
        self.assertEqual(result, before)

    def test_unresolved_model_issue_does_not_become_a_record_conflict(self):
        result = self.model_result(recover=False)
        model = result["model_review"]
        self.assertEqual(result["summary"]["status_counts"]["CONFLICTING_EVIDENCE"], 0)
        self.assertEqual(model["unresolved_consistency_count"], 1)
        self.assertEqual(model["reviews"], [])
        text = app.render_text(result)
        self.assertIn("Mâu thuẫn trong bản ghi: 0", text)
        self.assertIn("Model consistency: ISSUES_REMAIN", text)
        self.assertIn("unresolved=1", text)
        self.assertIn("Được nhận: CHƯA CÓ", text)
        self.assertIn("reviewed=0/1 selected | sent=1 | failed=1", text)
        html = app._html(result)
        self.assertIn('id="record-counts"', html)
        self.assertIn('class="cards model-counts"', html)
        self.assertIn("MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK", html)
        self.assertIn("CHƯA CÓ KẾT QUẢ ĐƯỢC NHẬN", html)
        self.assertIn("DENIAL_OBSERVED", html)

    def test_markdown_and_saved_json_preserve_rejected_proposal_after_recovery(self):
        result = self.model_result(recover=True)
        paths = app.save_result(self.root, result)
        markdown = Path(paths["report_md"]).read_text(encoding="utf-8")
        stored = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        self.assertIn("## Qwen: cấu trúc và nhất quán", markdown)
        self.assertIn("Đề xuất nguyên trạng: DENIAL_OBSERVED", markdown)
        self.assertIn("SUPPORTED_POLICY_VIOLATION", markdown)
        issue = result["model_review"]["attempts"][0]["consistency"]["issues"][0]
        self.assertIn(issue["code"], markdown)
        self.assertIn("facts=", markdown)
        self.assertEqual(stored["model_review"]["attempts"][0]["proposal"],
                         result["model_review"]["attempts"][0]["proposal"])
        self.assertEqual(stored["model_review"]["attempts"][0]["proposal"]["assessment"], "DENIAL_OBSERVED")

    def test_unresolved_proposal_is_present_in_markdown(self):
        markdown = app._markdown(self.model_result(recover=False))
        self.assertIn("MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK", markdown)
        self.assertIn("ISSUES_REMAIN", markdown)
        self.assertIn("còn chưa giải quyết=1", markdown)
        self.assertIn("Đề xuất gần nhất, chưa được nhận:", markdown)
        self.assertIn("DENIAL_OBSERVED", markdown)

    def test_html_escapes_model_proposals_issues_facts_and_counters(self):
        result = self.model_result(recover=False)
        attack = '<script>alert("x")</script><img src=x onerror="alert(1)"><svg/onload=alert(2)>'
        model = result["model_review"]
        model["status"] = attack
        model["consistency_status"] = attack
        model["unresolved_consistency_count"] = attack
        for attempt in model["attempts"]:
            attempt["proposal"]["assessment"] = attack
            attempt["proposal"]["evidence_ids"] = [attack]
            attempt["proposal"]["check_ids"] = [attack]
            for issue in attempt["consistency"]["issues"]:
                issue.update(code=attack, kind=attack, field=attack, message=attack, facts={"value": attack})
        output = app._html(result)
        self.assertNotIn(attack, output)
        self.assertIn("&lt;script&gt;", output)
        self.assertIn("&lt;img", output)
        parsed = Tags()
        parsed.feed(output)
        self.assertNotIn("img", parsed.tags)
        self.assertNotIn("svg", parsed.tags)
        self.assertEqual(parsed.tags.count("script"), 1)  # The static matrix filter only.

    def test_analysis_and_comparison_default_to_native_transport(self):
        def fake_review(result, **kwargs):
            return {"status": "NOT_RUN", "transport_requested": kwargs["transport"],
                    "calls": 0, "reviews": [], "condition": "test"}

        with mock.patch.object(app, "review_model", side_effect=fake_review) as call:
            analyzed = app.run_analysis(self.root, self.case, use_model=True)
            self.assertEqual(analyzed["model_review"]["transport_requested"], "native")
            compared = app.model_compare(self.root, self.case)
        self.assertEqual(call.call_count, 3)
        self.assertEqual([trial["transport_requested"] for trial in compared["trials"]], ["native", "native"])

    def test_cli_analyze_default_routes_to_native(self):
        signature = inspect.signature(app.run_analysis)
        seen = []

        def capture(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            seen.append(bound.arguments["transport"])
            return self.base

        with mock.patch.object(app, "run_analysis", side_effect=capture), \
                mock.patch.object(app, "save_result", return_value={}), \
                contextlib.redirect_stdout(io.StringIO()):
            status = app.main(["--root", str(self.root), "analyze", "--case", str(self.case), "--use-model"])
        self.assertEqual(status, 0)
        self.assertEqual(seen, ["native"])

    def test_comparison_console_exposes_consistency_for_both_conditions(self):
        recovered = self.model_result(recover=True)["model_review"]
        unresolved = self.model_result(recover=False)["model_review"]
        recovered["condition"] = "baseline"
        unresolved["condition"] = "augmented"
        output = app.render_text({"schema": "burpagent-authz-model-compare-v54/1", "trials": [recovered, unresolved]})
        self.assertIn("Condition: baseline", output)
        self.assertIn("Condition: augmented", output)
        self.assertIn("Model consistency: CHECKS_PASSED", output)
        self.assertIn("Model consistency: ISSUES_REMAIN", output)
        self.assertIn("DENIAL_OBSERVED", output)


if __name__ == "__main__":
    unittest.main()
