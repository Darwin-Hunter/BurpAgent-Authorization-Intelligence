"""BurpAgent Authorization Intelligence Core: local CLI and report exports."""
from __future__ import annotations

import argparse
import copy
import csv
from datetime import datetime, timezone
import html
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

from authz_core import (VERSION, CASE_SCHEMA, REPORT_SCHEMA, MAX_BYTES, CaseError, analyze_case,
                        canonical, digest, load_case, read_json, parse_json, validate_case)
from authz_behavior import (MODEL, URL, NoRedirect, build_plans, data_dir,
                            record_feedback, review_model)

DEFAULT_ROOT = Path.home() / "Downloads" / "Local Model"
PACKAGE = Path(__file__).resolve().parent
MAX_REPORT_BYTES = 128 * 1024 * 1024
LABELS = {
    "SUPPORTED_POLICY_VIOLATION": "Vi phạm được bản ghi hỗ trợ",
    "EXPECTED_ACCESS": "Truy cập phù hợp chính sách",
    "DENIAL_OBSERVED": "Đã ghi nhận từ chối",
    "INSUFFICIENT_EVIDENCE": "Chưa đủ bằng chứng",
    "CONFLICTING_EVIDENCE": "Bằng chứng mâu thuẫn",
}


def run_analysis(root, case_path, use_model=False, adaptive=True, model=MODEL, tokens=1024, timeout=180, transport="native"):
    path = Path(case_path)
    if path.is_symlink() or not path.is_file():
        raise CaseError("Expected a regular case JSON file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise CaseError("Case JSON exceeds size limit")
    doc = validate_case(parse_json(raw))
    result = analyze_case(doc, path.parent)
    result["created_at_utc"] = datetime.now(timezone.utc).isoformat()
    result["case_file_sha256"] = digest(raw)
    result["adaptive"] = bool(adaptive)
    result["plans"] = build_plans(root, result, adaptive=adaptive)
    result["model_review"] = review_model(result, model=model, tokens=tokens, timeout=timeout, transport=transport) if use_model else {
        "status": "NOT_RUN", "model": model, "calls": 0, "reviews": [],
        "transport_requested": transport, "consistency_status": "NOT_CHECKED",
        "selected_count": 0, "sent_count": 0, "reviewed_count": 0, "failed_count": 0,
        "selected_not_attempted_count": 0,
        "not_sent_count": sum(row["role"] == "probe" for row in result["assessments"]),
        "structure_valid_count": 0, "consistency_checked_count": 0,
        "consistency_rejected_count": 0, "consistency_recovered_count": 0,
        "unresolved_consistency_count": 0,
        "notes": ["Offline analysis used the deterministic classifier; Qwen has not been contacted."]}
    return result


def create_demo(root):
    directory = data_dir(root) / "cases"
    if directory.is_symlink():
        raise CaseError("Unsafe cases directory")
    directory.mkdir(exist_ok=True)
    target = directory / ("demo-" + str(time.time_ns()))
    source = PACKAGE / "examples" / "demo"
    if not (source / "case.json").is_file():
        raise CaseError("Packaged demo not found; verify the release manifest")
    shutil.copytree(source, target)
    return target / "case.json"


def run_benchmark(root):
    from benchmark_cases import run_benchmark as evaluate
    # Fixtures and answer key are evaluated offline, never sent to Qwen.
    return evaluate()


def model_compare(root, case_path, model=MODEL, tokens=1024, timeout=180, transport="native"):
    base = run_analysis(root, case_path, adaptive=False)
    augmented = copy.deepcopy(base)
    augmented["adaptive"] = True
    augmented["plans"] = build_plans(root, augmented, adaptive=True)
    first = review_model(base, model=model, tokens=tokens, timeout=timeout, augmented=False, transport=transport)
    second = review_model(augmented, model=model, tokens=tokens, timeout=timeout, augmented=True, transport=transport)
    return {"schema": "burpagent-authz-model-compare-v54/1", "version": VERSION,
            "created_at_utc": datetime.now(timezone.utc).isoformat(), "source_sha256": base["source_sha256"],
            "dataset": base["dataset"], "model": model, "trials": [first, second],
            "ground_truth_accuracy": None, "independently_verified_findings": 0,
            "limits": ["Two conditions on one case are a diagnostic comparison, not an accuracy benchmark.",
                       "Each arm reviews up to six probes separately, with at most two attempts per probe within its shared timeout budget.",
                       "Both arms receive the same structural evidence facts. Augmented adds guidance and analyst preference ranking.",
                       "The inputs contain rule-derived evidence diagnostics and check options, so this is assisted prompt comparison, not independent model classification.",
                       "Agreement with the classifier is not independent ground truth; latency is descriptive."]}


def doctor(root, check_model=False):
    root = Path(root).resolve()
    result = {"version": VERSION, "python": sys.version.split()[0], "python_supported": sys.version_info >= (3, 10),
              "root": str(root), "root_exists": root.is_dir(), "tkinter_available": importlib.util.find_spec("tkinter") is not None,
              "legacy_v53_bundled": (PACKAGE / "legacy53" / "adaptive53.py").is_file(),
              "previous_modules_present": {n: (root / n).is_file() for n in ("unified_v50.py", "unified_v511.py", "unified_v52.py", "unified_v521.py")},
              "native_model_endpoint": URL, "model_server": "NOT_CONTACTED", "target_requests": 0,
              "memory_exists": (root / "authz_v54" / "memory.sqlite3").is_file()}
    if check_model:
        import os
        headers = {"Accept": "application/json"}
        if os.environ.get("LM_API_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["LM_API_TOKEN"]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request("http://127.0.0.1:1234/api/v1/models", headers=headers)
        try:
            with opener.open(request, timeout=5) as response:
                # Reachability is not inference readiness or model correctness.
                result["model_server"] = "HTTP_" + str(response.status)
                result["model_list_response_bytes"] = len(response.read(1024 * 1024))
        except (OSError, urllib.error.URLError, CaseError) as exc:
            result["model_server"] = "UNREACHABLE_OR_UNAUTHORIZED"
            result["error_kind"] = type(exc).__name__
    return result


def _model_display_rows(model):
    """Project the preserved trace for display without rewriting proposals."""
    indexed = {}
    for row in model.get("row_results", []):
        indexed[row["observation_id"]] = row
    all_attempts = model.get("attempts", [])
    for attempt in all_attempts:
        indexed.setdefault(attempt.get("observation_id", "?"), {})
    accepted = {row["observation_id"]: row for row in model.get("reviews", [])}
    for observation_id in accepted:
        indexed.setdefault(observation_id, {})
    display = []
    for observation_id, row in indexed.items():
        attempts = [a for a in all_attempts if a.get("observation_id") == observation_id]
        if not attempts and isinstance(row.get("attempts"), list):
            attempts = row["attempts"]
        proposals = [a["proposal"] for a in attempts if isinstance(a.get("proposal"), dict)]
        last = row.get("last_proposal")
        if not isinstance(last, dict):
            last = proposals[-1] if proposals else None
        final = accepted.get(observation_id)
        if last is None and final is not None:
            last = final
        initial = proposals[0] if proposals else last
        consistency = row.get("consistency")
        if not isinstance(consistency, dict):
            consistency = next((a["consistency"] for a in reversed(attempts)
                                if isinstance(a.get("consistency"), dict)), {})
        codes = []
        for check in [a.get("consistency", {}) for a in attempts] + [consistency]:
            for issue in check.get("issues", []):
                code = issue.get("code", "UNKNOWN_ISSUE")
                if code not in codes:
                    codes.append(code)
        display.append({"observation_id": observation_id,
                        "row_status": row.get("status", "STRUCTURE_VALID" if final else "NOT_ATTEMPTED"),
                        "initial": initial, "last": last, "accepted": final,
                        "consistency_status": consistency.get("status", (final or {}).get("consistency_status", "NOT_CHECKED")),
                        "issue_codes": codes, "attempts": attempts})
    return display


def _proposal_text(proposal):
    if not isinstance(proposal, dict):
        return "Chưa có đề xuất qua kiểm tra cấu trúc"
    return (str(proposal.get("assessment", "?"))
            + " | evidence=" + ", ".join(str(x) for x in proposal.get("evidence_ids", []))
            + " | check=" + ", ".join(str(x) for x in proposal.get("check_ids", [])))


def _attempt_diagnostic_lines(attempt):
    """Render only typed counters and allowlisted structural JSON diagnostics.

    No response snippets, parser prose or raw model text are accepted here.
    Usage counts are displayed as reported; this formatter never infers a
    cutoff from their equality to a requested cap or from a JSON error offset.
    """
    lines = []
    metadata = attempt.get("response_metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    def counter(value):
        return value if type(value) is int and 0 <= value < 100000000 else None

    counts = (("input_tokens", counter(metadata.get("input_tokens"))),
              ("output_tokens", counter(metadata.get("output_tokens"))),
              ("requested_output_tokens", counter(attempt.get("requested_output_tokens"))))
    if any(value is not None for _, value in counts):
        lines.append("Tokens: " + " | ".join(
            key + "=" + (str(value) if value is not None else "NOT_REPORTED") for key, value in counts))

    limit_messages = {
        "SERVER_REPORTED": "Server báo kết thúc vì giới hạn output (finish_reason=length).",
        "AT_REQUESTED_CAP_ONLY": "Số output token chạm/vượt mức yêu cầu; đây là dấu hiệu, chưa xác nhận phản hồi bị cắt.",
        "BELOW_REQUESTED_CAP": "Số output token thấp hơn mức yêu cầu; số đếm này chưa chứng minh phản hồi hoàn chỉnh.",
        "NOT_REPORTED": "Chưa có dữ liệu server đủ để đánh giá việc chạm giới hạn output.",
    }
    limit = attempt.get("output_limit_evidence")
    if isinstance(limit, str) and limit in limit_messages:
        lines.append("output_limit_evidence=" + limit + " | " + limit_messages[limit])

    validation = attempt.get("validation_error")
    diagnostic = validation.get("json_diagnostic") if isinstance(validation, dict) else None
    if not isinstance(diagnostic, dict):
        return lines
    kinds = {"SYNTAX_ERROR", "DUPLICATE_KEY", "NON_FINITE_NUMBER", "DEPTH_LIMIT", "VALUE_LIMIT"}
    reasons = {"EXPECTED_VALUE", "EXPECTED_PROPERTY_NAME", "EXPECTED_COLON", "EXPECTED_COMMA",
               "UNTERMINATED_STRING", "INVALID_CONTROL_CHARACTER", "INVALID_ESCAPE",
               "INVALID_UNICODE_ESCAPE", "EXTRA_DATA", "OTHER_SYNTAX", "UNEXPECTED_BOM"} | kinds
    parts = []
    for key, allowed in (("kind", kinds), ("reason", reasons)):
        value = diagnostic.get(key)
        if isinstance(value, str) and value in allowed:
            parts.append(key + "=" + value)
    for key in ("line", "column", "offset", "normalized_input_chars"):
        value = counter(diagnostic.get(key))
        if value is not None and (key not in {"line", "column"} or value > 0):
            parts.append(key + "=" + str(value))
    if diagnostic.get("framing") in ("bare_json", "json_fence", "plain_fence"):
        parts.append("framing=" + diagnostic["framing"])
    if diagnostic.get("offset_basis") == "normalized_json":
        parts.append("offset_basis=normalized_json")
    if diagnostic.get("offset_unit") == "characters":
        parts.append("offset_unit=characters")
    if parts:
        lines.append("JSON diagnostic: " + " | ".join(parts))
    return lines


def _model_text_lines(model):
    lines = [f"Qwen: {model.get('status', 'NOT_RUN')} | calls={model.get('calls', 0)}",
             "Model coverage: "
             f"reviewed={model.get('reviewed_count', 0)}/{model.get('selected_count', 0)} selected"
             f" | sent={model.get('sent_count', 0)} | failed={model.get('failed_count', 0)}"
             f" | selected not attempted={model.get('selected_not_attempted_count', 0)}"
             f" | not sent={model.get('not_sent_count', 0)}",
             "Model consistency: " + str(model.get("consistency_status", "NOT_CHECKED"))
             + f" | schema-valid rows={model.get('structure_valid_count', 0)}"
             + f" | checked={model.get('consistency_checked_count', 0)}"
             + f" | ever rejected={model.get('consistency_rejected_count', 0)}"
             + f" | recovered={model.get('consistency_recovered_count', 0)}"
             + f" | unresolved={model.get('unresolved_consistency_count', 0)}"]
    for row in _model_display_rows(model):
        lines += [f"  Qwen {row['observation_id']}: {row['row_status']} | consistency={row['consistency_status']}",
                  "    Đề xuất đầu: " + _proposal_text(row["initial"]),
                  "    Được nhận: " + (_proposal_text(row["accepted"]) if row["accepted"] else "CHƯA CÓ")]
        if row["accepted"] is None and row["last"] is not None:
            lines.append("    Đề xuất gần nhất (chưa được nhận): " + _proposal_text(row["last"]))
        if row["issue_codes"]:
            lines.append("    Mã lỗi từng ghi nhận: " + ", ".join(str(x) for x in row["issue_codes"]))
        for attempt in row["attempts"]:
            diagnostic = attempt.get("validation_error", {})
            details = ""
            if diagnostic:
                details = " | " + str(diagnostic.get("code", "")) + " field=" + str(diagnostic.get("field", "response"))
            elif "http_status" in attempt:
                details = " | HTTP " + str(attempt["http_status"])
            if attempt.get("repeated_response"):
                details += " | repeated response"
            codes = [str(i.get("code", "UNKNOWN_ISSUE")) for i in attempt.get("consistency", {}).get("issues", [])]
            if codes:
                details += " | issues=" + ", ".join(codes)
            lines.append(f"    Attempt {attempt.get('attempt', '?')} [{attempt.get('transport', '?')}]: {attempt.get('status', '?')}{details}")
            lines.extend("      " + line for line in _attempt_diagnostic_lines(attempt))
            if attempt.get("proposal"):
                lines.append("      " + _proposal_text(attempt["proposal"]))
    lines.append("CHECKS_PASSED: phù hợp các điều kiện đã khai báo theo bộ kiểm tra; không xác minh độc lập tính thật của evidence.")
    return lines


def render_text(result):
    if result.get("schema") == "burpagent-authz-model-compare-v54/1":
        lines = [f"BURPAGENT {VERSION} | MODEL COMPARISON", "Chẩn đoán hai điều kiện trên một snapshot; không phải điểm accuracy độc lập."]
        for trial in result.get("trials", []):
            lines += ["", "Condition: " + str(trial.get("condition", "?"))] + _model_text_lines(trial)
        return "\n".join(lines)
    if result.get("schema") != REPORT_SCHEMA:
        return json.dumps(result, ensure_ascii=False, indent=2)
    summary = result["summary"]
    lines = [f"BURPAGENT {VERSION} | AUTHORIZATION INTELLIGENCE", "",
             f"Project: {result['project_id']} | Case: {result['case_id']} | Dataset: {result['dataset']}",
             f"Probe: {summary['probe_count']} | Control: {summary['control_count']} | Record khớp: {summary['matched_records']}",
             f"Ma trận: {summary['observed_cells']}/{summary['matrix_cells']} tổ hợp có bản ghi (chưa đồng nghĩa đủ bằng chứng)",
             f"Mâu thuẫn trong bản ghi: {summary['status_counts'].get('CONFLICTING_EVIDENCE', 0)} (tách riêng lỗi nhất quán của model)", ""]
    model_info = result.get("model_review", {})
    lines += _model_text_lines(model_info) + [""]
    plans = {p["observation_id"]: p for p in result.get("plans", [])}
    for row in result["assessments"]:
        lines += [f"{row['observation_id']} [{row['role']}] {row['principal_id']} → {row['object_id']} / {row['action']}",
                  f"  {LABELS[row['status']]} ({row['status']})",
                  f"  Policy: {row['policy']['verdict']} | function={row['policy']['function']} | object={row['policy']['object']} | {row['boundary']}",
                  "  Evidence: " + ", ".join(row["evidence_ids"])]
        if row["missing"]:
            lines.append("  Thiếu: " + ", ".join(row["missing"]))
        if row["reasons"]:
            lines.append("  Lý do: " + ", ".join(row["reasons"]))
        for check in plans.get(row["observation_id"], {}).get("checks", []):
            lines.append(f"  → {check['id']}: {check['title']} (priority={check['priority']}, feedback={check['feedback_samples']})")
        lines.append("")
    for advice in result.get("model_review", {}).get("reviews", []):
        lines.append(f"Qwen advisory {advice['observation_id']}: {advice['assessment']} | consistency={advice.get('consistency_status', 'NOT_CHECKED')} | agrees={advice['agrees_with_classifier']}")
        lines.append("  Suggested checks: " + ", ".join(advice["check_ids"]))
    lines += ["", "Kết quả được suy ra từ bản ghi đã nộp. Hash khớp không chứng minh bản ghi mô tả đúng ứng dụng.",
              "Independently verified findings: 0 | Target requests: 0"]
    return "\n".join(lines)


def _md(value):
    return html.escape(str(value), quote=True).replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`").replace("[", "\\[").replace("]", "\\]").replace("\r", " ").replace("\n", " ")


def _model_markdown(model):
    lines = ["", "## Qwen: cấu trúc và nhất quán", "",
             "- **Model status:** " + _md(model.get("status", "NOT_RUN")),
             "- **Consistency status:** " + _md(model.get("consistency_status", "NOT_CHECKED")),
             "- **Coverage:** reviewed=" + _md(model.get("reviewed_count", 0)) + "/" + _md(model.get("selected_count", 0))
             + "; sent=" + _md(model.get("sent_count", 0)) + "; failed=" + _md(model.get("failed_count", 0))
             + "; selected_not_attempted=" + _md(model.get("selected_not_attempted_count", 0))
             + "; not_sent=" + _md(model.get("not_sent_count", 0)),
             "- **Số observation:** schema-valid=" + _md(model.get("structure_valid_count", 0))
             + "; consistency-checked=" + _md(model.get("consistency_checked_count", 0))
             + "; từng bị từ chối=" + _md(model.get("consistency_rejected_count", 0))
             + "; được nhận sau retry=" + _md(model.get("consistency_recovered_count", 0))
             + "; còn chưa giải quyết=" + _md(model.get("unresolved_consistency_count", 0)), "",
             "Các lỗi nhất quán của model được đếm riêng với trạng thái CONFLICTING_EVIDENCE của bản ghi. "
             "CHECKS_PASSED chỉ áp dụng cho các điều kiện đã khai báo và bộ kiểm tra này; chưa xác minh độc lập evidence.", "",
             "| Observation | Đề xuất đầu | Kết quả được nhận | Nhất quán hiện tại | Mã lỗi từng ghi nhận |",
             "|---|---|---|---|---|"]
    rows = _model_display_rows(model)
    for row in rows:
        lines.append("| " + " | ".join(_md(value) for value in
            (row["observation_id"], _proposal_text(row["initial"]),
             _proposal_text(row["accepted"]) if row["accepted"] else "CHƯA CÓ KẾT QUẢ ĐƯỢC NHẬN",
             row["consistency_status"], ", ".join(str(code) for code in row["issue_codes"]) or "Không ghi nhận")) + " |")
    if not rows:
        lines += ["", "Chưa có review model cho các observation trong báo cáo này."]
    for row in rows:
        lines += ["", "### Qwen " + _md(row["observation_id"]), "",
                  "- **Trạng thái hàng:** " + _md(row["row_status"])]
        if row["accepted"] is None and row["last"] is not None:
            lines.append("- **Đề xuất gần nhất, chưa được nhận:** " + _md(_proposal_text(row["last"])))
        for attempt in row["attempts"]:
            lines.append("- **Attempt " + _md(attempt.get("attempt", "?")) + " / " + _md(attempt.get("transport", "?"))
                         + ":** " + _md(attempt.get("status", "?")))
            for detail in _attempt_diagnostic_lines(attempt):
                lines.append("  " + _md(detail))
            if attempt.get("proposal"):
                lines.append("  Đề xuất nguyên trạng: " + _md(_proposal_text(attempt["proposal"])))
            for issue in attempt.get("consistency", {}).get("issues", []):
                lines.append("  " + _md(issue.get("code", "UNKNOWN_ISSUE")) + " [" + _md(issue.get("kind", ""))
                             + "; field=" + _md(issue.get("field", "")) + "]: " + _md(issue.get("message", ""))
                             + " — facts=" + _md(json.dumps(issue.get("facts", {}), ensure_ascii=False, sort_keys=True)))
            diagnostic = attempt.get("validation_error", {})
            if diagnostic and not attempt.get("consistency", {}).get("issues"):
                lines.append("  Validation: " + _md(diagnostic.get("code", "")) + "; field=" + _md(diagnostic.get("field", "response")))
    return lines


def _markdown(result):
    lines = [f"# BurpAgent V{VERSION} — Hồ sơ phân tích quyền", "", f"**Dataset:** `{result['dataset']}`  ",
             f"**Project / case:** `{result['project_id']}` / `{result['case_id']}`  ",
             f"**Source SHA-256:** `{result['source_sha256']}`", "",
             "> Bản nháp phân tích bản ghi. Ứng dụng chưa kiểm chứng độc lập lỗ hổng; byte integrity không chứng minh nguồn ghi nhận là đúng.", "",
             "## Kết quả đối chiếu", "", "| Observation | Tài khoản | Đối tượng | Hành động | Chính sách | Kết quả |",
             "|---|---|---|---|---|---|"]
    for row in result["assessments"]:
        lines.append(f"| {row['observation_id']} | {row['principal_id']} | {row['object_id']} | {row['action']} | {row['policy']['verdict']} | {row['status']} |")
    for row in result["assessments"]:
        if row["role"] != "probe":
            continue
        lines += ["", "## " + row["observation_id"], "", "- **Trạng thái:** " + LABELS[row["status"]],
                  "- **Rule IDs:** " + (", ".join(row["policy"]["rule_ids"]) or "Không có rule khớp; kiểm tra complete/default deny."),
                  "- **Evidence IDs:** " + ", ".join(row["evidence_ids"]),
                  "- **Thiếu bằng chứng:** " + (", ".join(row["missing"]) or "Không thiếu theo contract này."),
                  "- **Lý do:** " + (", ".join(row["reasons"]) or "Cần analyst xem xét."), "",
                  "**Tác động và tính xác thực cần analyst xác nhận từ bản ghi gốc.**"]
        plan = next((p for p in result.get("plans", []) if p["observation_id"] == row["observation_id"]), {})
        for c in plan.get("checks", []):
            lines += ["", "- " + c["title"] + ": " + c["guidance"]]
    lines += _model_markdown(result.get("model_review", {}))
    lines += ["", "## Giới hạn", ""] + ["- " + text for text in result["limits"]]
    return "\n".join(lines) + "\n"


def _model_html(model):
    esc = lambda value: html.escape(str(value), quote=True)
    counts = (("Qua cấu trúc", "structure_valid_count"), ("Đã kiểm tra nhất quán", "consistency_checked_count"),
              ("Từng bị từ chối", "consistency_rejected_count"), ("Được nhận sau retry", "consistency_recovered_count"),
              ("Còn chưa giải quyết", "unresolved_consistency_count"))
    metrics = "".join('<div class="card"><strong>' + esc(model.get(key, 0)) + '</strong><span>' + esc(title) + '</span></div>'
                      for title, key in counts)
    rows, details = [], []
    for row in _model_display_rows(model):
        initial = row["initial"]
        final = row["accepted"]
        initial_label = initial.get("assessment", "?") if initial else "Chưa có đề xuất qua cấu trúc"
        final_label = final.get("assessment", "?") if final else "CHƯA CÓ KẾT QUẢ ĐƯỢC NHẬN"
        last_note = ('<small>Gần nhất, chưa được nhận: ' + esc(row["last"].get("assessment", "?")) + '</small>') if final is None and row["last"] else ''
        citations = '<p>Đầu: ' + esc(_proposal_text(initial)) + '</p>'
        if final is not None:
            citations += '<p>Được nhận: ' + esc(_proposal_text(final)) + '</p>'
        elif row["last"] is not None and row["last"] != initial:
            citations += '<p>Gần nhất: ' + esc(_proposal_text(row["last"])) + '</p>'
        codes = ", ".join(str(code) for code in row["issue_codes"]) or "Không ghi nhận mã lỗi"
        outcomes = " → ".join(str(a.get("attempt", "?")) + ": " + str(a.get("status", "?")) for a in row["attempts"]) or row["row_status"]
        rows.append('<tr><td>' + esc(row["observation_id"]) + '</td><td>' + esc(initial_label)
                    + '</td><td>' + esc(final_label) + last_note + '</td><td>' + esc(row["consistency_status"])
                    + '<small>' + esc(codes) + '</small></td><td>' + citations + '</td><td>' + esc(outcomes) + '</td></tr>')
        attempt_details = []
        for attempt in row["attempts"]:
            description = '<b>Attempt ' + esc(attempt.get("attempt", "?")) + ' / ' + esc(attempt.get("transport", "?")) + ': ' + esc(attempt.get("status", "?")) + '</b>'
            for detail in _attempt_diagnostic_lines(attempt):
                description += '<p class="attempt-diagnostic">' + esc(detail) + '</p>'
            if attempt.get("proposal"):
                description += '<p>Đề xuất nguyên trạng: ' + esc(_proposal_text(attempt["proposal"])) + '</p>'
            issues = []
            for issue in attempt.get("consistency", {}).get("issues", []):
                facts = json.dumps(issue.get("facts", {}), ensure_ascii=False, sort_keys=True)
                issues.append('<li><b>' + esc(issue.get("code", "UNKNOWN_ISSUE")) + '</b> [' + esc(issue.get("kind", ""))
                              + '; field=' + esc(issue.get("field", "")) + '] — ' + esc(issue.get("message", ""))
                              + '<br><code>' + esc(facts) + '</code></li>')
            if issues:
                description += '<ul>' + ''.join(issues) + '</ul>'
            diagnostic = attempt.get("validation_error", {})
            if diagnostic and not issues:
                description += '<p>Validation: ' + esc(diagnostic.get("code", "")) + '; field=' + esc(diagnostic.get("field", "response")) + '</p>'
            if "http_status" in attempt:
                description += '<p>HTTP ' + esc(attempt["http_status"]) + '</p>'
            attempt_details.append('<li>' + description + '</li>')
        if attempt_details:
            details.append('<details><summary>Trace Qwen ' + esc(row["observation_id"]) + '</summary><ol>' + ''.join(attempt_details) + '</ol></details>')
    table = ('<div class="table-wrap"><table class="model-table"><thead><tr><th>Observation</th><th>Đề xuất đầu</th>'
             '<th>Kết quả được nhận</th><th>Nhất quán / mã lỗi</th><th>Dẫn chiếu nguyên trạng</th><th>Lần thử</th></tr></thead><tbody>'
             + ''.join(rows) + '</tbody></table></div>') if rows else '<p>Chưa có review model cho các observation trong báo cáo này.</p>'
    return ('<section id="model-review"><h2>Kiểm tra nhất quán phản hồi Qwen</h2><p>Model status: <b>'
            + esc(model.get("status", "NOT_RUN")) + '</b> · Consistency: <b>' + esc(model.get("consistency_status", "NOT_CHECKED")) + '</b></p>'
            + '<p>Reviewed ' + esc(model.get("reviewed_count", 0)) + '/' + esc(model.get("selected_count", 0))
            + ' selected · sent ' + esc(model.get("sent_count", 0)) + ' · failed ' + esc(model.get("failed_count", 0))
            + ' · selected chưa thử ' + esc(model.get("selected_not_attempted_count", 0)) + ' · chưa gửi ' + esc(model.get("not_sent_count", 0)) + '</p>'
            + '<p>Các số dưới đây đếm observation của model, tách riêng trạng thái <b>CONFLICTING_EVIDENCE</b> của bản ghi. '
            'Đề xuất bị từ chối vẫn được giữ, kể cả khi lần thử sau vượt qua kiểm tra.</p><div class="cards model-counts">' + metrics + '</div>'
            + table + ''.join(details)
            + '<p class="muted">CHECKS_PASSED nghĩa là phù hợp các điều kiện đã khai báo theo bộ kiểm tra này. '
            'JSON hợp lệ, vượt qua kiểm tra nhất quán hoặc trùng classifier đều chưa xác minh độc lập lỗ hổng.</p>'
            + '<details id="model-json"><summary>JSON model và diagnostics đầy đủ</summary><pre>'
            + esc(json.dumps(model, ensure_ascii=False, indent=2)) + '</pre></details></section>')


def _html(result):
    esc = lambda value: html.escape(str(value), quote=True)
    summary = result["summary"]
    cards = "".join(f'<div class="card"><strong>{esc(count)}</strong><span>{esc(LABELS[status])}</span></div>' for status, count in summary["status_counts"].items())
    observations = []
    for row in result["assessments"]:
        if row["role"] != "probe":
            continue
        plan = next((p for p in result.get("plans", []) if p["observation_id"] == row["observation_id"]), {})
        checks = "".join(f'<li><b>{esc(c["title"])}</b> — {esc(c["guidance"])} <small>priority {esc(c["priority"])}; feedback {esc(c["feedback_samples"])}</small></li>' for c in plan.get("checks", []))
        observations.append(f'<article><h3>{esc(row["observation_id"])} <span class="tag">{esc(row["status"])}</span></h3>'
            f'<p>{esc(row["principal_id"])} → {esc(row["object_id"])} · {esc(row["action"])} · {esc(row["boundary"])}</p>'
            f'<p>Policy <b>{esc(row["policy"]["verdict"])}</b> · function {esc(row["policy"]["function"])} · object {esc(row["policy"]["object"])}</p>'
            f'<p>Evidence: {esc(", ".join(row["evidence_ids"]))}<br>Thiếu: {esc(", ".join(row["missing"]) or "Không thiếu theo contract")}<br>Lý do: {esc(", ".join(row["reasons"]))}</p>'
            f'<ol>{checks}</ol></article>')
    matrix_rows = "".join("<tr>" + "".join("<td>" + esc(value) + "</td>" for value in
        (r["principal_id"], r["tenant_id"], r["object_id"], r["object_tenant_id"], r["action"], r["verdict"], ", ".join(r["observations"]) or "UNOBSERVED")) + "</tr>" for r in result["matrix"])
    model = result.get("model_review", {})
    return '''<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BurpAgent ''' + esc(VERSION) + ''' | Authorization review</title><style>
:root{color-scheme:light;font-family:Segoe UI,Arial,sans-serif;color:#16312c;background:#f3f6f5}body{margin:0}main{max-width:1200px;margin:auto;padding:36px 24px}header{border-bottom:3px solid #177665;padding-bottom:24px}h1{font-size:34px;margin:6px 0 14px}h2{margin-top:32px}h3{font-size:17px}.eyebrow{letter-spacing:.14em;color:#177665;font-size:12px;font-weight:700}.muted,small{color:#536d65}p,li{line-height:1.65}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin:24px 0}.card,article{border:1px solid #d6e2dc;background:white;border-radius:10px;padding:18px}.card strong{display:block;font-size:32px;color:#177665}.card span{font-size:13px}.notice{background:#fff4d7;padding:14px 18px;border-left:4px solid #a46b00}article{margin:14px 0}.tag{display:inline-block;font-size:11px;padding:4px 7px;background:#e8f2ee;border-radius:4px;word-break:break-word}small{display:block}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;background:#fff}th,td{text-align:left;border-bottom:1px solid #dce5e1;padding:10px;white-space:nowrap;font-size:13px}th{background:#e4efea}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#e8efeb;padding:16px;border-radius:8px}input{padding:10px 12px;border:1px solid #9bb4a9;border-radius:6px;min-width:280px;margin-bottom:12px}@media print{body{background:white}main{padding:0}.card,article{break-inside:avoid}input{display:none}.table-wrap{overflow:visible}}
.model-table td{white-space:normal;overflow-wrap:anywhere;min-width:130px;vertical-align:top}.model-table p{margin:0 0 8px}.model-counts .card strong{color:#8a5714}details{margin:12px 0}summary{cursor:pointer}code{overflow-wrap:anywhere}
</style><main><header><div class="eyebrow">BURPAGENT / AUTHORIZATION INTELLIGENCE ''' + esc(VERSION) + '''</div><h1>Hồ sơ phân tích quyền</h1>'''+f'''
<p>{esc(result['project_id'])} / {esc(result['case_id'])} · Dataset <b>{esc(result['dataset'])}</b> · Qwen <b>{esc(model.get('status','NOT_RUN'))}</b></p></header>
<p class="notice">Kết luận áp dụng cho bản ghi đã nộp. Checksum và liên kết khớp không chứng minh bản ghi là thật hoặc chính sách là đúng. Independently verified findings: <b>0</b>.</p>
<h2>Đối chiếu bản ghi</h2><section class="cards" id="record-counts">{cards}</section><p class="muted">{esc(summary['observed_cells'])} / {esc(summary['matrix_cells'])} tổ hợp có bản ghi; cần xem riêng độ đầy đủ của bằng chứng. {esc(summary['matched_records'])} bản ghi khớp hash và nội dung. Các thẻ này không đếm lỗi trong câu trả lời model.</p>
<h2>Đối chiếu và bước tiếp theo</h2>{''.join(observations)}<h2>Ma trận quyền được khai báo</h2>
<input id="filter" type="search" placeholder="Lọc tài khoản, tenant, đối tượng…" aria-label="Lọc ma trận">
<div class="table-wrap"><table id="matrix"><thead><tr><th>Tài khoản</th><th>Tenant</th><th>Đối tượng</th><th>Tenant đối tượng</th><th>Hành động</th><th>Policy</th><th>Bản ghi</th></tr></thead><tbody>{matrix_rows}</tbody></table></div>
{_model_html(model)}
<details><summary>Giới hạn và truy vết</summary><ul>{''.join('<li>'+esc(t)+'</li>' for t in result['limits'])}</ul><pre>{esc(result['source_sha256'])}</pre></details>
<p class="muted">Không gửi request tới ứng dụng mục tiêu. Giao diện báo cáo mở offline, không tải tài nguyên ngoài.</p></main>
<script>document.getElementById('filter').addEventListener('input',function(){{const q=this.value.toLowerCase();for(const r of document.querySelectorAll('#matrix tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(q);}});</script></html>'''


def save_result(root, result):
    directory = data_dir(root) / "reports"
    if directory.is_symlink():
        raise CaseError("Unsafe report directory")
    directory.mkdir(exist_ok=True)
    prefix = "authz-" + str(time.time_ns()) + "-" + digest(canonical(result))[:10]
    files = {"json": (".json", json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))}
    if result.get("schema") == REPORT_SCHEMA:
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(["principal_id", "tenant_id", "object_id", "object_tenant_id", "action", "verdict", "function", "object", "rule_ids", "observations"])
        for row in result["matrix"]:
            writer.writerow([row[k] for k in ("principal_id", "tenant_id", "object_id", "object_tenant_id", "action", "verdict", "function", "object")] + [";".join(row["rule_ids"]), ";".join(row["observations"])])
        files.update({"html": (".html", _html(result)), "matrix_csv": ("-matrix.csv", out.getvalue()), "report_md": ("-report.md", _markdown(result))})
    paths = {}
    for key, (suffix, text) in files.items():
        path = directory / (prefix + suffix)
        with path.open("x", encoding="utf-8", newline="") as stream:
            stream.write(text)
        paths[key] = str(path)
    return paths


def _legacy(root):
    return subprocess.call([sys.executable, "-B", str(PACKAGE / "legacy53" / "adaptive53.py"), "--root", str(root), "gui"], cwd=PACKAGE / "legacy53")


def main(argv=None):
    parser = argparse.ArgumentParser(description=f"BurpAgent {VERSION} — one local model, authorization evidence research")
    parser.add_argument("--root", default=str(DEFAULT_ROOT))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("gui")
    sub.add_parser("legacy")
    d = sub.add_parser("doctor"); d.add_argument("--check-model", action="store_true")
    sub.add_parser("demo")
    sub.add_parser("benchmark")
    for name in ("analyze", "model-compare"):
        p = sub.add_parser(name); p.add_argument("--case", required=True)
        p.add_argument("--model", default=MODEL); p.add_argument("--tokens", type=int, default=1024); p.add_argument("--timeout", type=int, default=180)
        p.add_argument("--transport", choices=("auto", "structured", "native"), default="native")
        if name == "analyze":
            p.add_argument("--use-model", action="store_true"); p.add_argument("--baseline", action="store_true")
    f = sub.add_parser("feedback")
    f.add_argument("--result", required=True); f.add_argument("--observation", required=True); f.add_argument("--check", required=True)
    f.add_argument("--rating", choices=("useful", "not-useful"), required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "doctor":
            print(json.dumps(doctor(args.root, args.check_model), ensure_ascii=False, indent=2)); return 0
        if args.action == "gui":
            from authz54_gui import launch
            launch(args.root); return 0
        if args.action == "legacy":
            return _legacy(args.root)
        if args.action == "feedback":
            result = read_json(args.result, maximum=MAX_REPORT_BYTES)
            if not isinstance(result, dict) or result.get("schema") != REPORT_SCHEMA:
                raise CaseError("Feedback requires a V5.4 analysis result JSON")
            print(json.dumps(record_feedback(args.root, result, args.observation, args.check, 1 if args.rating == "useful" else -1))); return 0
        if args.action == "benchmark":
            result = run_benchmark(args.root)
        elif args.action == "model-compare":
            result = model_compare(args.root, args.case, args.model, args.tokens, args.timeout, args.transport)
        else:
            case = create_demo(args.root) if args.action == "demo" else args.case
            if args.action == "demo":
                print("[CASE]", case)
                result = run_analysis(args.root, case)
            else:
                result = run_analysis(args.root, case, args.use_model, not args.baseline, args.model, args.tokens, args.timeout, args.transport)
        print(render_text(result))
        for key, path in save_result(args.root, result).items():
            print("[" + key.upper() + "]", path)
        if args.action == "benchmark" and result.get("passed") is not True:
            print("[FAIL] Benchmark mismatch; inspect the saved comparison rows.", file=sys.stderr); return 1
        reviews = result.get("trials", [result.get("model_review", {})])
        if any("FALLBACK" in r.get("status", "") for r in reviews):
            print("[OFFLINE RESULT SAVED] Model call incomplete; see model status.", file=sys.stderr); return 2
        return 0
    except (ValueError, OSError, sqlite3.Error, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("[ERROR]", str(exc), file=sys.stderr); return 1


if __name__ == "__main__":
    raise SystemExit(main())
