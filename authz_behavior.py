"""Evidence-dependent next steps, bounded analyst memory, and one local model."""
from __future__ import annotations

import copy
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import urllib.error
import urllib.request

from authz_core import CaseError, STATUSES, canonical, digest, parse_json

MODEL = "qwen3.5-9b"
URL = "http://127.0.0.1:1234/api/v1/chat"
MAX_REPLY = 256 * 1024
MAX_MODEL_ROWS = 6
CHECKS = {
    "VERIFY_POLICY": ("Xác nhận chính sách quyền", "Ghi lại quyền cho đúng hành động, tenant và đối tượng; đối chiếu chia sẻ hoặc ủy quyền còn hiệu lực."),
    "VERIFY_IDENTITY": ("Xác nhận danh tính của phiên", "Đối chiếu tài khoản thực sự của phiên và quyền tại thời điểm ghi nhận; tách các phiên A/B."),
    "BIND_OBJECT": ("Đối chiếu đúng đối tượng", "Chứng minh dữ liệu hoặc thay đổi thuộc đối tượng đang xét, không phải dữ liệu công khai hay ID phản chiếu."),
    "CHECK_EFFECT": ("Ghi nhận nội dung được bảo vệ", "Thu thập dấu hiệu đặc trưng của biểu diễn được bảo vệ; mã HTTP hay độ dài phản hồi chưa đủ."),
    "CHECK_STATE": ("Kiểm tra trạng thái sau thao tác", "Đối chiếu readback, trạng thái trước/sau hoặc sự kiện audit trên đúng đối tượng của lab/tài khoản kiểm thử."),
    "CAPTURE_CONTROL": ("Bổ sung tài khoản đối chứng", "Ghi nhận cùng hành động và đối tượng bằng tài khoản được phép, trong cùng bối cảnh quyền."),
    "CAPTURE_RECORD": ("Bổ sung bản ghi bằng chứng", "Đưa bản ghi đã khử thông tin nhạy cảm vào bundle và kiểm tra hash cùng liên kết observation."),
    "RECAPTURE_CONTEXT": ("Đồng bộ bối cảnh quyền", "Ghi nhận lại sau khi vai trò, tenant, chia sẻ hoặc chính sách đổi; dùng context_id mới."),
    "RECONCILE": ("Giải quyết bằng chứng mâu thuẫn", "Đối chiếu bản ghi gốc và chính sách; không chọn riêng phản hồi có lợi cho giả thuyết."),
    "REPRODUCE": ("Lặp lại kiểm chứng có đối chứng", "Lặp lại với tài khoản và dữ liệu kiểm thử, lưu đầy đủ bối cảnh và kết quả để analyst kiểm tra độc lập."),
    "CHECK_SHARING": ("Kiểm tra chia sẻ hợp lệ", "Đối chiếu public access, thành viên, share và delegated grant trước khi chốt vi phạm quyền."),
    "CHECK_TENANT": ("Đối chiếu ranh giới tenant", "Kiểm tra quyền có giới hạn cùng tenant hay có grant xuyên tenant được ghi nhận."),
    "CHECK_FUNCTION": ("Đối chiếu quyền chức năng", "Tách quyền gọi chức năng khỏi quyền trên đối tượng; tên URL hoặc tên vai trò không tự cấp quyền."),
    "REVIEW_REPORT": ("Hoàn thiện hồ sơ bằng chứng", "Tách hành vi quan sát, chính sách mong đợi, tác động đã thể hiện và các điểm chưa xác minh."),
    "DOCUMENT_DENIAL": ("Ghi nhận phạm vi kết quả từ chối", "Lưu đúng tổ hợp tài khoản–đối tượng–hành động; kết quả từ chối này không chứng minh toàn bộ ứng dụng an toàn."),
}
GAP_CHECK = {
    "POLICY_RECORD": "VERIFY_POLICY", "KNOWN_POLICY": "VERIFY_POLICY",
    "OBSERVATION_RECORD": "CAPTURE_RECORD", "VERIFIED_IDENTITY": "VERIFY_IDENTITY",
    "SAME_CONTEXT": "RECAPTURE_CONTEXT", "OBJECT_BINDING": "BIND_OBJECT",
    "PROTECTED_EFFECT": "CHECK_EFFECT", "STATE_READBACK": "CHECK_STATE",
    "OBSERVED_OUTCOME": "CHECK_EFFECT", "AUTHORIZED_CONTROL": "CAPTURE_CONTROL",
}
CHECK_TIERS = {"RECONCILE": 0, "RECAPTURE_CONTEXT": 0, "VERIFY_POLICY": 1,
               "VERIFY_IDENTITY": 1, "CAPTURE_RECORD": 1, "BIND_OBJECT": 2,
               "CHECK_EFFECT": 3, "CHECK_STATE": 3, "CAPTURE_CONTROL": 4}


def data_dir(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise CaseError("Install root does not exist")
    directory = root / "authz_v54"
    if directory.is_symlink() or directory.resolve() != directory:
        raise CaseError("Unsafe V5.4 data directory")
    directory.mkdir(exist_ok=True)
    return directory


def _connect(root):
    path = data_dir(root) / "memory.sqlite3"
    if path.is_symlink():
        raise CaseError("Unsafe memory database")
    con = sqlite3.connect(path, timeout=10)
    try:
        con.execute("PRAGMA busy_timeout=10000")
        con.execute("""CREATE TABLE IF NOT EXISTS feedback (
          project_hash TEXT NOT NULL, source_hash TEXT NOT NULL, observation_id TEXT NOT NULL,
          context_kind TEXT NOT NULL, check_id TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating IN(-1,1)),
          PRIMARY KEY(project_hash,source_hash,observation_id,check_id))""")
        con.commit()
        return con
    except Exception:
        con.close()
        raise


def _memory_key(row):
    return ":".join((row["action"], row["boundary"], row["status"]))


def _project_hash(result):
    # Synthetic demonstrations cannot teach preferences to real analyst projects.
    return digest(canonical([result["dataset"], result["project_id"]]))


def _learned(root, result):
    path = data_dir(root) / "memory.sqlite3"
    if not path.exists():
        return {}
    with closing(_connect(root)) as con:
        rows = con.execute("SELECT context_kind,check_id,SUM(rating),COUNT(*) FROM feedback WHERE project_hash=? GROUP BY context_kind,check_id", (_project_hash(result),)).fetchall()
    return {(kind, cid): {"adjustment": max(-2, min(2, int(votes))), "samples": int(count)}
            for kind, cid, votes, count in rows if cid in CHECKS}


def build_plans(root, result, adaptive=True):
    memory = _learned(root, result) if adaptive else {}
    plans = []
    for row in result["assessments"]:
        if row["role"] != "probe":
            continue
        checks = {}
        for gap in row["missing"]:
            cid = GAP_CHECK.get(gap, "CAPTURE_RECORD")
            if gap == "OBSERVED_OUTCOME" and row["action"] != "read":
                cid = "CHECK_STATE"
            checks[cid] = (CHECK_TIERS[cid], 20, gap)
        if row["status"] == "CONFLICTING_EVIDENCE":
            checks["RECONCILE"] = (0, 30, ", ".join(row["reasons"]))
        if row["status"] == "SUPPORTED_POLICY_VIOLATION":
            checks.update({"REPRODUCE": (5, 15, "Cần kiểm chứng độc lập từ bản ghi gốc"),
                           "CHECK_SHARING": (5, 12, "Rà lại giả thuyết quyền được cấp hợp lệ"),
                           "REVIEW_REPORT": (6, 8, "Có đối chứng và tác động khai báo")})
        elif row["status"] == "EXPECTED_ACCESS":
            checks["CHECK_SHARING"] = (5, 10, "Quyền hiện tại cho phép truy cập")
        elif row["status"] == "DENIAL_OBSERVED":
            checks["DOCUMENT_DENIAL"] = (5, 10, "Chỉ kết luận cho tổ hợp đã quan sát")
            if "EXPECTED_ALLOW_BUT_DENIED" in row["reasons"]:
                checks["VERIFY_POLICY"] = (1, 20, "Chính sách ALLOW nhưng bản ghi cho thấy bị từ chối")
        if row["boundary"] == "cross_tenant":
            checks.setdefault("CHECK_TENANT", (5, 9, "Đối tượng và tài khoản thuộc tenant khác nhau"))
        if row["category"] == "BFLA":
            checks.setdefault("CHECK_FUNCTION", (5, 11, "Chính sách chức năng đang DENY"))
        if not checks:
            checks["VERIFY_POLICY"] = (1, 20, "Bổ sung thông tin để thu hẹp giả thuyết")
        ranked = []
        for cid, (tier, base, reason) in checks.items():
            stats = memory.get((_memory_key(row), cid), {})
            adjustment = stats.get("adjustment", 0)
            ranked.append({"id": cid, "title": CHECKS[cid][0], "guidance": CHECKS[cid][1], "reason": reason,
                           "tier": tier, "base_priority": base, "adjustment": adjustment,
                           "priority": base + adjustment, "feedback_samples": stats.get("samples", 0)})
        ranked.sort(key=lambda x: (x["tier"], -x["priority"], x["id"]))
        plans.append({"observation_id": row["observation_id"], "checks": ranked})
    return plans


def record_feedback(root, result, observation_id, check_id, rating):
    if type(rating) is not int or rating not in (-1, 1):
        raise CaseError("Feedback must be +1 or -1")
    row = next((r for r in result.get("assessments", []) if r["observation_id"] == observation_id and r["role"] == "probe"), None)
    plan = next((p for p in result.get("plans", []) if p["observation_id"] == observation_id), None)
    if row is None or plan is None or check_id not in {c["id"] for c in plan["checks"]} or check_id not in CHECKS:
        raise CaseError("Feedback must refer to an applicable check in this analysis")
    with closing(_connect(root)) as con, con:
        con.execute("""INSERT INTO feedback VALUES (?,?,?,?,?,?)
            ON CONFLICT(project_hash,source_hash,observation_id,check_id) DO UPDATE SET rating=excluded.rating""",
                    (_project_hash(result), result["source_sha256"], observation_id, _memory_key(row), check_id, rating))
    return {"recorded": True, "observation_id": observation_id, "check_id": check_id,
            "rating": rating, "same_record_replaces_previous": True,
            "effect": "Ordering within evidence dependency tier; no policy, evidence or model-weight changes"}


from authz_transport import (ModelHTTPError, ModelResponseError, ModelValidationError,
                             ModelText, NoRedirect, decode_model_response,
                             response_schema, make_payload, validate_model_reply)
from authz_transport import local_call as _wire_call
from authz_consistency import check_model_consistency

STRUCTURED_URL = "http://127.0.0.1:1234/v1/chat/completions"


def local_call(payload, timeout):
    return _wire_call(payload, timeout, native_url=URL, structured_url=STRUCTURED_URL)


def model_input(result, augmented=True):
    """Pseudonyms and typed facts; each selected row is sent separately."""
    probes = [a for a in result["assessments"] if a["role"] == "probe"]
    probes.sort(key=lambda r: (0 if r["status"] in {"CONFLICTING_EVIDENCE", "INSUFFICIENT_EVIDENCE"} else 1,
                               0 if r["status"] == "SUPPORTED_POLICY_VIOLATION" else 1, r["observation_id"]))
    selected = probes[:MAX_MODEL_ROWS]
    observations = {r["observation_id"]: "O" + str(i + 1) for i, r in enumerate(selected)}
    evidence = {eid: "E" + str(i + 1) for i, eid in enumerate(sorted({e for r in selected for e in r["evidence_ids"]}))}
    integrity = {e["id"]: e["status"] for e in result["evidence_integrity"]}
    plan_map = {p["observation_id"]: p for p in result["plans"]}
    rows = []
    for row in selected:
        # Structural evidence conditions are shared by both comparison arms.
        bindings = {entry["id"]: entry["roles"] for entry in row.get("evidence_bindings", [])}
        item = {"observation_id": observations[row["observation_id"]], "action": row["action"],
                "tenant_relation": row["boundary"], "function_policy": row["policy"]["function"],
                "object_policy": row["policy"]["object"], "policy_complete": row["policy"]["complete"],
                "observed_effect": row["observed_effect"], "http_status": row["http_status"],
                "evidence_conditions": row["evidence_conditions"],
                "evidence_gaps": row["missing"], "conflicts": row["reasons"] if row["status"] == "CONFLICTING_EVIDENCE" else [],
                "valid_control_count": len(row["valid_controls"]),
                "evidence": [{"id": evidence[e], "integrity": integrity.get(e, "MISSING"),
                              "roles": bindings.get(e, ["unknown"])} for e in row["evidence_ids"]],
                "observation_evidence_ids": [evidence[e] for e in row["evidence_ids"] if "observation" in bindings.get(e, [])],
                "checks": [{"id": c["id"], "priority": c["priority"], "dependency_tier": c["tier"]} for c in plan_map[row["observation_id"]]["checks"]]}
        if augmented:
            item["check_guidance"] = [{"id": c["id"], "guidance": c["guidance"]} for c in plan_map[row["observation_id"]]["checks"]]
        rows.append(item)
    data = {"schema": "burpagent-authz-model-input-v54/1", "record_authenticity": "not_independently_verified", "observations": rows,
            "allowed_assessments": sorted(STATUSES)}
    if augmented:
        data["reference_guidance"] = [
            "Object-level and function-level permissions are distinct. Roles have only explicitly declared grants.",
            "Different owners or tenants alone do not prove a violation; public/sharing grants may permit access.",
            "HTTP status alone never proves access or denial. Verify the protected representation or state change.",
            "A supported policy violation requires DENY, bound protected effect, authorized control, matching records and no unresolved gaps/conflicts.",
            "Assess permission and observed outcome separately. EXPECTED_ACCESS requires both function and object policy ALLOW; function ALLOW alone does not permit an object access.",
            "Unresolved gaps or conflicts relevant to the claimed outcome require caution. A verified denial does not require an allow/deny policy or an authorized positive control.",
            "Byte integrity is not independent verification of record authenticity or policy truth."]
    return data, {"observations": observations, "evidence": evidence, "selected": selected,
                  "not_sent_count": len(probes) - len(selected)}


def output_limit_evidence(metadata, requested_tokens):
    """Report what usage supports, without inferring a cutoff from malformed JSON.

    Native chat does not always supply a finish reason. A token count at the cap
    is an indicator, not proof that the server truncated an otherwise valid
    answer. Counts include the server's reported output, not inferred tokens.
    """
    if not isinstance(metadata, dict):
        return "NOT_REPORTED"
    if metadata.get("finish_reason") == "length":
        return "SERVER_REPORTED"
    count = metadata.get("output_tokens")
    if type(count) is int and count >= 0:
        return "AT_REQUESTED_CAP_ONLY" if count >= requested_tokens else "BELOW_REQUESTED_CAP"
    return "NOT_REPORTED"


def review_model(result, *, model=MODEL, tokens=1024, timeout=180, client=None, augmented=True, transport="native"):
    if type(timeout) is not int or not 1 <= timeout <= 300:
        raise CaseError("Timeout must be 1..300 seconds for the model review budget")
    if transport not in {"auto", "structured", "native"}:
        raise CaseError("Transport must be auto, structured or native")
    if type(tokens) is not int or not 256 <= tokens <= 8192:
        raise CaseError("Output token budget must be 256..8192")
    data, mapping = model_input(result, augmented=augmented)
    inverse_obs = {v: k for k, v in mapping["observations"].items()}
    inverse_ev = {v: k for k, v in mapping["evidence"].items()}
    classifier = {r["observation_id"]: r["status"] for r in result["assessments"]}
    info = {"status": "NOT_RUN", "model": model, "calls": 0, "condition": "augmented" if augmented else "baseline",
            "transport_requested": transport, "reviews": [], "attempts": [],
            "selected_count": len(mapping["selected"]), "sent_count": 0, "reviewed_count": 0,
            "not_sent_count": mapping["not_sent_count"] + len(mapping["selected"]), "failed_count": 0,
            "selected_not_attempted_count": len(mapping["selected"]),
            "consistency_status": "NOT_CHECKED", "structure_valid_count": 0,
            "consistency_checked_count": 0, "consistency_rejected_count": 0,
            "consistency_recovered_count": 0, "unresolved_consistency_count": 0,
            "time_budget_seconds": timeout, "deadline_overrun": False, "deadline_overrun_seconds": 0.0,
            "row_results": [{"observation_id": inverse_obs[r["observation_id"]], "status": "NOT_ATTEMPTED", "attempts": []} for r in data["observations"]],
            "notes": ["One observation per request; at most two attempts per selected row within the shared scheduling/retry budget.",
                      "In-flight requests use socket timeouts, not hard wall-clock cancellation; late valid replies are retained and deadline overruns are reported.",
                      "Each model row supplies one primary citation/check; the full deterministic evidence and plan remain available.",
                      "JSON Schema checks structure and IDs; separate deterministic rules check supported facts and citation roles.",
                      "Consistency checks do not enforce classifier agreement or prove truth. Original proposals and retry history are retained.",
                      "A semantic retry receives only the previous schema-valid proposal with local aliases, not a replacement verdict or prior prose.",
                      "Token counts at the requested cap are indicators only. Invalid JSON alone does not establish truncation.",
                      "Structured route uses the server's thinking configuration; native fallback explicitly requests reasoning off."]}
    if not data["observations"]:
        info["status"] = "NO_PROBE_OBSERVATIONS"
        return info
    started = time.monotonic()
    active = "structured" if transport == "auto" else transport
    attempted = set()
    checked = set()
    consistency_rejected = set()
    stop = None
    last_failure = "MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK"
    for index, row in enumerate(data["observations"]):
        row_info = info["row_results"][index]
        single = dict(data, observations=[row])
        feedback = None
        previous_proposal = None
        prior_hashes = set()
        for number in range(1, 3):
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                stop = "TIME_BUDGET_EXHAUSTED"
                last_failure = "MODEL_TIMEOUT_OFFLINE_FALLBACK"
                info["help"] = "The shared review budget is exhausted. Completed rows were retained; allow a longer budget or review fewer observations."
                break
            payload = make_payload(single, model, tokens, retry=number > 1, transport=active,
                                   feedback=feedback, previous_proposal=previous_proposal)
            entry = {"attempt": number, "observation_id": row_info["observation_id"], "observation_alias": row["observation_id"],
                     "transport": active, "endpoint": STRUCTURED_URL if active == "structured" else URL,
                     "reasoning_control": "server_setting" if active == "structured" else "request_off",
                     "request_sha256": digest(canonical(payload)), "requested_output_tokens": tokens,
                     "output_limit_evidence": "NOT_REPORTED",
                     "retry_proposal_included": previous_proposal is not None}
            info["attempts"].append(entry)
            info["calls"] += 1
            attempted.add(row_info["observation_id"])
            row_info["attempts"].append(entry)
            try:
                answer = (client or local_call)(payload, remaining)
                if not isinstance(answer, str):
                    raise ModelValidationError("REPLY_TYPE", "Expected final model text")
                metadata = getattr(answer, "metadata", {})
                if not isinstance(metadata, dict):
                    metadata = {}
                entry["response_metadata"] = {k: metadata[k] for k in ("finish_reason", "output_tokens", "input_tokens", "reasoning_present", "reasoning_tokens", "final_message_count") if k in metadata}
                entry["output_limit_evidence"] = output_limit_evidence(metadata, tokens)
                entry["output_chars"] = len(answer)
                entry["response_sha256"] = digest(answer.encode("utf-8"))
                entry["repeated_response"] = entry["response_sha256"] in prior_hashes
                prior_hashes.add(entry["response_sha256"])
                if metadata.get("finish_reason") == "length":
                    raise ModelResponseError("OUTPUT_LIMIT", "Generation reached its output limit; a complete final response is required", metadata)
                if metadata.get("finish_reason") in ("content_filter", "tool_calls", "function_call"):
                    raise ModelResponseError("NON_FINAL_COMPLETION", "Model completion did not finish as a final answer", metadata)
                proposal = validate_model_reply(answer, single)["reviews"][0]
                # The native request is stateless. Keep the exact validated
                # wire proposal for its retry, before mapping to display IDs or
                # adding the classifier comparison. Never carry it across rows.
                previous_proposal = copy.deepcopy(proposal)
                original = inverse_obs[proposal["observation_id"]]
                displayed_proposal = {"observation_id": original, "assessment": proposal["assessment"],
                    "evidence_ids": [inverse_ev[e] for e in proposal["evidence_ids"]], "check_ids": proposal["check_ids"],
                    "agrees_with_classifier": classifier[original] == proposal["assessment"]}
                entry["proposal"] = displayed_proposal
                row_info["last_proposal"] = displayed_proposal
                checked.add(original)
                consistency = check_model_consistency(proposal, row)
                entry["consistency"] = consistency
                row_info["consistency"] = consistency
                if consistency["status"] != "CHECKS_PASSED":
                    consistency_rejected.add(original)
                    feedback = {"code": "MODEL_CONSISTENCY", "field": "assessment/evidence_ids",
                                "message": "Resolve these factual or citation issues without copying a classifier label.",
                                "issues": consistency["issues"]}
                    entry.update(status="CONSISTENCY_REJECTED", validation_error=feedback)
                    row_info.update(status="CONSISTENCY_REJECTED", error_code="MODEL_CONSISTENCY")
                    last_failure = "MODEL_CONSISTENCY_REJECTED_OFFLINE_FALLBACK"
                    # The wire format succeeded. Retry on this same transport;
                    # a semantic disagreement is not an endpoint failure.
                    continue
                info["reviews"].append(dict(displayed_proposal, consistency_status="CHECKS_PASSED"))
                entry["status"] = "STRUCTURE_VALID"
                row_info["status"] = "STRUCTURE_VALID"
                if "http_status" in row_info:
                    row_info["http_recovered"] = True
                break
            except ModelValidationError as exc:
                feedback = exc.diagnostic()
                entry.update(status="SCHEMA_REJECTED", error=str(exc), validation_error=feedback)
                row_info["status"] = "SCHEMA_REJECTED"
                row_info["error_code"] = exc.code
                last_failure = "MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK"
            except ModelResponseError as exc:
                feedback = {"code": exc.code, "field": "response", "message": str(exc)}
                entry.update(status="RESPONSE_REJECTED", error=str(exc), validation_error=feedback)
                entry["response_metadata"] = exc.metadata
                entry["output_limit_evidence"] = output_limit_evidence(exc.metadata, tokens)
                row_info["status"] = exc.code
                row_info["error_code"] = exc.code
                last_failure = "MODEL_RESPONSE_REJECTED_OFFLINE_FALLBACK"
            except (CaseError, UnicodeError) as exc:
                code = "INVALID_UNICODE" if isinstance(exc, UnicodeError) else "INVALID_RESPONSE"
                feedback = {"code": code, "field": "response", "message": "The final answer did not meet the response contract"}
                entry.update(status="SCHEMA_REJECTED", error=feedback["message"], validation_error=feedback)
                row_info["status"] = code
                row_info["error_code"] = code
                last_failure = "MODEL_SCHEMA_REJECTED_OFFLINE_FALLBACK"
            except (ModelHTTPError, urllib.error.HTTPError) as exc:
                status = exc.status if isinstance(exc, ModelHTTPError) else exc.code
                entry.update(status="HTTP_FAILED", http_status=status)
                row_info.update(status="HTTP_FAILED", http_status=status)
                info["http_status"] = status
                info["help"] = ({401: "Set LM_API_TOKEN to the token configured in LM Studio.",
                                 403: "Check LM Studio token permissions.",
                                 404: "Check endpoint availability and the exact loaded model identifier.",
                                 400: "Check schema support, model identifier and context settings."}
                                .get(status, "Check LM Studio server logs and loaded model status."))
                last_failure = "MODEL_HTTP_FAILED_OFFLINE_FALLBACK"
                feedback = {"code": "HTTP_REJECTED", "field": "transport", "http_status": status}
                if not (transport == "auto" and active == "structured" and number == 1 and status in {400, 404, 405, 422, 501}):
                    stop = "HTTP_FAILED"
                    break
            except (OSError, urllib.error.URLError) as exc:
                timed_out = (isinstance(exc, TimeoutError) or
                             isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError))
                if timed_out:
                    entry.update(status="TIMEOUT", error=type(exc).__name__)
                    row_info.update(status="TIMEOUT", error_code="TIMEOUT")
                    info["help"] = "The local model request timed out while waiting for inference. Check LM Studio's generation status; allow a longer budget or review fewer observations."
                    last_failure = "MODEL_TIMEOUT_OFFLINE_FALLBACK"
                    stop = "TIMEOUT"
                else:
                    entry.update(status="CONNECTION_FAILED", error=type(exc).__name__)
                    row_info["status"] = "CONNECTION_FAILED"
                    info["help"] = "Start LM Studio at 127.0.0.1:1234 and load the selected model."
                    last_failure = "MODEL_CONNECTION_FAILED_OFFLINE_FALLBACK"
                    stop = "CONNECTION_FAILED"
                break
            if transport == "auto" and active == "structured":
                active = "native"
                info["transport_fallback"] = "structured_to_native"
        if stop:
            break
    for row_info in info["row_results"]:
        if row_info["status"] == "NOT_ATTEMPTED":
            row_info["reason"] = stop or "NOT_SELECTED_FOR_ATTEMPT"
    info["sent_count"] = len(attempted)
    info["reviewed_count"] = len(info["reviews"])
    info["failed_count"] = len(attempted) - len(info["reviews"])
    info["selected_not_attempted_count"] = info["selected_count"] - len(attempted)
    info["not_sent_count"] = mapping["not_sent_count"] + info["selected_not_attempted_count"]
    info["disagreement_count"] = sum(not row["agrees_with_classifier"] for row in info["reviews"])
    accepted = {entry["observation_id"] for entry in info["reviews"]}
    info["structure_valid_count"] = len(checked)
    info["consistency_checked_count"] = len(checked)
    info["consistency_rejected_count"] = len(consistency_rejected)
    info["consistency_recovered_count"] = len(consistency_rejected & accepted)
    info["unresolved_consistency_count"] = len(consistency_rejected - accepted)
    info["consistency_status"] = ("ISSUES_REMAIN" if consistency_rejected - accepted else
                                  "CHECKS_PASSED" if len(accepted) == info["selected_count"] else
                                  "NOT_COMPLETE" if checked else "NOT_CHECKED")
    info["unreviewed_observation_ids"] = [r["observation_id"] for r in info["row_results"] if r["status"] != "STRUCTURE_VALID"]
    info["status"] = ("MODEL_STRUCTURE_VALID" if len(info["reviews"]) == info["selected_count"] else
                      "MODEL_PARTIAL_OFFLINE_FALLBACK" if info["reviews"] else last_failure)
    if stop:
        info["stop_reason"] = stop
    # A recovered HTTP attempt remains in the attempt/row history, not the
    # current top-level diagnosis. Other terminal failures replace its help.
    if stop != "HTTP_FAILED":
        info.pop("http_status", None)
    if stop not in {"HTTP_FAILED", "CONNECTION_FAILED", "TIMEOUT", "TIME_BUDGET_EXHAUSTED"}:
        info.pop("help", None)
    elapsed = max(0.0, time.monotonic() - started)
    info["elapsed_seconds"] = round(elapsed, 3)
    info["deadline_overrun"] = elapsed > timeout
    info["deadline_overrun_seconds"] = round(max(0.0, elapsed - timeout), 3)
    return info
