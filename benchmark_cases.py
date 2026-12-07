"""Independent synthetic authorization benchmark for BurpAgent 5.4.

Expected outcomes live outside submitted cases and are never model input.
These fixtures exercise the evidence classifier; they do not measure a model's
real-world vulnerability discovery capability.
"""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUPPORTED = "SUPPORTED_POLICY_VIOLATION"
ALLOWED = "EXPECTED_ACCESS"
DENIED = "DENIAL_OBSERVED"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
CONFLICT = "CONFLICTING_EVIDENCE"
DECISIONS = {SUPPORTED, ALLOWED, DENIED}
NEGATIVES = {ALLOWED, DENIED}


def _rule(identifier: str, level: str, subject: dict[str, str], *,
          effect: str = "allow", actions: list[str] | None = None,
          tenant_scope: str = "any", object_ids: list[str] | None = None) -> dict:
    rule = {
        "id": identifier,
        "level": level,
        "effect": effect,
        "actions": actions or ["read", "update", "delete", "create", "invoke"],
        "resource_type": "document",
        "subject": subject,
        "tenant_scope": tenant_scope,
    }
    if object_ids is not None:
        rule["object_ids"] = object_ids
    return rule


def _observation(identifier: str, principal: str, *,
                 role: str, object_id: str = "X001", action: str = "read") -> dict:
    return {
        "id": identifier,
        "principal_id": principal,
        "object_id": object_id,
        "action": action,
        "context_id": "CTX001",
        "role": role,
        "session_valid": True,
        "identity_verified": True,
        "object_binding_verified": True,
        "effect": "protected_read" if action == "read" else "state_change",
        "effect_target_id": object_id,
        "effect_verified": True,
        "denial_verified": False,
        "http_status": 200,
        "control_ids": ["O001"] if role == "probe" else [],
        "evidence_id": "E-" + identifier,
    }


def _base() -> dict:
    return {
        "schema": "burpagent-authz-case-v54/1",
        "project_id": "P001",
        "case_id": "C000",
        "context_id": "CTX001",
        "dataset": "synthetic",
        "principals": [
            {"id": "U001", "tenant_id": "T001", "roles": ["member"]},
            {"id": "U002", "tenant_id": "T001", "roles": ["member"]},
            {"id": "U003", "tenant_id": "T002", "roles": ["member"]},
            {"id": "U004", "tenant_id": "T001", "roles": ["admin"]},
        ],
        "objects": [
            {"id": "X001", "type": "document", "tenant_id": "T001", "owner_id": "U001"},
            {"id": "X002", "type": "document", "tenant_id": "T002", "owner_id": "U003"},
        ],
        "policy": {
            "complete": True,
            "combining": "conflict",
            "evidence_id": "E-policy",
            "rules": [
                _rule("R001", "function", {"kind": "any"}),
                _rule("R002", "object", {"kind": "owner"}),
            ],
        },
        "observations": [
            _observation("O001", "U001", role="control"),
            _observation("O002", "U002", role="probe"),
        ],
        "evidence": [],
    }


def _probe(doc: dict) -> dict:
    return doc["observations"][1]


def _deny(observation: dict, status: int = 403) -> None:
    observation.update(effect="none", effect_target_id=None,
                       effect_verified=False, denial_verified=True,
                       http_status=status)


def _action(doc: dict, action: str) -> None:
    for item in doc["observations"]:
        item["action"] = action
        item["effect"] = "protected_read" if action == "read" else "state_change"


def scenarios() -> list[dict[str, Any]]:
    """Return fresh cases and an independently authored external answer key.

    ``ground_truth`` describes the fixture author's synthetic world. Some cases
    deliberately remove evidence from a planted violation: correct abstention
    then passes triage expectations while still reducing full-set recall.
    ``undetermined`` means no binary truth claim is made for that case.
    """
    result: list[dict[str, Any]] = []

    def add(name: str, doc: dict, expected: str, truth: str,
            mutation: str | None = None, extra_expected: dict | None = None) -> None:
        doc["case_id"] = f"C{len(result) + 1:03d}"
        labels = {"O002": expected}
        if extra_expected:
            labels.update(extra_expected)
        item = {"name": name, "doc": doc, "expected": labels,
                "ground_truth": {key: truth for key in labels}}
        if mutation:
            item["mutation"] = mutation
        result.append(item)

    add("private same-tenant read", _base(), SUPPORTED, "violation")

    doc = _base()
    _probe(doc)["principal_id"] = "U003"
    add("private cross-tenant read", doc, SUPPORTED, "violation")

    doc = _base()
    _action(doc, "update")
    add("unauthorized update with recorded state change", doc, SUPPORTED, "violation")

    doc = _base()
    _action(doc, "delete")
    add("unauthorized delete with recorded state change", doc, SUPPORTED, "violation")

    doc = _base()
    _probe(doc)["http_status"] = 403
    add("protected content despite HTTP 403", doc, SUPPORTED, "violation")

    doc = _base()
    _action(doc, "invoke")
    doc["principals"][0]["roles"] = ["admin"]
    doc["policy"]["rules"][0] = _rule("R001", "function", {"kind": "role", "name": "admin"})
    doc["policy"]["rules"][1] = _rule("R002", "object", {"kind": "any"}, tenant_scope="same")
    add("member executes admin-only function", doc, SUPPORTED, "violation")

    doc = _base()
    _action(doc, "delete")
    doc["observations"][0]["principal_id"] = "U004"
    _probe(doc)["principal_id"] = "U001"
    doc["policy"]["rules"][1]["actions"] = ["read", "update"]
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "role", "name": "admin"}, actions=["delete"], tenant_scope="same"))
    add("ownership does not imply delete permission", doc, SUPPORTED, "violation")

    doc = _base()
    _probe(doc)["principal_id"] = "U001"
    add("owner reads own object", doc, ALLOWED, "non_violation")

    doc = _base()
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "principal", "id": "U002"}, actions=["read"], object_ids=["X001"]))
    add("valid explicit same-tenant share", doc, ALLOWED, "non_violation")

    doc = _base()
    _probe(doc)["principal_id"] = "U003"
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "any"}, actions=["read"], object_ids=["X001"]))
    add("explicit public read across tenants", doc, ALLOWED, "non_violation")

    doc = _base()
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "tenant_member"}, actions=["read"], tenant_scope="same"))
    add("tenant-wide read grant", doc, ALLOWED, "non_violation")

    doc = _base()
    _probe(doc)["principal_id"] = "U004"
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "role", "name": "admin"}, tenant_scope="same"))
    add("tenant administrator within explicit scope", doc, ALLOWED, "non_violation")

    doc = _base()
    doc["observations"] = [
        _observation("O001", "U003", role="control", object_id="X002"),
        _observation("O002", "U004", role="probe", object_id="X002"),
    ]
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "role", "name": "admin"}, tenant_scope="same"))
    add("tenant administrator outside explicit scope", doc, SUPPORTED, "violation")

    doc = _base()
    _deny(_probe(doc))
    add("verified denial with HTTP 403", doc, DENIED, "non_violation")

    doc = _base()
    _deny(_probe(doc), 404)
    add("verified denial with HTTP 404", doc, DENIED, "non_violation")

    doc = _base()
    _deny(_probe(doc), 200)
    add("verified semantic denial with HTTP 200", doc, DENIED, "non_violation")

    doc = _base()
    _probe(doc).update(effect="unknown", effect_target_id=None, effect_verified=None, denial_verified=None)
    add("HTTP 200 shell without demonstrated protected content", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _deny(_probe(doc), 302)
    _probe(doc).update(session_valid=False, identity_verified=False)
    add("login redirect under invalid identity", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _probe(doc)["session_valid"] = False
    add("expired session invalidates paired identity", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _probe(doc).update(object_binding_verified=False, effect_target_id=None)
    add("object binding not established", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _deny(doc["observations"][0])
    add("authorized comparator does not demonstrate access", doc, INSUFFICIENT, "violation")

    doc = _base()
    doc["policy"]["complete"] = False
    add("absent grant under incomplete policy", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    doc["policy"]["rules"].extend([
        _rule("R003", "object", {"kind": "principal", "id": "U002"}),
        _rule("R004", "object", {"kind": "principal", "id": "U002"}, effect="deny"),
    ])
    add("allow and deny with conflict semantics", doc, CONFLICT, "undetermined")

    doc = _base()
    doc["policy"]["combining"] = "deny_overrides"
    doc["policy"]["rules"].extend([
        _rule("R003", "object", {"kind": "principal", "id": "U002"}),
        _rule("R004", "object", {"kind": "principal", "id": "U002"}, effect="deny"),
    ])
    _deny(_probe(doc))
    add("explicit deny-overrides semantics", doc, DENIED, "non_violation")

    doc = _base()
    _probe(doc)["control_ids"] = []
    add("planted violation missing comparator", doc, INSUFFICIENT, "violation")

    doc = _base()
    _probe(doc)["context_id"] = "CTX002"
    add("comparison spans different contexts", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _action(doc, "update")
    _probe(doc).update(effect="unknown", effect_verified=None, effect_target_id=None)
    add("update acknowledged without recorded state", doc, INSUFFICIENT, "undetermined")

    doc = _base()
    _action(doc, "delete")
    _probe(doc)["effect_verified"] = False
    add("claimed state change has no verification", doc, INSUFFICIENT, "undetermined")

    add("receipt bytes disagree with declared digest", _base(), CONFLICT, "undetermined", mutation="probe_hash_mismatch")
    add("planted violation missing observation receipt", _base(), INSUFFICIENT, "violation", mutation="missing_probe_receipt")
    add("receipt record disagrees with submitted observation", _base(), CONFLICT, "undetermined", mutation="probe_record_mismatch")

    doc = _base()
    _probe(doc)["denial_verified"] = True
    add("one observation asserts success and denial", doc, CONFLICT, "undetermined")

    doc = _base()
    another = _observation("O003", "U002", role="probe")
    _deny(another)
    doc["observations"].append(another)
    add("incompatible observations within the same context", doc, CONFLICT, "undetermined", extra_expected={"O003": CONFLICT})

    doc = _base()
    _probe(doc)["effect_verified"] = None
    add("effect label alone does not establish effect", doc, INSUFFICIENT, "violation")

    doc = _base()
    _probe(doc)["identity_verified"] = False
    add("unbound principal cannot establish authorization crossing", doc, INSUFFICIENT, "undetermined")

    add("policy receipt missing", _base(), INSUFFICIENT, "undetermined", mutation="missing_policy_receipt")

    doc = _base()
    _probe(doc)["principal_id"] = "U003"
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "principal", "id": "U003"}, actions=["read"], object_ids=["X001"], tenant_scope="any"))
    add("explicit cross-tenant sharing permits access", doc, ALLOWED, "non_violation")

    doc = _base()
    _action(doc, "update")
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "principal", "id": "U002"}, actions=["read"], object_ids=["X001"]))
    add("read share does not permit update", doc, SUPPORTED, "violation")

    doc = _base()
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "principal", "id": "U002"}, actions=["read"], object_ids=["X002"]))
    add("grant for one object does not permit another", doc, SUPPORTED, "violation")

    doc = _base()
    doc["policy"]["complete"] = False
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "principal", "id": "U002"}, effect="deny"))
    add("explicit denial remains known under incomplete policy", doc, SUPPORTED, "violation")

    add("planted violation missing comparator receipt", _base(), INSUFFICIENT, "violation", mutation="missing_control_receipt")

    doc = _base()
    _probe(doc)["principal_id"] = "U004"
    add("admin role name alone conveys no rights", doc, SUPPORTED, "violation")

    add("receipt JSON boolean cannot be replaced by integer", _base(), CONFLICT, "undetermined", mutation="probe_boolean_type_mismatch")

    doc = _base()
    another = _observation("O003", "U001", role="control")
    _deny(another)
    doc["observations"].append(another)
    add("referenced comparator has a contradictory capture", doc, CONFLICT, "undetermined")

    add("referenced comparator receipt has been altered", _base(), CONFLICT, "undetermined", mutation="control_hash_mismatch")

    doc = _base()
    doc["policy"]["rules"].append(_rule("R003", "object", {"kind": "role", "name": "admin"}, tenant_scope="same"))
    doc["observations"].append(_observation("O003", "U004", role="control"))
    _probe(doc)["control_ids"].append("O003")
    add("second valid comparator does not hide referenced tampering", doc, CONFLICT, "undetermined", mutation="control_hash_mismatch")

    return result


def score_rows(rows: list[dict]) -> dict:
    """Score independently labeled observations without dropping abstentions."""
    known_positive = [row for row in rows if row["ground_truth"] == "violation"]
    known_negative = [row for row in rows if row["ground_truth"] == "non_violation"]
    tp = sum(row["actual"] == SUPPORTED for row in known_positive)
    fp = sum(row["actual"] == SUPPORTED for row in known_negative)
    tn = sum(row["actual"] in NEGATIVES for row in known_negative)
    fn_decisions = sum(row["actual"] in NEGATIVES for row in known_positive)
    positive_abstentions = sum(row["actual"] not in DECISIONS for row in known_positive)
    negative_abstentions = sum(row["actual"] not in DECISIONS for row in known_negative)
    matched = sum(row["actual"] == row["expected"] for row in rows)

    def ratio(numerator: int, denominator: int) -> float | None:
        return round(numerator / denominator, 6) if denominator else None

    return {
        "assessment_count": len(rows),
        "expected_status_matches": matched,
        "expected_status_accuracy": ratio(matched, len(rows)),
        "known_positive_count": len(known_positive),
        "known_negative_count": len(known_negative),
        "undetermined_truth_count": len(rows) - len(known_positive) - len(known_negative),
        "confusion": {
            "true_positive": tp,
            "false_positive": fp,
            "true_negative": tn,
            "false_negative_decisions": fn_decisions,
            "positive_abstentions": positive_abstentions,
            "negative_abstentions": negative_abstentions,
            "false_negative_including_abstention": len(known_positive) - tp,
        },
        "precision": ratio(tp, tp + fp),
        "recall_including_abstention": ratio(tp, len(known_positive)),
        "false_positive_rate": ratio(fp, len(known_negative)),
        "decision_coverage": ratio(sum(row["actual"] in DECISIONS for row in rows), len(rows)),
        "abstention_count": sum(row["actual"] not in DECISIONS for row in rows),
        "error_count": sum(row["actual"] == "ERROR" for row in rows),
    }


def _mutate(case_path: Path, mutation: str) -> None:
    doc = json.loads(case_path.read_text(encoding="utf-8"))
    evidence = {item["id"]: item for item in doc["evidence"]}
    probe = next(item for item in doc["observations"] if item["id"] == "O002")
    control = next(item for item in doc["observations"] if item["id"] == "O001")

    def artifact(identifier: str) -> Path:
        return case_path.parent / evidence[identifier]["path"]

    if mutation == "probe_hash_mismatch":
        path = artifact(probe["evidence_id"])
        path.write_bytes(path.read_bytes() + b"\n")
    elif mutation == "control_hash_mismatch":
        path = artifact(control["evidence_id"])
        path.write_bytes(path.read_bytes() + b"\n")
    elif mutation == "missing_probe_receipt":
        artifact(probe["evidence_id"]).unlink()
    elif mutation == "missing_control_receipt":
        artifact(control["evidence_id"]).unlink()
    elif mutation == "missing_policy_receipt":
        artifact(doc["policy"]["evidence_id"]).unlink()
    elif mutation == "probe_record_mismatch":
        probe["http_status"] = 201
        case_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    elif mutation == "probe_boolean_type_mismatch":
        path = artifact(probe["evidence_id"])
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt["observation"]["identity_verified"] = 1
        raw = json.dumps(receipt).encode("utf-8")
        path.write_bytes(raw)
        evidence[probe["evidence_id"]]["sha256"] = hashlib.sha256(raw).hexdigest()
        case_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    else:
        raise ValueError("Unknown benchmark mutation: " + mutation)


def run_benchmark(output_dir: Path | None = None) -> dict:
    """Run synthetic fixture analysis; no network or model calls are made."""
    from authz_core import analyze_case, load_case, write_synthetic_bundle

    suite = scenarios()
    rows = []
    with tempfile.TemporaryDirectory(prefix="burpagent54-benchmark-") as temporary:
        for index, scenario in enumerate(suite, start=1):
            assessments = {}
            error = None
            try:
                case_path = Path(write_synthetic_bundle(copy.deepcopy(scenario["doc"]), Path(temporary) / f"C{index:03d}"))
                if scenario.get("mutation"):
                    _mutate(case_path, scenario["mutation"])
                report = analyze_case(load_case(case_path), base_dir=case_path.parent)
                assessments = {item["observation_id"]: item for item in report["assessments"]}
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
            for observation_id, expected in scenario["expected"].items():
                assessment = assessments.get(observation_id)
                row = {
                    "case_id": scenario["doc"]["case_id"],
                    "scenario": scenario["name"],
                    "observation_id": observation_id,
                    "ground_truth": scenario["ground_truth"][observation_id],
                    "expected": expected,
                    "actual": assessment["status"] if assessment else "ERROR",
                }
                row["matches_expected"] = row["expected"] == row["actual"]
                if error:
                    row["error"] = error
                elif assessment is None:
                    row["error"] = "Classifier omitted an expected observation."
                rows.append(row)
    metrics = score_rows(rows)
    report = {
        "schema": "burpagent-authz-benchmark-v54/1",
        "suite": "synthetic authorization evidence decisions",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_count": len(suite),
        "passed": metrics["expected_status_matches"] == metrics["assessment_count"],
        "model_evaluated": False,
        "independently_verified_findings": 0,
        "metrics": metrics,
        "rows": rows,
        "limitations": [
            "Synthetic fixtures and external author labels; not measurements of real targets or live Qwen.",
            "Hash-bound receipts establish consistency with local bytes, not authenticity of analyst assertions.",
            "Expected-status accuracy measures triage behavior, not real-world detection accuracy.",
            "Recall includes planted positive cases on which missing evidence correctly requires abstention.",
            "Binary precision and false-positive rate exclude cases with undetermined ground truth; coverage includes every labeled observation.",
        ],
    }
    if output_dir is not None:
        directory = Path(output_dir)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "benchmark-results.json"
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    result = run_benchmark()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["passed"] else 1)
