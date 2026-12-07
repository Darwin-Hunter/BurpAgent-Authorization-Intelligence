"""Authorization policy and recorded-evidence analysis, with no network operations.

Record digests establish byte integrity and binding, never the truth of a capture.
All findings are assessments of submitted records, not independently verified bugs.
"""
from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter
from pathlib import Path, PurePosixPath
import re

VERSION = "5.4.3"
CASE_SCHEMA = "burpagent-authz-case-v54/1"
REPORT_SCHEMA = "burpagent-authz-review-v54/1"
MAX_BYTES = 2 * 1024 * 1024
ACTIONS = {"read", "update", "delete", "create", "invoke"}
STATUSES = {"SUPPORTED_POLICY_VIOLATION", "EXPECTED_ACCESS", "DENIAL_OBSERVED",
            "INSUFFICIENT_EVIDENCE", "CONFLICTING_EVIDENCE"}
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


class CaseError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CaseError("Duplicate JSON key: " + key[:64])
        result[key] = value
    return result


def parse_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(CaseError("Non-finite JSON number")))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise CaseError("Invalid JSON (" + type(exc).__name__ + ")") from None


def read_json(path, maximum=MAX_BYTES):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise CaseError("Expected a regular JSON file: " + path.name)
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise CaseError("JSON exceeds size limit")
    return parse_json(raw)


def _keys(obj, required, optional=(), where="object"):
    if not isinstance(obj, dict) or not set(required) <= set(obj) or set(obj) - set(required) - set(optional):
        raise CaseError("Invalid fields in " + where)


def _id(value, where="identifier"):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise CaseError("Invalid " + where + "; use short aliases, not secrets or URLs")
    return value


def _enum(value, values, where):
    if not isinstance(value, str) or value not in values:
        raise CaseError("Invalid " + where)


def _list(value, maximum, where, minimum=0):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise CaseError("Invalid " + where + " list size")
    return value


def _ids(value, maximum, where, minimum=0):
    for item in _list(value, maximum, where, minimum):
        _id(item, where)
    if len(set(value)) != len(value):
        raise CaseError("Duplicate " + where)


def _bool(value, where, nullable=False):
    if type(value) is not bool and not (nullable and value is None):
        raise CaseError("Expected boolean" + (" or null" if nullable else "") + " for " + where)


def validate_case(doc):
    _keys(doc, {"schema", "project_id", "case_id", "context_id", "dataset", "principals", "objects",
                "policy", "observations", "evidence"}, where="case")
    if doc["schema"] != CASE_SCHEMA:
        raise CaseError("Expected " + CASE_SCHEMA)
    for key in ("project_id", "case_id", "context_id"):
        _id(doc[key], key)
    _enum(doc["dataset"], {"synthetic", "analyst"}, "dataset")
    principals = {}
    for item in _list(doc["principals"], 40, "principals", 1):
        _keys(item, {"id", "tenant_id", "roles"}, where="principal")
        _id(item["id"]); _id(item["tenant_id"])
        _ids(item["roles"], 12, "roles")
        if item["id"] in principals:
            raise CaseError("Duplicate principal")
        principals[item["id"]] = item
    objects = {}
    for item in _list(doc["objects"], 40, "objects", 1):
        _keys(item, {"id", "type", "tenant_id", "owner_id"}, where="resource")
        for key in ("id", "type", "tenant_id"):
            _id(item[key])
        if item["owner_id"] is not None and (not isinstance(item["owner_id"], str) or item["owner_id"] not in principals):
            raise CaseError("Unknown owner_id")
        if item["id"] in objects:
            raise CaseError("Duplicate object")
        objects[item["id"]] = item
    policy = doc["policy"]
    _keys(policy, {"complete", "combining", "rules", "evidence_id"}, where="policy")
    _bool(policy["complete"], "policy.complete")
    _enum(policy["combining"], {"conflict", "deny_overrides"}, "policy combining")
    _id(policy["evidence_id"])
    rule_ids = set()
    for rule in _list(policy["rules"], 200, "rules"):
        _keys(rule, {"id", "level", "effect", "actions", "resource_type", "subject", "tenant_scope"},
              {"object_ids"}, "rule")
        _id(rule["id"])
        if rule["id"] in rule_ids:
            raise CaseError("Duplicate policy rule")
        rule_ids.add(rule["id"])
        _enum(rule["level"], {"function", "object"}, "rule level")
        _enum(rule["effect"], {"allow", "deny"}, "rule effect")
        _enum(rule["tenant_scope"], {"same", "any"}, "tenant scope")
        if rule["resource_type"] != "*":
            _id(rule["resource_type"], "resource type")
        _ids(rule["actions"], 5, "actions", 1)
        if not set(rule["actions"]) <= ACTIONS:
            raise CaseError("Unknown action")
        subject = rule["subject"]
        if not isinstance(subject, dict):
            raise CaseError("Invalid subject")
        kind = subject.get("kind")
        _enum(kind, {"any", "owner", "tenant_member", "principal", "role"}, "subject kind")
        _keys(subject, {"kind", "id"} if kind == "principal" else {"kind", "name"} if kind == "role" else {"kind"}, where="subject")
        if kind == "principal" and (not isinstance(subject["id"], str) or subject["id"] not in principals):
            raise CaseError("Rule refers to unknown principal")
        if kind == "role":
            _id(subject["name"], "role")
        if "object_ids" in rule:
            _ids(rule["object_ids"], 40, "rule object IDs", 1)
            if not set(rule["object_ids"]) <= set(objects):
                raise CaseError("Rule refers to unknown object")
    obs_ids = set()
    for obs in _list(doc["observations"], 200, "observations"):
        _keys(obs, {"id", "principal_id", "object_id", "action", "context_id", "role", "session_valid",
                    "identity_verified", "object_binding_verified", "effect", "effect_target_id", "effect_verified",
                    "denial_verified", "http_status", "control_ids", "evidence_id"}, where="observation")
        for key in ("id", "principal_id", "object_id", "context_id", "evidence_id"):
            _id(obs[key], key)
        if obs["id"] in obs_ids:
            raise CaseError("Duplicate observation")
        obs_ids.add(obs["id"])
        if obs["principal_id"] not in principals or obs["object_id"] not in objects:
            raise CaseError("Observation refers to unknown principal/object")
        _enum(obs["action"], ACTIONS, "observation action")
        _enum(obs["role"], {"probe", "control"}, "observation role")
        _enum(obs["effect"], {"protected_read", "state_change", "none", "unknown"}, "effect")
        if obs["effect_target_id"] is not None:
            _id(obs["effect_target_id"], "effect target")
        for key in ("session_valid", "identity_verified", "object_binding_verified", "effect_verified", "denial_verified"):
            _bool(obs[key], key, nullable=True)
        status = obs["http_status"]
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            raise CaseError("Invalid HTTP status")
        _ids(obs["control_ids"], 12, "control IDs")
        if obs["id"] in obs["control_ids"]:
            raise CaseError("An observation cannot be its own control")
    evidence_ids = set()
    for ev in _list(doc["evidence"], 201, "evidence"):
        _keys(ev, {"id", "kind", "path", "sha256"}, where="evidence")
        _id(ev["id"])
        _enum(ev["kind"], {"policy", "observation"}, "evidence kind")
        if ev["id"] in evidence_ids:
            raise CaseError("Duplicate evidence ID")
        evidence_ids.add(ev["id"])
        path = ev["path"]
        if not isinstance(path, str) or len(path) > 240 or not re.fullmatch(r"[A-Za-z0-9_./-]+", path):
            raise CaseError("Use a relative evidence path with simple ASCII filenames")
        parts = PurePosixPath(path).parts
        if not parts or PurePosixPath(path).is_absolute() or any(x in (".", "..") for x in path.split("/")) or path.endswith("/") or "//" in path:
            raise CaseError("Unsafe evidence path")
        if not isinstance(ev["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", ev["sha256"]):
            raise CaseError("Invalid evidence digest")
    actions = sorted({a for r in policy["rules"] for a in r["actions"]} | {o["action"] for o in doc["observations"]} or {"read"})
    if len(principals) * len(objects) * len(actions) > 5000:
        raise CaseError("Authorization matrix exceeds 5000 cells; split the project")
    return doc


def load_case(path):
    return validate_case(read_json(path))


def policy_record(doc):
    return {"schema": "burpagent-authz-policy-record-v54/1", "dataset": doc["dataset"],
            "project_id": doc["project_id"], "case_id": doc["case_id"], "context_id": doc["context_id"],
            "principals": doc["principals"], "objects": doc["objects"], "policy": doc["policy"]}


def observation_record(doc, obs):
    return {"schema": "burpagent-authz-observation-record-v54/1", "dataset": doc["dataset"],
            "project_id": doc["project_id"], "case_id": doc["case_id"], "context_id": doc["context_id"], "observation": obs}


def write_synthetic_bundle(doc, directory):
    """Make clearly labelled synthetic fixtures; never manufacture analyst evidence."""
    doc = copy.deepcopy(validate_case(doc))
    if doc["dataset"] != "synthetic":
        raise CaseError("Synthetic fixture writer requires dataset=synthetic")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():
        raise CaseError("Unsafe synthetic directory")
    (directory / "evidence").mkdir(exist_ok=True)
    if (directory / "evidence").is_symlink():
        raise CaseError("Unsafe evidence directory")
    records = [(doc["policy"]["evidence_id"], "policy", policy_record(doc))]
    records += [(o["evidence_id"], "observation", observation_record(doc, o)) for o in doc["observations"]]
    if len({r[0] for r in records}) != len(records):
        raise CaseError("Each receipt needs its own evidence ID")
    evidence = []
    for i, (eid, kind, record) in enumerate(records):
        relative = f"evidence/record-{i:03d}.json"
        raw = json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8")
        with (directory / relative).open("xb") as stream:
            stream.write(raw)
        evidence.append({"id": eid, "kind": kind, "path": relative, "sha256": digest(raw)})
    doc["evidence"] = evidence
    path = directory / "case.json"
    with path.open("x", encoding="utf-8") as stream:
        json.dump(doc, stream, ensure_ascii=False, indent=2)
    return path


def evidence_integrity(doc, base_dir):
    expected = {doc["policy"]["evidence_id"]: ("policy", policy_record(doc))}
    duplicates = set()
    for obs in doc["observations"]:
        eid = obs["evidence_id"]
        if eid in expected:
            duplicates.add(eid)
        expected[eid] = ("observation", observation_record(doc, obs))
    supplied = {e["id"]: e for e in doc["evidence"]}
    result = {}
    base = Path(base_dir).resolve() if base_dir is not None else None
    for eid, (kind, record) in expected.items():
        state = "MISSING"
        ev = supplied.get(eid)
        if eid in duplicates:
            state = "BINDING_MISMATCH"
        elif ev is not None and ev["kind"] != kind:
            state = "BINDING_MISMATCH"
        elif ev is not None and base is not None:
            candidate = base.joinpath(*PurePosixPath(ev["path"]).parts)
            unsafe = False
            cursor = base
            for part in PurePosixPath(ev["path"]).parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    unsafe = True
                    break
            if unsafe or not candidate.resolve().is_relative_to(base):
                state = "UNSAFE_PATH"
            elif candidate.is_file():
                try:
                    with candidate.open("rb") as stream:
                        raw = stream.read(MAX_BYTES + 1)
                    if len(raw) > MAX_BYTES:
                        state = "TOO_LARGE"
                    elif digest(raw) != ev["sha256"]:
                        state = "HASH_MISMATCH"
                    elif canonical(parse_json(raw)) != canonical(record):
                        state = "BINDING_MISMATCH"
                    else:
                        state = "MATCHED_RECORD"
                except (OSError, CaseError):
                    state = "UNREADABLE"
        result[eid] = {"id": eid, "kind": kind, "status": state}
    return result


def evaluate_policy(doc, principal_id, object_id, action):
    principal = next(x for x in doc["principals"] if x["id"] == principal_id)
    resource = next(x for x in doc["objects"] if x["id"] == object_id)
    levels, matches = {}, []
    for level in ("function", "object"):
        effects = set()
        for rule in doc["policy"]["rules"]:
            if rule["level"] != level or action not in rule["actions"] or rule["resource_type"] not in ("*", resource["type"]):
                continue
            if "object_ids" in rule and object_id not in rule["object_ids"]:
                continue
            same = principal["tenant_id"] == resource["tenant_id"]
            if rule["tenant_scope"] == "same" and not same:
                continue
            subject = rule["subject"]
            match = {"any": True, "owner": resource["owner_id"] == principal_id,
                     "tenant_member": same, "principal": subject.get("id") == principal_id,
                     "role": subject.get("name") in principal["roles"]}[subject["kind"]]
            if match:
                effects.add(rule["effect"])
                matches.append(rule["id"])
        if effects == {"allow", "deny"}:
            levels[level] = "DENY" if doc["policy"]["combining"] == "deny_overrides" else "CONFLICT"
        elif effects:
            levels[level] = next(iter(effects)).upper()
        else:
            levels[level] = "DENY" if doc["policy"]["complete"] else "UNKNOWN"
    values = set(levels.values())
    verdict = ("CONFLICT" if "CONFLICT" in values else "DENY" if "DENY" in values else
               "ALLOW" if values == {"ALLOW"} else "UNKNOWN")
    return {"verdict": verdict, **levels, "rule_ids": sorted(matches),
            "basis": "declared_policy", "complete": doc["policy"]["complete"]}


def _context_valid(obs, doc):
    return (obs["context_id"] == doc["context_id"] and obs["session_valid"] is True
            and obs["identity_verified"] is True and obs["object_binding_verified"] is True)


def _effect(obs):
    expected = "protected_read" if obs["action"] == "read" else "state_change"
    return (obs["effect"] == expected and obs["effect_verified"] is True
            and obs["effect_target_id"] == obs["object_id"])


def analyze_case(doc, base_dir=None):
    doc = validate_case(doc)
    integrity = evidence_integrity(doc, base_dir)
    by_id = {o["id"]: o for o in doc["observations"]}
    policies = {o["id"]: evaluate_policy(doc, o["principal_id"], o["object_id"], o["action"]) for o in doc["observations"]}
    records_ok = lambda o: integrity[o["evidence_id"]]["status"] == "MATCHED_RECORD"
    capture_conflicts = {}
    for obs in doc["observations"]:
        related = []
        if _context_valid(obs, doc) and records_ok(obs):
            if _effect(obs) and obs["denial_verified"] is True:
                related.append(obs["id"])
            for other in doc["observations"]:
                if other["id"] == obs["id"]:
                    continue
                keys = ("principal_id", "object_id", "action", "context_id")
                if all(obs[k] == other[k] for k in keys) and _context_valid(other, doc) and records_ok(other):
                    denied = obs["effect"] == "none" and obs["denial_verified"] is True
                    other_denied = other["effect"] == "none" and other["denial_verified"] is True
                    if (_effect(obs) and other_denied) or (denied and _effect(other)):
                        related.append(other["id"])
        capture_conflicts[obs["id"]] = related
    assessments = []
    for obs in doc["observations"]:
        policy = policies[obs["id"]]
        missing, reasons = [], []
        conflicts = []
        related_ids = [doc["policy"]["evidence_id"], obs["evidence_id"]]
        for eid in related_ids:
            status = integrity[eid]["status"]
            if status in ("HASH_MISMATCH", "BINDING_MISMATCH", "UNSAFE_PATH"):
                conflicts.append("EVIDENCE_" + status)
            elif status != "MATCHED_RECORD":
                missing.append("POLICY_RECORD" if eid == doc["policy"]["evidence_id"] else "OBSERVATION_RECORD")
        if policy["verdict"] == "CONFLICT":
            conflicts.append("POLICY_CONFLICT")
        if policy["verdict"] == "UNKNOWN":
            missing.append("KNOWN_POLICY")
        if obs["context_id"] != doc["context_id"]:
            missing.append("SAME_CONTEXT")
        if obs["session_valid"] is not True or obs["identity_verified"] is not True:
            missing.append("VERIFIED_IDENTITY")
        if obs["object_binding_verified"] is not True:
            missing.append("OBJECT_BINDING")
        successful = _effect(obs)
        denied = obs["effect"] == "none" and obs["denial_verified"] is True
        if successful and obs["denial_verified"] is True:
            conflicts.append("CONTRADICTORY_EFFECT")
        if obs["effect"] in ("protected_read", "state_change") and not successful:
            missing.append("PROTECTED_EFFECT" if obs["action"] == "read" else "STATE_READBACK")
        if not successful and not denied:
            missing.append("OBSERVED_OUTCOME")
        if obs["effect_target_id"] not in (None, obs["object_id"]):
            missing.append("OBJECT_BINDING")
        # A contradictory capture must also invalidate its use as another row's control.
        if capture_conflicts[obs["id"]]:
            conflicts.append("CONFLICTING_CAPTURE")
            related_ids.extend(by_id[x]["evidence_id"] for x in capture_conflicts[obs["id"]])
        valid_controls = []
        for cid in obs["control_ids"]:
            control = by_id.get(cid)
            if control is None:
                continue
            related_ids.append(control["evidence_id"])
            cstatus = integrity[control["evidence_id"]]["status"]
            if cstatus in ("HASH_MISMATCH", "BINDING_MISMATCH", "UNSAFE_PATH"):
                conflicts.append("CONTROL_EVIDENCE_" + cstatus)
            if capture_conflicts[cid]:
                conflicts.append("CONFLICTING_CONTROL")
                related_ids.extend(by_id[x]["evidence_id"] for x in capture_conflicts[cid])
            if policies[cid]["verdict"] == "CONFLICT":
                conflicts.append("CONTROL_POLICY_CONFLICT")
            same = all(control[k] == obs[k] for k in ("object_id", "action", "context_id"))
            if (control["role"] == "control" and control["principal_id"] != obs["principal_id"] and same
                    and policies[cid]["verdict"] == "ALLOW" and _context_valid(control, doc) and _effect(control)
                    and control["denial_verified"] is not True and records_ok(control) and not capture_conflicts[cid]):
                valid_controls.append(cid)
        if successful and policy["verdict"] == "DENY" and not valid_controls:
            missing.append("AUTHORIZED_CONTROL")
        if conflicts:
            status = "CONFLICTING_EVIDENCE"
        elif missing:
            status = "INSUFFICIENT_EVIDENCE"
        elif denied:
            status = "DENIAL_OBSERVED"
            reasons.append("DENIAL_RECORDED_FOR_THIS_OBSERVATION_ONLY")
            if policy["verdict"] == "ALLOW":
                reasons.append("EXPECTED_ALLOW_BUT_DENIED")
        elif successful and policy["verdict"] == "ALLOW":
            status = "EXPECTED_ACCESS"
            reasons.append("EXPLICIT_POLICY_ALLOWS_ACCESS")
        elif successful and policy["verdict"] == "DENY":
            status = "SUPPORTED_POLICY_VIOLATION"
            reasons += ["POLICY_DENIES_ACCESS", "BOUND_PROTECTED_EFFECT", "AUTHORIZED_CONTROL_PRESENT"]
        else:
            status = "INSUFFICIENT_EVIDENCE"
        category = "BFLA" if policy["function"] == "DENY" else "BOLA" if policy["function"] == "ALLOW" and policy["object"] == "DENY" else "UNDETERMINED"
        principal = next(p for p in doc["principals"] if p["id"] == obs["principal_id"])
        resource = next(r for r in doc["objects"] if r["id"] == obs["object_id"])
        # Roles are derived from the declared case bindings, never from an ID's
        # spelling. A policy/control receipt alone cannot attest this probe's
        # observed effect. Duplicate bindings retain all roles and their
        # existing integrity failure; these labels never authenticate a record.
        bound_evidence = []
        control_evidence = {by_id[c]["evidence_id"] for c in obs["control_ids"] if c in by_id}
        for eid in sorted(set(related_ids)):
            roles = []
            if eid == obs["evidence_id"]:
                roles.append("observation")
            if eid == doc["policy"]["evidence_id"]:
                roles.append("policy")
            if eid in control_evidence:
                roles.append("control")
            bound_evidence.append({"id": eid, "roles": roles or ["related"]})
        assessments.append({"observation_id": obs["id"], "role": obs["role"], "principal_id": obs["principal_id"],
                            "object_id": obs["object_id"], "action": obs["action"], "status": status,
                            "category": category, "boundary": "same_tenant" if principal["tenant_id"] == resource["tenant_id"] else "cross_tenant",
                            "policy": policy, "missing": sorted(set(missing)), "reasons": sorted(set(reasons + conflicts)),
                            "evidence_ids": sorted(set(related_ids)), "evidence_bindings": bound_evidence,
                            "valid_controls": valid_controls,
                            "observed_effect": obs["effect"], "http_status": obs["http_status"],
                            "evidence_conditions": {"session_valid": obs["session_valid"], "identity_verified": obs["identity_verified"],
                                "same_context": obs["context_id"] == doc["context_id"], "object_binding_verified": obs["object_binding_verified"],
                                "effect_target_matches": obs["effect_target_id"] == obs["object_id"],
                                "effect_verified": obs["effect_verified"], "denial_verified": obs["denial_verified"]}})
    actions = sorted({a for r in doc["policy"]["rules"] for a in r["actions"]} | {o["action"] for o in doc["observations"]} or {"read"})
    matrix = []
    for principal in doc["principals"]:
        for resource in doc["objects"]:
            for action in actions:
                policy = evaluate_policy(doc, principal["id"], resource["id"], action)
                ids = [o["id"] for o in doc["observations"] if o["principal_id"] == principal["id"] and o["object_id"] == resource["id"] and o["action"] == action and o["context_id"] == doc["context_id"]]
                matrix.append({"principal_id": principal["id"], "tenant_id": principal["tenant_id"], "object_id": resource["id"],
                               "object_tenant_id": resource["tenant_id"], "action": action, **policy,
                               "observations": ids, "tested": bool(ids)})
    probes = [a for a in assessments if a["role"] == "probe"]
    counts = {s: sum(a["status"] == s for a in probes) for s in sorted(STATUSES)}
    return {"schema": REPORT_SCHEMA, "version": VERSION, "source_sha256": digest(canonical(doc)),
            "project_id": doc["project_id"], "case_id": doc["case_id"], "context_id": doc["context_id"], "dataset": doc["dataset"],
            "assessments": assessments, "matrix": matrix, "evidence_integrity": list(integrity.values()),
            "summary": {"probe_count": len(probes), "control_count": len(assessments) - len(probes), "status_counts": counts,
                        "matrix_cells": len(matrix), "observed_cells": sum(r["tested"] for r in matrix),
                        "matched_records": sum(r["status"] == "MATCHED_RECORD" for r in integrity.values()),
                        "independently_verified_findings": 0, "target_requests": 0},
            "limits": ["Record integrity and binding are checked; capture authenticity and policy correctness remain analyst responsibilities.",
                       "SUPPORTED_POLICY_VIOLATION is support in submitted records, not an independently verified vulnerability.",
                       "Synthetic results measure this fixed rule-and-fixture contract, not real-world discovery or Qwen accuracy.",
                       "An observed matrix cell can still lack adequate evidence; unobserved cells are not tested.",
                       "Role, tenant, sharing and policy changes require a new context and fresh records."]}
