"""Check a structured advisory against its submitted, typed observation facts.

These rules detect selected contradictions, unsupported definitive claims and
citation gaps. Passing them does not authenticate evidence or establish ground
truth. Conservative uncertainty remains permitted, even when it disagrees with
the deterministic classifier. Inputs and the model's assessment are never changed.
"""
from __future__ import annotations

import re


RULES_VERSION = "authz-consistency-v542/1"
DEFINITE = {"DENIAL_OBSERVED", "EXPECTED_ACCESS", "SUPPORTED_POLICY_VIOLATION"}
CONSERVATIVE = {"INSUFFICIENT_EVIDENCE", "CONFLICTING_EVIDENCE"}
ROLES = {"observation", "policy", "control", "related"}
POLICIES = {"ALLOW", "DENY", "UNKNOWN", "CONFLICT"}
ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
CONTEXT_FIELDS = ("session_valid", "identity_verified", "same_context", "object_binding_verified")
DENIAL_IGNORED_GAPS = {"POLICY_RECORD", "KNOWN_POLICY", "AUTHORIZED_CONTROL"}
DENIAL_IGNORED_CONFLICTS = {"POLICY_CONFLICT", "CONFLICTING_CONTROL", "CONTROL_POLICY_CONFLICT"}


def _id(value):
    return isinstance(value, str) and ID_PATTERN.fullmatch(value) is not None


def _ids(value, maximum=8):
    if not isinstance(value, list):
        return []
    return [item for item in value[:maximum] if _id(item)]


def _fact(value):
    """Only small JSON scalar values enter diagnostics; never arbitrary prose."""
    if value is None or type(value) is bool:
        return value
    if type(value) is int and -100000 <= value <= 100000:
        return value
    if _id(value):
        return value
    return None


def _roles(entry):
    roles = entry.get("roles")
    if (not isinstance(roles, list) or not roles or len(roles) > len(ROLES)
            or any(not isinstance(role, str) or role not in ROLES for role in roles)
            or len(set(roles)) != len(roles)):
        return set()
    return set(roles)


def check_model_consistency(review, row):
    """Return bounded diagnostics; do not infer or substitute a corrected verdict.

    ``review`` is one already structure-validated model row. ``row`` is its
    corresponding model-input row, including evidence roles and own receipt IDs.
    No classifier verdict, model confidence, HTTP status or tenant difference is
    used as proof. A known deny on either permission level can support a policy
    violation; an observed denial itself does not require a permission policy.
    """
    issues = []
    review = review if isinstance(review, dict) else {}
    row = row if isinstance(row, dict) else {}
    assessment = review.get("assessment")

    def add(code, kind, field, message, facts):
        issues.append({"code": code, "kind": kind, "field": field, "message": message, "facts": facts})

    def result():
        return {"status": "ISSUES_FOUND" if issues else "CHECKS_PASSED",
                "rules_version": RULES_VERSION, "issues": issues}

    if isinstance(assessment, str) and assessment in CONSERVATIVE:
        return result()
    if not isinstance(assessment, str) or assessment not in DEFINITE:
        add("ASSESSMENT_NOT_SUPPORTED", "unsupported_claim", "assessment",
            "The advisory assessment is outside this consistency contract.", {"assessment": _fact(assessment)})
        return result()

    conditions = row.get("evidence_conditions")
    conditions = conditions if isinstance(conditions, dict) else {}
    evidence = row.get("evidence")
    evidence = evidence if isinstance(evidence, list) else []
    # A receipt needs both an explicit own-observation ID and a recognized role.
    entries = {item["id"]: item for item in evidence[:256]
               if isinstance(item, dict) and _id(item.get("id"))}
    own_ids = set(_ids(row.get("observation_evidence_ids")))
    own_entries = [entries[eid] for eid in own_ids if eid in entries and "observation" in _roles(entries[eid])]
    own_matched = bool(own_entries) and all(entry.get("integrity") == "MATCHED_RECORD" for entry in own_entries)
    citations = _ids(review.get("evidence_ids"))
    cited_own = [entries[eid] for eid in citations if eid in own_ids and eid in entries and "observation" in _roles(entries[eid])]
    if not cited_own:
        add("OWN_OBSERVATION_CITATION_MISSING", "citation_gap", "evidence_ids",
            "A definitive outcome needs a citation to this observation's own record.",
            {"cited_ids": citations, "own_observation_evidence_ids": sorted(own_ids)})
    elif not any(entry.get("integrity") == "MATCHED_RECORD" for entry in cited_own):
        add("CITED_OBSERVATION_RECORD_UNMATCHED", "citation_gap", "evidence_ids",
            "The cited observation record does not have matching local integrity and binding.",
            {"cited_ids": citations, "integrity": [_fact(entry.get("integrity")) for entry in cited_own[:8]]})

    context_failures = [name for name in CONTEXT_FIELDS if conditions.get(name) is not True]
    if context_failures:
        add("OBSERVATION_CONTEXT_UNCONFIRMED", "unsupported_claim", "evidence_conditions",
            "The outcome is not fully bound to a valid identity, object and context.",
            {name: _fact(conditions.get(name)) for name in context_failures})

    gaps = row.get("evidence_gaps")
    conflicts = row.get("conflicts")
    if not isinstance(gaps, list) or not isinstance(conflicts, list):
        add("EVIDENCE_COMPLETENESS_UNKNOWN", "unsupported_claim", "evidence_gaps",
            "Evidence gap and conflict metadata must be available for a definitive claim.", {})
    gaps = gaps if isinstance(gaps, list) else []
    conflicts = conflicts if isinstance(conflicts, list) else []
    if assessment == "DENIAL_OBSERVED":
        gaps = [gap for gap in gaps if not isinstance(gap, str) or gap not in DENIAL_IGNORED_GAPS]
        filtered = []
        for conflict in conflicts:
            if isinstance(conflict, str):
                if conflict in DENIAL_IGNORED_CONFLICTS or conflict.startswith("CONTROL_"):
                    continue
                # The generic code can describe a policy receipt. A matched own
                # receipt, checked separately, prevents that policy problem from
                # being mistaken for a contradiction in the observed denial.
                if conflict.startswith("EVIDENCE_") and own_matched:
                    continue
            filtered.append(conflict)
        conflicts = filtered
    if gaps:
        add("DEFINITE_CLAIM_WITH_EVIDENCE_GAPS", "unsupported_claim", "evidence_gaps",
            "Relevant evidence requirements remain unresolved.",
            {"gap_count": min(len(gaps), 100000), "gap_codes": _ids(gaps)})
    if conflicts:
        add("DEFINITE_CLAIM_WITH_CONFLICTS", "unsupported_claim", "conflicts",
            "Relevant evidence contains an unresolved conflict.",
            {"conflict_count": min(len(conflicts), 100000), "conflict_codes": _ids(conflicts)})

    effect = row.get("observed_effect")
    effect_verified = conditions.get("effect_verified")
    denial_verified = conditions.get("denial_verified")
    target_matches = conditions.get("effect_target_matches")
    effect_facts = {"observed_effect": _fact(effect), "effect_verified": _fact(effect_verified),
                    "effect_target_matches": _fact(target_matches), "denial_verified": _fact(denial_verified)}
    verified_effect = (isinstance(effect, str) and effect in {"protected_read", "state_change"}
                       and effect_verified is True and target_matches is True)
    if assessment == "DENIAL_OBSERVED":
        if verified_effect:
            add("DENIAL_CONTRADICTS_RECORDED_EFFECT", "contradiction", "assessment",
                "The submitted record shows a verified protected effect, not a denied outcome.", effect_facts)
        if effect != "none" or denial_verified is not True:
            add("DENIAL_OUTCOME_UNCONFIRMED", "unsupported_claim", "assessment",
                "An observed denial requires no protected effect and an explicitly verified denial.", effect_facts)
        return result()

    action = row.get("action")
    expected_effect = "protected_read" if action == "read" else "state_change" if isinstance(action, str) and action in {"create", "update", "delete", "invoke"} else None
    if expected_effect is None or effect != expected_effect or effect_verified is not True or target_matches is not True:
        add("PROTECTED_EFFECT_UNCONFIRMED", "unsupported_claim", "assessment",
            "The claimed access needs a verified effect of the correct kind on this object.",
            {"action": _fact(action), **effect_facts})
    if denial_verified is True:
        add("ACCESS_CONFLICTS_WITH_RECORDED_DENIAL", "contradiction", "assessment",
            "The access claim conflicts with an explicitly verified denial in the submitted record.", effect_facts)
    elif denial_verified is not None and type(denial_verified) is not bool:
        add("DENIAL_FLAG_TYPE_UNKNOWN", "unsupported_claim", "evidence_conditions.denial_verified",
            "The denial flag must be a boolean or unknown, not a truthy substitute.",
            {"denial_verified": _fact(denial_verified)})

    function_policy = row.get("function_policy")
    object_policy = row.get("object_policy")
    policy_facts = {"function_policy": _fact(function_policy), "object_policy": _fact(object_policy)}
    known_values = all(isinstance(value, str) and value in POLICIES for value in (function_policy, object_policy))
    if not known_values or "CONFLICT" in (function_policy, object_policy):
        add("POLICY_PREMISE_UNRESOLVED", "unsupported_claim", "policy",
            "The permission premises are missing or conflicting.", policy_facts)
    elif assessment == "EXPECTED_ACCESS" and (function_policy != "ALLOW" or object_policy != "ALLOW"):
        kind = "contradiction" if "DENY" in (function_policy, object_policy) else "unsupported_claim"
        add("EXPECTED_ACCESS_NOT_ALLOWED", kind, "assessment",
            "Expected access needs known permission at both function and object levels.", policy_facts)
    elif assessment == "SUPPORTED_POLICY_VIOLATION" and "DENY" not in (function_policy, object_policy):
        kind = "contradiction" if function_policy == object_policy == "ALLOW" else "unsupported_claim"
        add("VIOLATION_WITHOUT_DENY_PREMISE", kind, "assessment",
            "A policy violation needs a known denying permission premise.", policy_facts)
    policy_entries = [entry for entry in entries.values() if "policy" in _roles(entry)]
    if not policy_entries or not all(entry.get("integrity") == "MATCHED_RECORD" for entry in policy_entries):
        add("POLICY_RECORD_UNCONFIRMED", "unsupported_claim", "evidence",
            "A policy-dependent outcome needs a matching policy record.",
            {"policy_record_count": len(policy_entries),
             "policy_integrity": [_fact(entry.get("integrity")) for entry in policy_entries[:8]]})
    if assessment == "SUPPORTED_POLICY_VIOLATION":
        count = row.get("valid_control_count")
        if type(count) is not int or not 1 <= count <= 200:
            add("AUTHORIZED_CONTROL_UNCONFIRMED", "unsupported_claim", "valid_control_count",
                "The violation claim needs at least one valid authorized comparator.",
                {"valid_control_count": _fact(count)})
    return result()
