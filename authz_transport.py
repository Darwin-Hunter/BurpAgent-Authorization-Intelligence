"""Local LM Studio wire formats and strictly scoped model-reference validation.

The compatible endpoint can constrain generation with JSON Schema. Native chat
is the default with reasoning explicitly off. Neither route can certify evidence.
"""
from __future__ import annotations

import copy
import json
import os
import re
import urllib.error
import urllib.request

from authz_core import CaseError, STATUSES, canonical, parse_json

URL = "http://127.0.0.1:1234/api/v1/chat"
STRUCTURED_URL = "http://127.0.0.1:1234/v1/chat/completions"
MAX_REPLY = 256 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ModelResponseError("REDIRECT_REFUSED", "Unexpected redirect from local model server")


class ModelHTTPError(OSError):
    def __init__(self, status):
        self.status = int(status)
        super().__init__("LM Studio HTTP " + str(self.status))


class ModelResponseError(CaseError):
    def __init__(self, code, message, metadata=None):
        self.code = code
        self.metadata = metadata or {}
        super().__init__(message)


class ModelValidationError(CaseError):
    def __init__(self, code, message, *, field="response", observation_id=None, allowed=None, **details):
        self.code, self.field = code, field
        self.observation_id, self.allowed = observation_id, allowed
        self.details = details
        super().__init__(message)

    def diagnostic(self):
        out = {"code": self.code, "field": self.field, "message": str(self)}
        if self.observation_id is not None:
            out["observation_id"] = self.observation_id
        if self.allowed is not None:
            out["allowed"] = self.allowed
        out.update(self.details)
        return out


class ModelText(str):
    def __new__(cls, text, metadata=None):
        result = super().__new__(cls, text)
        result.metadata = metadata or {}
        return result


def _counter(value):
    return value if type(value) is int and 0 <= value < 100000000 else None


def decode_model_response(doc, transport):
    if not isinstance(doc, dict):
        raise ModelResponseError("INVALID_RESPONSE_ENVELOPE", "Expected a model response object")
    meta = {"transport": transport, "reasoning_present": False}
    text = None
    if transport == "structured":
        choices = doc.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise ModelResponseError("INVALID_RESPONSE_ENVELOPE", "Expected one chat-completion choice")
        choice = choices[0]
        msg = choice.get("message")
        if not isinstance(msg, dict):
            raise ModelResponseError("INVALID_RESPONSE_ENVELOPE", "Missing chat-completion message")
        text = msg.get("content")
        meta["reasoning_present"] = bool(msg.get("reasoning_content") or msg.get("reasoning"))
        reason = choice.get("finish_reason")
        meta["finish_reason"] = reason if isinstance(reason, str) and reason in {"stop", "length", "tool_calls", "content_filter", "function_call"} else None
        usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
        meta["output_tokens"] = _counter(usage.get("completion_tokens"))
        meta["input_tokens"] = _counter(usage.get("prompt_tokens"))
        if msg.get("tool_calls"):
            raise ModelResponseError("UNEXPECTED_TOOL_CALL", "Model returned tool calls instead of a final answer", meta)
        if meta["finish_reason"] in {"content_filter", "tool_calls", "function_call"}:
            raise ModelResponseError("NON_FINAL_COMPLETION", "Model completion did not finish as a final answer", meta)
    elif transport == "native":
        output = doc.get("output")
        if not isinstance(output, list):
            raise ModelResponseError("INVALID_RESPONSE_ENVELOPE", "Missing native output array")
        if any(isinstance(item, dict) and item.get("type") in ("tool_call", "invalid_tool_call") for item in output):
            raise ModelResponseError("UNEXPECTED_TOOL_CALL", "Native model returned tool output that was not requested")
        meta["reasoning_present"] = any(isinstance(item, dict) and item.get("type") == "reasoning" and bool(item.get("content")) for item in output)
        messages = [item for item in output if isinstance(item, dict) and item.get("type") == "message"]
        meta["final_message_count"] = len(messages)
        stats = doc.get("stats") if isinstance(doc.get("stats"), dict) else {}
        meta["output_tokens"] = _counter(stats.get("total_output_tokens"))
        meta["reasoning_tokens"] = _counter(stats.get("reasoning_output_tokens"))
        meta["input_tokens"] = _counter(stats.get("input_tokens"))
        if len(messages) > 1:
            raise ModelResponseError("MULTIPLE_FINAL_MESSAGES", "Expected one final message; multiple message blocks are not concatenated", meta)
        text = messages[0].get("content") if messages else None
    else:
        raise CaseError("Unknown model transport")
    if not isinstance(text, str) or not text.strip():
        code = "REASONING_ONLY" if meta["reasoning_present"] else "EMPTY_FINAL"
        raise ModelResponseError(code, "No final answer; reasoning content is not used as a final answer", meta)
    try:
        size = len(text.encode("utf-8"))
    except UnicodeError:
        raise ModelResponseError("INVALID_UNICODE", "Invalid Unicode in final model answer", meta) from None
    if size > MAX_REPLY:
        raise ModelResponseError("REPLY_TOO_LARGE", "Final model answer exceeds size limit", meta)
    meta["output_chars"] = len(text)
    return ModelText(text, meta)


def local_call(payload, timeout, *, native_url=URL, structured_url=STRUCTURED_URL):
    if not 0 < timeout <= 300:
        raise CaseError("Model timeout must be at most 300 seconds")
    transport = "structured" if "messages" in payload else "native"
    url = structured_url if transport == "structured" else native_url
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if os.environ.get("LM_API_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["LM_API_TOKEN"]
    request = urllib.request.Request(url, data=canonical(payload), headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_REPLY + 1)
    except urllib.error.HTTPError as exc:
        raise ModelHTTPError(exc.code) from None
    if len(raw) > MAX_REPLY:
        raise ModelResponseError("REPLY_TOO_LARGE", "Model HTTP response exceeds size limit")
    try:
        doc = parse_json(raw)
    except CaseError:
        raise ModelResponseError("INVALID_RESPONSE_ENVELOPE", "Server response was not a JSON envelope") from None
    return decode_model_response(doc, transport)


def response_schema(data):
    """One row per request removes cross-row ID choice and duplicate-list ambiguity."""
    rows = data["observations"]
    if len(rows) != 1:
        raise CaseError("Wire requests must contain exactly one observation")
    row = rows[0]
    tier = min(c["dependency_tier"] for c in row["checks"])
    checks = [c["id"] for c in row["checks"] if c["dependency_tier"] == tier]
    evidence = [e["id"] for e in row["evidence"]]
    def one_of(values):
        return {"type": "string", "enum": values}
    item = {"type": "object", "additionalProperties": False, "properties": {
        "observation_id": one_of([row["observation_id"]]),
        "assessment": one_of(sorted(STATUSES)),
        "evidence_ids": {"type": "array", "minItems": 1, "maxItems": 1, "items": one_of(evidence)},
        "check_ids": {"type": "array", "minItems": 1, "maxItems": 1, "items": one_of(checks)},
    }, "required": ["observation_id", "assessment", "evidence_ids", "check_ids"]}
    return {"type": "object", "additionalProperties": False,
            "properties": {"reviews": {"type": "array", "minItems": 1, "maxItems": 1, "items": item}},
            "required": ["reviews"]}


def make_payload(data, model="qwen3.5-9b", tokens=1024, retry=False, transport="native", feedback=None, previous_proposal=None):
    if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,199}", model):
        raise CaseError("Use the exact local LM Studio model identifier")
    if type(tokens) is not int or not 256 <= tokens <= 8192:
        raise CaseError("Output token budget must be 256..8192")
    if transport not in {"native", "structured"}:
        raise CaseError("Wire transport must be native or structured")
    data = copy.deepcopy(data)
    data.pop("expected_output", None)
    # Retry context is supplied through explicit arguments, never inherited from
    # an input record. It must stay bound to this one observation's wire aliases.
    data.pop("previous_proposal", None)
    data.pop("retry_feedback", None)
    schema = response_schema(data)
    data["response_schema"] = schema
    if feedback is not None:
        data["retry_feedback"] = feedback
    if previous_proposal is not None:
        if retry is not True:
            raise CaseError("Previous proposal is only valid for a retry")
        try:
            prior = validate_model_reply(json.dumps({"reviews": [previous_proposal]}, ensure_ascii=False, allow_nan=False), data)["reviews"][0]
        except (CaseError, ValueError, TypeError):
            raise CaseError("Previous proposal must be a schema-valid proposal for this observation's wire aliases") from None
        data["previous_proposal"] = copy.deepcopy(prior)
    prompt = ("Review the ONE authorization observation below. Return exactly one compact JSON object conforming to response_schema. "
              "Keep its exact observation_id. Select ONE primary evidence ID and ONE primary next-check ID from their schema enums. "
              "evidence_ids and check_ids each contain exactly one string. The full evidence and future plan are retained separately. "
              "Choose assessment from allowed_assessments using the facts; do not copy an example verdict. "
              "Policy DENY means access is forbidden by policy, not that a denial occurred. "
              "EXPECTED_ACCESS requires BOTH function_policy ALLOW and object_policy ALLOW, plus a verified bound protected effect. "
              "function_policy ALLOW alone does not permit access when object_policy is DENY or UNKNOWN. "
              "DENIAL_OBSERVED needs observed_effect none and denial_verified true. A protected_read or state_change is not an observed denial. "
              "For DENIAL_OBSERVED, EXPECTED_ACCESS or SUPPORTED_POLICY_VIOLATION, cite this observation's own MATCHED_RECORD "
              "from observation_evidence_ids; policy/control receipts alone do not attest this observation's outcome. "
              "A policy violation needs a forbidden action, a verified bound effect and an authorized control, with resolved gaps/conflicts. "
              "Do not add fields, explanations, tool calls or invented facts. The result is an advisory on submitted records.")
    if retry:
        prompt += (" This is a stateless correction request. previous_proposal, when supplied, is the rejected model proposal, NOT evidence. "
                   "Use retry_feedback to reconsider that proposal against the supplied observation and citation roles. "
                   "Return a complete replacement response, not an explanation, patch, apology or discussion of the error. "
                   "Keep all five assessment choices available; choose from the facts and preserve uncertainty when warranted. "
                   "Output ONLY the JSON response object with one reviews item and its four required fields. "
                   "Do not echo previous_proposal, retry_feedback or response_schema. Begin with { and end with }.")
    # Real Unicode guidance reaches the model, rather than literal \\uXXXX escapes.
    content = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if transport == "structured":
        return {"model": model, "messages": [{"role": "system", "content": prompt}, {"role": "user", "content": content}],
                "response_format": {"type": "json_schema", "json_schema": {"name": "authorization_review", "strict": True, "schema": schema}},
                "temperature": 0, "stream": False, "max_tokens": tokens}
    return {"model": model, "input": content, "system_prompt": prompt, "reasoning": "off",
            "temperature": 0, "stream": False, "store": False, "max_output_tokens": tokens}


class _DuplicateModelKey(ValueError):
    pass


class _NonFiniteModelNumber(ValueError):
    pass


def _model_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            # Deliberately exclude the potentially sensitive/untrusted key.
            raise _DuplicateModelKey()
        result[key] = value
    return result


def _reject_model_constant(_value):
    raise _NonFiniteModelNumber()


def _syntax_reason(message):
    """Map parser-owned messages to a fixed enum, never echo input excerpts."""
    reasons = (
        ("Expecting value", "EXPECTED_VALUE"),
        ("Expecting property name", "EXPECTED_PROPERTY_NAME"),
        ("Illegal trailing comma before end of object", "EXPECTED_PROPERTY_NAME"),
        ("Expecting ':' delimiter", "EXPECTED_COLON"),
        ("Expecting ',' delimiter", "EXPECTED_COMMA"),
        ("Unterminated string", "UNTERMINATED_STRING"),
        ("Invalid control character", "INVALID_CONTROL_CHARACTER"),
        ("Invalid \\escape", "INVALID_ESCAPE"),
        ("Invalid \\uXXXX escape", "INVALID_UNICODE_ESCAPE"),
        ("Extra data", "EXTRA_DATA"),
        ("Unexpected UTF-8 BOM", "UNEXPECTED_BOM"),
    )
    return next((reason for prefix, reason in reasons if message.startswith(prefix)), "OTHER_SYNTAX")


def _parse_model_object(text):
    """Strict full-response parsing with bounded, content-free diagnostics.

    A single whole JSON fence is an allowed wrapper. No prose, brace scanning,
    punctuation repair, duplicate-key collapse or assessment replacement occurs.
    Offsets refer to characters in the stripped JSON candidate, not HTTP bytes.
    """
    stripped = text.strip()
    match = re.fullmatch(r"```(?P<language>json)?\s*(?P<body>[\s\S]*?)\s*```", stripped, re.I)
    candidate = match.group("body").strip() if match else stripped
    framing = ("json_fence" if match.group("language") else "plain_fence") if match else "bare_json"
    diagnostic = {"kind": "SYNTAX_ERROR", "reason": "OTHER_SYNTAX", "offset": None,
                  "line": None, "column": None, "normalized_input_chars": len(candidate),
                  "framing": framing, "offset_basis": "normalized_json", "offset_unit": "characters"}
    try:
        return json.loads(candidate, object_pairs_hook=_model_object_pairs, parse_constant=_reject_model_constant)
    except _DuplicateModelKey:
        diagnostic.update(kind="DUPLICATE_KEY", reason="DUPLICATE_KEY")
    except _NonFiniteModelNumber:
        diagnostic.update(kind="NON_FINITE_NUMBER", reason="NON_FINITE_NUMBER")
    except json.JSONDecodeError as exc:
        diagnostic.update(reason=_syntax_reason(exc.msg), offset=exc.pos, line=exc.lineno, column=exc.colno)
    except RecursionError:
        diagnostic.update(kind="DEPTH_LIMIT", reason="DEPTH_LIMIT")
    except ValueError:
        # Python may limit numeric conversion independently of JSON syntax.
        diagnostic.update(kind="VALUE_LIMIT", reason="VALUE_LIMIT")
    raise ModelValidationError("INVALID_JSON", "Return one complete JSON object without surrounding prose",
                               json_diagnostic=diagnostic) from None


def validate_model_reply(text, data):
    fail = ModelValidationError
    if not isinstance(text, str):
        raise fail("REPLY_TYPE", "Expected final model text")
    try:
        raw = text.encode("utf-8")
    except UnicodeError:
        raise fail("INVALID_UNICODE", "Invalid Unicode in final model answer") from None
    if len(raw) > MAX_REPLY:
        raise fail("REPLY_TOO_LARGE", "Final model answer exceeds size limit")
    obj = _parse_model_object(text)
    if not isinstance(obj, dict) or set(obj) != {"reviews"} or not isinstance(obj["reviews"], list):
        raise fail("RESPONSE_FIELDS", "Expected only a reviews array", allowed=["reviews"])
    expected = {r["observation_id"]: r for r in data["observations"]}
    if len(obj["reviews"]) != len(expected):
        raise fail("REVIEW_COUNT", "One review is required for each supplied observation", field="reviews",
                   expected_count=len(expected), observed_count=len(obj["reviews"]))
    seen = set()
    for row in obj["reviews"]:
        keys = {"observation_id", "assessment", "evidence_ids", "check_ids"}
        if not isinstance(row, dict) or set(row) != keys:
            raise fail("REVIEW_FIELDS", "Unexpected or missing review fields", field="reviews[]", allowed=sorted(keys))
        oid = row["observation_id"]
        if not isinstance(oid, str) or oid not in expected or oid in seen:
            raise fail("OBSERVATION_REFERENCE", "Unknown or duplicate observation ID", field="observation_id", allowed=sorted(expected))
        seen.add(oid)
        if not isinstance(row["assessment"], str) or row["assessment"] not in STATUSES:
            raise fail("ASSESSMENT_VALUE", "Unknown assessment", field="assessment", observation_id=oid, allowed=sorted(STATUSES))
        tiers = {c["id"]: c["dependency_tier"] for c in expected[oid]["checks"]}
        first_checks = sorted(k for k, v in tiers.items() if v == min(tiers.values()))
        for key, permitted in (("evidence_ids", sorted(e["id"] for e in expected[oid]["evidence"])), ("check_ids", first_checks)):
            values = row[key]
            if not isinstance(values, list) or len(values) != 1:
                raise fail("REFERENCE_COUNT", "Select exactly one primary reference", field=key, observation_id=oid,
                           allowed=permitted, expected_count=1, observed_count=len(values) if isinstance(values, list) else None)
            if not isinstance(values[0], str) or values[0] not in permitted:
                code = "CHECK_DEPENDENCY" if key == "check_ids" and isinstance(values[0], str) and values[0] in tiers else "FOREIGN_REFERENCE"
                raise fail(code, "Choose a reference allowed for this observation and dependency tier", field=key,
                           observation_id=oid, allowed=permitted)
    return obj
