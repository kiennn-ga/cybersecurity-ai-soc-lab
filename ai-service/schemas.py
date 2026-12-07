"""Shared input and output contracts for offline SOC triage."""

import re
from typing import Any, Literal

from pydantic import (
    BaseModel, JsonValue, SerializerFunctionWrapHandler, StrictStr, field_validator, model_serializer,
)

# Week 9: MITRE ATT&CK technique IDs only (T1003 or T1003.001), never names, so the
# predicted technique can be compared with the labels (docs/ke-hoach-tuan-9-10.md, 2.2).
TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_TECHNIQUES = 3

Severity = Literal["low", "medium", "high", "critical"]
Verdict = Literal["true_positive", "false_positive", "needs_context"]
Source = Literal["baseline", "llm-mock", "llm"]

REQUIRED_CONTEXT = {
    "PS-001": ("EventCode", "CommandLine"),
    "PERSIST-REVIEW": ("EventCode", "activity_type"),
    "CD-001": ("EventCode", "TargetImage", "GrantedAccess"),
    "BF-001": ("EventCode", "src_ip", "failed_events"),
}
# Week 8: some rules alert on more than one event type, and the defaults above fit only
# one of them. CD-001 Sysmon 1 alerts are dump commands: the command line is the
# evidence, and TargetImage/GrantedAccess (Sysmon 10 fields) never exist on them, so
# with the default every such alert was "missing context" in every branch
# (29/47 CD-001 alerts in the tuning set, docs/week8-day3.md, section 5).
REQUIRED_CONTEXT_BY_EVENT: dict[tuple[str, str], tuple[str, ...]] = {
    ("CD-001", "1"): ("EventCode", "CommandLine"),
}


def required_context(rule_id: str, event_code: JsonValue) -> tuple[str, ...]:
    """Fields an alert must carry in its payload before any branch may conclude."""
    return REQUIRED_CONTEXT_BY_EVENT.get((rule_id, str(event_code)), REQUIRED_CONTEXT.get(rule_id, ()))
CONTEXT_FIELDS = (
    "_time", "host", "User", "Image", "CommandLine", "ParentImage",
    "ParentCommandLine", "EventCode", "activity_type", "TaskName",
    "TargetImage", "GrantedAccess", "signal", "src_ip", "failed_events",
    "bucket_start",
)

# Context placeholders and invalid identifiers follow separate policies.
MISSING_MARKERS = frozenset({"", "n/a", "-", "unknown", "null"})
BLANK_ID_MARKERS = frozenset({"", "n/a"})


def is_missing(value: JsonValue) -> bool:
    return value is None or (
        isinstance(value, str)
        and value.strip().casefold() in MISSING_MARKERS
    )


class WebhookPayload(BaseModel):
    result: dict[str, JsonValue]


class TriageInput(BaseModel):
    rule_id: StrictStr
    event_key: StrictStr
    context: dict[str, JsonValue]

    @field_validator("rule_id", "event_key")
    @classmethod
    def require_identifier(cls, value: str) -> str:
        stripped = value.strip()
        if stripped.casefold() in BLANK_ID_MARKERS:
            raise ValueError("Identifier must not be blank")
        if value != stripped:
            raise ValueError("Identifier must not have outer whitespace")
        return value

    @classmethod
    def from_webhook(cls, payload: Any) -> "TriageInput":
        """Parse a webhook. The API maps ValidationError to INVALID_PAYLOAD."""
        # Validate the envelope and row before looking up individual fields.
        row = WebhookPayload.model_validate(payload).result
        fields = {key: row[key] for key in ("rule_id", "event_key") if key in row}
        fields["context"] = {
            field: None if is_missing(row.get(field)) else row[field]
            for field in CONTEXT_FIELDS
        }
        return cls.model_validate(fields)

    def supports_rule(self) -> bool:
        return self.rule_id in REQUIRED_CONTEXT

    def missing_context(self) -> tuple[str, ...]:
        """List missing fields for a known rule. Check supports_rule() first."""
        return tuple(
            field for field in required_context(self.rule_id, self.context.get("EventCode"))
            if is_missing(self.context.get(field))
        )


def _drop_none(data: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    """Week 7 fields are optional and left out when unset, so week 6 JSON is unchanged."""
    for key in keys:
        if data.get(key) is None:
            data.pop(key, None)
    return data


class Evidence(BaseModel):
    field: StrictStr
    value: JsonValue
    # Week 7: evidence taken from a Splunk context row carries its origin and row id.
    # Payload evidence leaves both unset, exactly as in week 6.
    source: Literal["enrichment"] | None = None
    ref: StrictStr | None = None

    @model_serializer(mode="wrap")
    def _omit_unset_origin(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return _drop_none(handler(self), ("source", "ref"))


EnrichmentStatus = Literal["disabled", "invalid_input", "ok", "empty", "timeout", "rest_error"]


class EnrichmentInfo(BaseModel):
    """How the Splunk context step went. Set by the service, never by the model."""

    status: EnrichmentStatus
    reason: StrictStr | None = None
    rows_used: int
    rest_latency_ms: int | None = None
    llm_latency_ms: int | None = None

    @model_serializer(mode="wrap")
    def _omit_unset(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return _drop_none(handler(self), ("reason", "rest_latency_ms", "llm_latency_ms"))


class TriageOutput(BaseModel):
    event_key: StrictStr
    severity: Severity
    verdict: Verdict
    summary: StrictStr
    evidence: list[Evidence]
    next_steps: list[StrictStr]
    source: Source
    enrichment: EnrichmentInfo | None = None
    # Week 9: set by branch A (rule table) and by prompt week9-v1; left out otherwise, so
    # week 8 reports serialize exactly as before.
    mitre_techniques: list[StrictStr] | None = None

    @field_validator("mitre_techniques")
    @classmethod
    def technique_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if len(value) > MAX_TECHNIQUES:
            raise ValueError(f"At most {MAX_TECHNIQUES} technique IDs")
        if any(not TECHNIQUE_ID_RE.fullmatch(item) for item in value):
            raise ValueError("Technique IDs must look like T1003 or T1003.001")
        if len(set(value)) != len(value):
            raise ValueError("Technique IDs must not repeat")
        return value

    @model_serializer(mode="wrap")
    def _omit_unset_enrichment(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return _drop_none(handler(self), ("enrichment", "mitre_techniques"))
