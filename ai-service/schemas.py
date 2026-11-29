"""Shared input and output contracts for offline SOC triage."""

from typing import Any, Literal

from pydantic import BaseModel, JsonValue, StrictStr, field_validator

Severity = Literal["low", "medium", "high", "critical"]
Verdict = Literal["true_positive", "false_positive", "needs_context"]
Source = Literal["baseline", "llm-mock", "llm"]

REQUIRED_CONTEXT = {
    "PS-001": ("EventCode", "CommandLine"),
    "PERSIST-REVIEW": ("EventCode", "activity_type"),
    "CD-001": ("EventCode", "TargetImage", "GrantedAccess"),
    "BF-001": ("EventCode", "src_ip", "failed_events"),
}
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
            field for field in REQUIRED_CONTEXT.get(self.rule_id, ())
            if is_missing(self.context.get(field))
        )


class Evidence(BaseModel):
    field: StrictStr
    value: JsonValue


class TriageOutput(BaseModel):
    event_key: StrictStr
    severity: Severity
    verdict: Verdict
    summary: StrictStr
    evidence: list[Evidence]
    next_steps: list[StrictStr]
    source: Source
