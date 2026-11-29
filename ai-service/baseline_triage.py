"""Deterministic offline triage for the four Week 5 rules."""

from schemas import Evidence, REQUIRED_CONTEXT, Severity, TriageInput, TriageOutput, is_missing


# Severity is a review priority for this demo, not a claim of malicious intent.
RULE_GUIDANCE: dict[str, tuple[Severity, str]] = {
    "PS-001": ("medium", "Review the PowerShell command and its execution context."),
    "PERSIST-REVIEW": ("low", "Check whether the persistence activity was authorized."),
    "CD-001": ("high", "Review the target process and access rights against expected activity."),
    "BF-001": ("medium", "Review the failed sign-in count and correlate it with expected activity."),
}

OPTIONAL_EVIDENCE = ("host", "User", "Image", "ParentImage")


def _event_note(event_code: object) -> str:
    """Include only short ASCII numeric event codes in the summary."""
    if isinstance(event_code, bool) or not isinstance(event_code, (int, str)):
        return " supplied the required alert context."
    code = str(event_code)
    if code.isascii() and code.isdecimal() and len(code) <= 8:
        return f" reported event code {code}."
    return " supplied the required alert context."


def baseline_triage(alert: TriageInput) -> TriageOutput:
    """Return a triage report without external lookups."""
    rule = RULE_GUIDANCE.get(alert.rule_id)
    severity: Severity = "low"
    evidence: list[Evidence] = []

    # Both checks protect against the rule tables drifting apart.
    if rule is None or not alert.supports_rule():
        summary = "This alert rule has no baseline policy. Manual triage is required."
        next_steps = ["Identify the rule and review the original alert."]
    else:
        severity, guidance = rule
        missing = alert.missing_context()
        for field in dict.fromkeys((*REQUIRED_CONTEXT[alert.rule_id], *OPTIONAL_EVIDENCE)):
            value = alert.context.get(field)
            if not is_missing(value):
                evidence.append(Evidence(field=field, value=value))
        if missing:
            summary = f"{alert.rule_id} is missing required context: {', '.join(missing)}."
            next_steps = [f"Retrieve the missing alert fields: {', '.join(missing)}.", guidance]
        else:
            summary = (
                f"{alert.rule_id}{_event_note(alert.context.get('EventCode'))} "
                "Review the evidence and confirm whether the activity was expected."
            )
            next_steps = [guidance]

    return TriageOutput(
        event_key=alert.event_key,
        severity=severity,
        verdict="needs_context",
        summary=summary,
        evidence=evidence,
        next_steps=next_steps,
        source="baseline",
    )
