"""Deterministic offline triage for the four Week 5 rules."""

import os
import re

from schemas import Evidence, Severity, TriageInput, TriageOutput, is_missing, required_context


# Severity is a review priority for this demo, not a claim of malicious intent.
RULE_GUIDANCE: dict[str, tuple[Severity, str]] = {
    "PS-001": ("medium", "Review the PowerShell command and its execution context."),
    "PERSIST-REVIEW": ("low", "Check whether the persistence activity was authorized."),
    "CD-001": ("high", "Review the target process and access rights against expected activity."),
    "BF-001": ("medium", "Review the failed sign-in count and correlate it with expected activity."),
}

OPTIONAL_EVIDENCE = ("host", "User", "Image", "ParentImage")

# Week 8 (BASELINE_PROFILE=week8): a few field conditions per bản định hướng v4, part 3,
# so branch A can conclude at all. Chosen on the tuning set only (docs/week8-day3.md):
# PS-001 encoded or download-and-execute commands fired on 48/80 attack and 0/17 unknown
# alerts; CD-001 dump commands on 29/37 attack and 0/10 unknown. GrantedAccess with
# VM_READ was dropped: it fired on 10/10 unknown alerts (it is the detection condition
# itself). BF-001 has no benign alert in the tuning set, so its threshold is not tuned:
# twice the detection threshold of 5.
ENCODED_RE = re.compile(r"(?i)(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}|FromBase64String)")
EXECUTE_RE = re.compile(r"(?i)\b(iex|invoke-expression)\b")
DOWNLOAD_RE = re.compile(r"(?i)(downloadstring|invoke-webrequest|\biwr\b|net\.webclient)")
BF_THRESHOLD = 10


def week8_condition(alert: TriageInput) -> str | None:
    """Reason for a true_positive verdict, or None to stay with needs_context."""
    command = alert.context.get("CommandLine")
    command = command if isinstance(command, str) else ""
    if alert.rule_id == "PS-001":
        if ENCODED_RE.search(command):
            return "encoded PowerShell command"
        if EXECUTE_RE.search(command) and DOWNLOAD_RE.search(command):
            return "PowerShell download and execute"
    elif alert.rule_id == "CD-001" and str(alert.context.get("EventCode")) == "1":
        return "LSASS dump command"
    elif alert.rule_id == "BF-001":
        try:
            if int(str(alert.context.get("failed_events"))) >= BF_THRESHOLD:
                return f"at least {BF_THRESHOLD} failed logons in one bucket"
        except ValueError:
            return None
    return None


# Week 9: branch A's technique comes from the rule table, splunk-config/mitre-mapping.csv
# (docs/ke-hoach-tuan-9-10.md, 2.2). Where the table tells event types apart (CD-001 on
# Sysmon 10 vs Sysmon 1, PERSIST-REVIEW task vs Run key), A does too; PS-001's rows list
# T1059.001 and T1105 for the same data sources, so A returns both.
# tests/test_week9_techniques.py checks every pair against the CSV.
RULE_TECHNIQUES: dict[tuple[str, str], tuple[str, ...]] = {
    ("PS-001", ""): ("T1059.001", "T1105"),
    ("CD-001", "10"): ("T1003.001",),
    ("CD-001", "1"): ("T1003",),
    ("PERSIST-REVIEW", "scheduled_task"): ("T1053.005",),
    ("PERSIST-REVIEW", "registry_run"): ("T1547.001",),
    ("BF-001", ""): ("T1110.001",),
}


def rule_techniques(alert: TriageInput) -> list[str]:
    """Technique IDs of the rule table for this alert; empty when the table has none."""
    if alert.rule_id == "CD-001":
        key = str(alert.context.get("EventCode"))
    elif alert.rule_id == "PERSIST-REVIEW":
        activity = str(alert.context.get("activity_type") or "")
        key = "scheduled_task" if activity.startswith("scheduled_task") else (
            "registry_run" if activity.startswith("registry_run") else activity)
    else:
        key = ""
    return list(RULE_TECHNIQUES.get((alert.rule_id, key), ()))


def baseline_profile() -> str:
    return os.getenv("BASELINE_PROFILE", "week6").strip().lower() or "week6"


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
    verdict = "needs_context"
    evidence: list[Evidence] = []

    # Both checks protect against the rule tables drifting apart.
    if rule is None or not alert.supports_rule():
        summary = "This alert rule has no baseline policy. Manual triage is required."
        next_steps = ["Identify the rule and review the original alert."]
    else:
        severity, guidance = rule
        missing = alert.missing_context()
        required = required_context(alert.rule_id, alert.context.get("EventCode"))
        for field in dict.fromkeys((*required, *OPTIONAL_EVIDENCE)):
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
            reason = week8_condition(alert) if baseline_profile() == "week8" else None
            if reason is not None:
                verdict = "true_positive"
                summary = f"{alert.rule_id} matched a baseline condition: {reason}."
                next_steps = ["Contain the host if the activity was not authorized.", guidance]

    return TriageOutput(
        event_key=alert.event_key,
        severity=severity,
        verdict=verdict,
        summary=summary,
        evidence=evidence,
        next_steps=next_steps,
        source="baseline",
        mitre_techniques=rule_techniques(alert) if baseline_profile() == "week8" else None,
    )
