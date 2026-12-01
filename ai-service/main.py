"""FastAPI entry point for alert triage."""

import os
import time
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from baseline_triage import baseline_triage
from llm_client import LLMError, llm_triage
from schemas import EnrichmentInfo, TriageInput, TriageOutput, WebhookPayload
from splunk_context import EnrichmentConfig, EnrichmentResult, fetch_context


TriageMode = Literal["baseline", "llm"]
app = FastAPI(title="SOC Lab Triage")

def _positive_env(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 and value == value and value != float("inf") else default


def deadline_seconds() -> float:
    """Hard limit for one POST /triage, counted from when the request is handled."""
    return _positive_env("TRIAGE_DEADLINE_SECONDS", 40.0)


def reserve_seconds() -> float:
    """Time kept back at the end of a request for evidence checks and building the report."""
    return min(_positive_env("TRIAGE_RESERVE_SECONDS", 3.0), deadline_seconds() / 2)


def lookup_context(alert: TriageInput, row: dict, remaining: float) -> EnrichmentResult:
    try:
        cfg = EnrichmentConfig.from_env()
    except ValueError:
        # A malformed enrichment setting must not break triage; report it and carry on.
        return EnrichmentResult("rest_error", reason="config")
    return fetch_context(alert.rule_id, row, cfg, remaining_seconds=remaining)


def invalid_payload(mode: TriageMode | None) -> JSONResponse:
    return error_response(
        422, "INVALID_PAYLOAD",
        "Expected a webhook result with valid rule_id and event_key and a supported mode.",
        mode,
    )


def error_response(
    status: int, code: str, message: str, mode: TriageMode | None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message, "mode": mode}},
    )


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, _error: RequestValidationError) -> JSONResponse:
    mode = request.query_params.get("mode", "baseline")
    # Error responses only report a supported mode.
    return invalid_payload(mode if mode in ("baseline", "llm") else None)


@app.post("/triage", response_model=TriageOutput)
def triage(payload: WebhookPayload, mode: TriageMode = "baseline") -> TriageOutput | JSONResponse:
    try:
        alert = TriageInput.from_webhook(payload)
    except ValidationError:
        return invalid_payload(mode)

    if mode == "llm":
        # One deadline for the whole request; each step gets only the time left.
        deadline = time.monotonic() + deadline_seconds()
        reserve = reserve_seconds()
        # Splunk may use at most half of the time left, so a slow Splunk can never
        # starve the model: a REST failure must still end in a report.
        enrichment = lookup_context(alert, payload.result, (deadline - time.monotonic() - reserve) / 2)
        llm_started = time.monotonic()
        try:
            report = llm_triage(alert, enrichment, budget_seconds=deadline - llm_started - reserve)
        except LLMError as error:
            # Splunk failures never surface here: they are an enrichment status, not an LLM error.
            return error_response(error.status_code, error.code, str(error), mode)
        if enrichment.status != "disabled":
            report.enrichment = EnrichmentInfo(
                status=enrichment.status,
                reason=enrichment.reason,
                rows_used=len(enrichment.rows),
                rest_latency_ms=enrichment.rest_latency_ms,
                llm_latency_ms=int((time.monotonic() - llm_started) * 1000),
            )
        return report
    # Baseline (branch A) stays payload-only and never calls Splunk.
    return baseline_triage(alert)
