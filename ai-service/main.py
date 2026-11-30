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

# Time kept back at the end of a request for evidence checks and building the report.
RESERVE_SECONDS = 3.0


def deadline_seconds() -> float:
    try:
        value = float(os.getenv("TRIAGE_DEADLINE_SECONDS", "40"))
    except ValueError:
        return 40.0
    return value if value > 0 else 40.0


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
        enrichment = lookup_context(alert, payload.result, deadline - time.monotonic() - RESERVE_SECONDS)
        llm_started = time.monotonic()
        try:
            report = llm_triage(alert, enrichment, budget_seconds=deadline - llm_started - RESERVE_SECONDS)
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
