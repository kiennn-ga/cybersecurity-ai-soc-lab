"""FastAPI entry point for alert triage."""

from typing import Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from baseline_triage import baseline_triage
from llm_client import LLMError, llm_triage
from schemas import TriageInput, TriageOutput, WebhookPayload


TriageMode = Literal["baseline", "llm"]
app = FastAPI(title="SOC Lab Triage")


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
        try:
            return llm_triage(alert)
        except LLMError as error:
            return error_response(error.status_code, error.code, str(error), mode)
    return baseline_triage(alert)
