"""Week 7 day 6: Gemini provider through its OpenAI-compatible endpoint (offline)."""

import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import httpx2
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
try:
    from llm_client import GEMINI_URL, OPENAI_URL
    from main import app
finally:
    sys.path.pop(0)

PAYLOAD = json.loads((ROOT / "ai-service/tests/fixtures/week7/ps-001-4104-enrichment.json").read_text(encoding="utf-8"))
OUTPUT = {"severity": "medium", "verdict": "needs_context", "summary": "Review.",
          "evidence": [{"field": "EventCode", "value": "4104"}], "next_steps": ["Verify."]}
ENV = {"LLM_PROVIDER": "gemini", "LLM_MODEL": "gemini-test-model", "LLM_API_KEY": "unit-test-key",
       "LLM_MAX_TOKENS": "2048", "ENRICHMENT_ENABLED": "false"}


def reply(content, status=200, finish="stop"):
    return httpx2.Response(status, json={"choices": [{"finish_reason": finish, "message": {"content": content}}]},
                           request=httpx2.Request("POST", GEMINI_URL))


class GeminiProviderTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, ENV))
        for name in ("LLM_TEMPERATURE", "LLM_REASONING_EFFORT"):
            self.enterContext(patch.dict(os.environ, {name: ""}))
        self.transport = self.enterContext(patch("llm_client.httpx2.post", return_value=reply(json.dumps(OUTPUT))))
        self.client = self.enterContext(TestClient(app))

    def post(self):
        return self.client.post("/triage", params={"mode": "llm"}, json=PAYLOAD)

    def test_request_goes_to_gemini_compat_endpoint(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["source"], "llm")
        args, kwargs = self.transport.call_args
        self.assertEqual(args[0], GEMINI_URL)
        self.assertEqual(kwargs["headers"], {"Authorization": "Bearer unit-test-key"})
        body = kwargs["json"]
        self.assertEqual(body["model"], "gemini-test-model")
        self.assertEqual(body["max_tokens"], 2048)
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertNotIn("store", body)
        self.assertNotIn("max_completion_tokens", body)
        self.assertNotIn("temperature", body)

    def test_optional_temperature_and_reasoning_effort(self):
        with patch.dict(os.environ, {"LLM_TEMPERATURE": "0", "LLM_REASONING_EFFORT": "low"}):
            self.assertEqual(self.post().status_code, 200)
        body = self.transport.call_args.kwargs["json"]
        self.assertEqual((body["temperature"], body["reasoning_effort"]), (0.0, "low"))

    def test_invalid_optional_settings_are_unavailable_without_network(self):
        for name, value in (("LLM_TEMPERATURE", "hot"), ("LLM_TEMPERATURE", "5"), ("LLM_REASONING_EFFORT", "max")):
            with self.subTest(name=name, value=value), patch.dict(os.environ, {name: value}):
                self.transport.reset_mock()
                response = self.post()
                self.assertEqual((response.status_code, response.json()["error"]["code"]), (503, "LLM_UNAVAILABLE"))
                self.transport.assert_not_called()

    def test_rate_limit_is_unavailable_without_leaking_details(self):
        self.transport.return_value = httpx2.Response(429, text="quota exceeded for project 123",
                                                      request=httpx2.Request("POST", GEMINI_URL))
        response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (503, "LLM_UNAVAILABLE"))
        self.assertNotIn("quota", response.text)
        self.assertNotIn("unit-test-key", response.text)

    def test_truncated_answer_is_schema_mismatch(self):
        self.transport.return_value = reply('{"severity": "med', finish="length")
        response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (502, "LLM_SCHEMA_MISMATCH"))

    def test_fenced_json_is_rejected_as_bad_json(self):
        self.transport.return_value = reply("```json\n" + json.dumps(OUTPUT) + "\n```")
        response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (502, "LLM_BAD_JSON"))

    def test_openai_body_is_unchanged(self):
        with patch.dict(os.environ, {"LLM_PROVIDER": "openai"}):
            self.assertEqual(self.post().status_code, 200)
        args, kwargs = self.transport.call_args
        self.assertEqual(args[0], OPENAI_URL)
        body = kwargs["json"]
        self.assertEqual((body["max_completion_tokens"], body["store"]), (2048, False))
        self.assertNotIn("max_tokens", body)

    def test_unknown_provider_is_unavailable(self):
        with patch.dict(os.environ, {"LLM_PROVIDER": "other"}):
            response = self.post()
        self.assertEqual(response.status_code, 503)
        self.transport.assert_not_called()


if __name__ == "__main__":
    unittest.main()
