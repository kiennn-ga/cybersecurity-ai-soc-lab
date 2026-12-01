"""DeepSeek provider through its OpenAI-format endpoint (offline).

Request shape follows api-docs.deepseek.com (thinking mode, JSON output, chat
completion reference), read 2026-12-02.
"""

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
    from llm_client import DEEPSEEK_URL, GEMINI_URL
    from main import app
finally:
    sys.path.pop(0)

PAYLOAD = json.loads((ROOT / "ai-service/tests/fixtures/week7/ps-001-4104-enrichment.json").read_text(encoding="utf-8"))
OUTPUT = {"severity": "medium", "verdict": "needs_context", "summary": "Review.",
          "evidence": [{"field": "EventCode", "value": "4104"}], "next_steps": ["Verify."]}
ENV = {"LLM_PROVIDER": "deepseek", "LLM_MODEL": "deepseek-flash", "LLM_API_KEY": "",
       "DEEPSEEK_API_KEY": "sk-unit-test", "GEMINI_API_KEY": "gemini-unit-test",
       "LLM_MAX_TOKENS": "2000", "ENRICHMENT_ENABLED": "false",
       "LLM_TEMPERATURE": "", "LLM_REASONING_EFFORT": ""}


def reply(content, status=200):
    return httpx2.Response(status, json={"model": "deepseek-flash", "choices": [
        {"finish_reason": "stop", "message": {"content": content}}]}, request=httpx2.Request("POST", DEEPSEEK_URL))


class DeepSeekProviderTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, ENV))
        self.transport = self.enterContext(patch("llm_client.httpx2.post", return_value=reply(json.dumps(OUTPUT))))
        self.client = self.enterContext(TestClient(app))

    def post(self):
        return self.client.post("/triage", params={"mode": "llm"}, json=PAYLOAD)

    def body(self):
        return self.transport.call_args.kwargs["json"]

    def test_default_request_is_non_thinking_json(self):
        self.assertEqual(self.post().status_code, 200)
        args, kwargs = self.transport.call_args
        self.assertEqual(args[0], DEEPSEEK_URL)
        self.assertEqual(kwargs["headers"], {"Authorization": "Bearer sk-unit-test"})
        body = kwargs["json"]
        self.assertEqual(body["model"], "deepseek-flash")
        self.assertEqual(body["thinking"], {"type": "disabled"})  # DeepSeek thinks by default
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(body["max_tokens"], 2000)
        self.assertNotIn("reasoning_effort", body)
        self.assertNotIn("store", body)
        self.assertNotIn("max_completion_tokens", body)

    def test_prompt_mentions_json_as_deepseek_requires(self):
        self.post()
        system = self.body()["messages"][0]["content"]
        self.assertIn("JSON", system)

    def test_effort_none_keeps_thinking_off_and_temperature_applies(self):
        with patch.dict(os.environ, {"LLM_REASONING_EFFORT": "none", "LLM_TEMPERATURE": "0"}):
            self.post()
        self.assertEqual(self.body()["thinking"], {"type": "disabled"})
        self.assertEqual(self.body()["temperature"], 0.0)

    def test_thinking_variant_sends_effort_and_drops_ignored_temperature(self):
        with patch.dict(os.environ, {"LLM_REASONING_EFFORT": "high", "LLM_TEMPERATURE": "0"}):
            self.assertEqual(self.post().status_code, 200)
        body = self.body()
        self.assertEqual((body["thinking"], body["reasoning_effort"]), ({"type": "enabled"}, "high"))
        self.assertNotIn("temperature", body)

    def test_gemini_only_effort_is_rejected_without_network(self):
        with patch.dict(os.environ, {"LLM_REASONING_EFFORT": "medium"}):
            response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (503, "LLM_UNAVAILABLE"))
        self.transport.assert_not_called()

    def test_blank_content_is_bad_json(self):
        # The JSON guide warns content may come back as only whitespace with finish_reason=stop.
        self.transport.return_value = reply("   ")
        response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (502, "LLM_BAD_JSON"))

    def test_insufficient_balance_is_unavailable_without_details(self):
        self.transport.return_value = httpx2.Response(402, json={"error": {"message": "Insufficient Balance"}},
                                                      request=httpx2.Request("POST", DEEPSEEK_URL))
        response = self.post()
        self.assertEqual((response.status_code, response.json()["error"]["code"]), (503, "LLM_UNAVAILABLE"))
        self.assertNotIn("Balance", response.text)

    def test_missing_deepseek_key_falls_back_to_llm_api_key(self):
        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "", "LLM_API_KEY": "sk-fallback"}):
            self.post()
        self.assertEqual(self.transport.call_args.kwargs["headers"], {"Authorization": "Bearer sk-fallback"})

    def test_no_key_at_all_is_unavailable_without_network(self):
        with patch.dict(os.environ, {"DEEPSEEK_API_KEY": "", "LLM_API_KEY": ""}):
            response = self.post()
        self.assertEqual(response.status_code, 503)
        self.transport.assert_not_called()

    def test_each_provider_uses_its_own_key(self):
        with patch.dict(os.environ, {"LLM_PROVIDER": "gemini", "LLM_MODEL": "gemini-x"}):
            self.post()
        args, kwargs = self.transport.call_args
        self.assertEqual(args[0], GEMINI_URL)
        self.assertEqual(kwargs["headers"], {"Authorization": "Bearer gemini-unit-test"})

    def test_openai_ignores_provider_specific_keys(self):
        with patch.dict(os.environ, {"LLM_PROVIDER": "openai", "LLM_MODEL": "m", "LLM_API_KEY": "",
                                     "OPENAI_API_KEY": "should-not-be-used"}):
            response = self.post()
        self.assertEqual(response.status_code, 503)
        self.transport.assert_not_called()


if __name__ == "__main__":
    unittest.main()
