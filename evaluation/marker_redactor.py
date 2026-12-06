"""Mask strings that announce "this is a lab or a test" before the model sees an alert.

Evaluation only: run_triage_eval.py wraps llm_client.redact with this when
--mask-markers on. The service never does it, and attack scripts are not changed.

- Runs after the identity redaction, on the alert context and the Splunk row values.
- One table per alert, so a string in the payload and in a row gets the same token and
  evidence is checked against exactly what the model saw.
- Tokens are OBJ-n for every class (attack, benign, unknown), so the token itself does
  not tell the classes apart.
- Encoded content (base64) is left as it is: decoding and rewriting it would change the
  command under evaluation.
"""

import hashlib
import json
import re
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))

from redaction import Redaction  # noqa: E402
from splunk_context import ContextRow  # noqa: E402

PATTERNS_FILE = Path(__file__).resolve().parent / "marker_patterns.json"
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])OBJ-([0-9]+)(?![0-9])")
# A Splunk row value cut at ENRICHMENT_MAX_FIELD_CHARS can end in part of a name.
MIN_CUT = 6


class MarkerConfig:
    def __init__(self, path: Path = PATTERNS_FILE):
        raw = path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
        self.version: str = data["version"]
        # Line endings differ between a Windows checkout and CI.
        self.sha256 = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
        parts = [f"(?:{p['regex']})" if p.get("case_sensitive") else f"(?i:{p['regex']})"
                 for p in data["patterns"]]
        self.pattern = re.compile("|".join(parts))
        self.cut_prefixes: list[str] = data["cut_prefixes"]
        self.suspect_words: list[str] = data["suspect_words"]


class MarkerMasker:
    """Token table for one alert."""

    def __init__(self, config: MarkerConfig, reserved: int = 0):
        self.config = config
        self.originals: dict[str, str] = {}
        self._tokens: dict[str, str] = {}
        self._next = reserved + 1

    def _token(self, value: str) -> str:
        key = value.casefold()
        if key not in self._tokens:
            self._tokens[key] = f"OBJ-{self._next}"
            self.originals[self._tokens[key]] = value
            self._next += 1
        return self._tokens[key]

    def text(self, value: str) -> str:
        suffix = ""
        folded = value.casefold()
        cut = max((size for name in self.config.cut_prefixes for size in range(MIN_CUT, len(name))
                   if folded.endswith(name[:size].casefold())), default=0)
        head = value[:-cut] if cut else value
        if cut:
            suffix = value[-cut:]
        masked = self.config.pattern.sub(lambda m: self._token(m.group(0)), head)
        return masked + (self._token(suffix) if suffix else "")

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        return value

    def restore_text(self, value: str) -> str:
        return TOKEN_RE.sub(lambda m: self.originals.get(m.group(0), m.group(0)), value)


class _Chain:
    """Way back through both tables, in the shape redaction.Redaction expects."""

    def __init__(self, identity, markers: MarkerMasker):
        self.identity, self.markers = identity, markers

    @property
    def originals(self) -> dict[str, str]:
        return {**self.identity.originals, **self.markers.originals}

    def restore_text(self, value: str) -> str:
        # A masked string can itself contain identity tokens, so markers go first.
        return self.identity.restore_text(self.markers.restore_text(value))


def mask(redaction: Redaction, config: MarkerConfig) -> Redaction:
    alert, enrichment = redaction.alert, redaction.enrichment
    rows = enrichment.rows if enrichment is not None else []
    sources = json.dumps([alert.context, [row.fields for row in rows]], default=str)
    reserved = max((int(n) for n in re.findall(r"(?i)OBJ-([0-9]+)", sources)), default=0)
    masker = MarkerMasker(config, reserved)
    alert = alert.model_copy(update={"context": masker.value(alert.context)})
    if rows:
        enrichment = replace(enrichment, rows=[
            ContextRow(id=r.id, time=r.time, event_code=r.event_code, relation=r.relation,
                       fields={k: masker.value(v) for k, v in r.fields.items()})
            for r in rows
        ])
    return Redaction(alert, enrichment, _Chain(redaction.redactor, masker))
