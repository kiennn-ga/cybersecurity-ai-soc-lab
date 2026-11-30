"""Read-only Splunk REST context lookup for alert triage (week 7).

One alert in, at most one oneshot search out. Inputs taken from the alert are
validated before they reach SPL; time bounds travel as REST parameters, never
inside the SPL text. Every outcome is an EnrichmentResult with a status, so the
caller can always fall back to the original payload.
"""

import os
import re
import ssl
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping

import httpx2

Status = Literal["disabled", "invalid_input", "ok", "empty", "timeout", "rest_error"]

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GUID_RE = re.compile(r"^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$")
EPOCH_RE = re.compile(r"^[0-9]{9,11}(\.[0-9]{1,6})?$")
INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Only these fields can reach the prompt, per Sysmon event code.
FIELD_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "1": ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "IntegrityLevel"),
    "3": ("Image", "DestinationIp", "DestinationPort", "Protocol"),
    "7": ("Image", "ImageLoaded"),
    "10": ("SourceImage", "TargetImage", "GrantedAccess"),
    "11": ("Image", "TargetFilename"),
}
POWERSHELL = r'"(?i)\\\\(powershell|pwsh)\\.exe$"'
# Without an explicit field list, oneshot returns only default fields plus _raw.
# Ask for exactly what the allowlist needs and never pull the raw event.
RESULT_FIELDS = " | fields " + " ".join(sorted(
    {"_time", "_cd", "index", "EventCode", "soc_rel", "soc_epoch"}
    | {name for names in FIELD_ALLOWLIST.values() for name in names}
)) + " | fields - _raw"


def _repo_path(value: str) -> str:
    """Relative SPLUNK_CA_FILE paths are relative to the repo root, not the CWD."""
    if not value or os.path.isabs(value):
        return value
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), value)


@dataclass(frozen=True)
class EnrichmentConfig:
    enabled: bool = False
    base_url: str = "https://127.0.0.1:8089"
    username: str = ""
    password: str = ""
    ca_file: str = ""
    check_hostname: bool = True
    indexes: frozenset[str] = frozenset({"windows_sysmon", "windows_powershell", "external_validation"})
    window_seconds: int = 300
    max_rows: int = 30
    max_field_chars: int = 512
    timeout_seconds: float = 5.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "EnrichmentConfig":
        def flag(name: str, default: str) -> bool:
            return env.get(name, default).strip().lower() in ("1", "true", "yes", "on")

        host = env.get("SPLUNK_HOST", "127.0.0.1").strip()
        port = env.get("SPLUNK_MGMT_PORT", "8089").strip()
        indexes = {i.strip() for i in env.get("ENRICHMENT_INDEXES", "").split(",") if i.strip()}
        return cls(
            enabled=flag("ENRICHMENT_ENABLED", "false"),
            base_url=env.get("SPLUNK_REST_URL", "").strip() or f"https://{host}:{port}",
            username=env.get("SPLUNK_TRIAGE_USERNAME", "").strip(),
            password=env.get("SPLUNK_TRIAGE_PASSWORD", "").strip(),
            ca_file=_repo_path(env.get("SPLUNK_CA_FILE", "").strip()),
            check_hostname=flag("SPLUNK_TLS_CHECK_HOSTNAME", "true"),
            indexes=frozenset(i for i in indexes if INDEX_RE.fullmatch(i)) or cls.indexes,
            window_seconds=int(float(env.get("ENRICHMENT_WINDOW_MINUTES", "5")) * 60),
            max_rows=int(env.get("ENRICHMENT_MAX_ROWS", "30")),
            max_field_chars=int(env.get("ENRICHMENT_MAX_FIELD_CHARS", "512")),
            timeout_seconds=float(env.get("ENRICHMENT_TIMEOUT_SECONDS", "5")),
        )

    def ssl_context(self) -> ssl.SSLContext:
        """Verify against SPLUNK_CA_FILE. A pinned leaf certificate works as the anchor
        thanks to VERIFY_X509_PARTIAL_CHAIN; hostname checking can then be switched
        off for Splunk's default certificate, which has no SAN."""
        context = ssl.create_default_context(cafile=self.ca_file or None)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        context.check_hostname = self.check_hostname
        return context


@dataclass(frozen=True)
class ContextRow:
    id: str
    time: str
    event_code: str
    relation: str
    fields: dict[str, str]


@dataclass
class EnrichmentResult:
    status: Status
    reason: str | None = None
    rows: list[ContextRow] = field(default_factory=list)
    rest_called: bool = False
    rest_latency_ms: int | None = None
    # ctx-n -> original Splunk row (index, _time, _cd); for the evidence file, not the report.
    trace: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class Query:
    spl: str
    earliest: float
    latest: float
    indexes: frozenset[str]


class InvalidInput(ValueError):
    pass


def _host(row: Mapping[str, Any]) -> str:
    host = row.get("host")
    if not isinstance(host, str) or not HOST_RE.fullmatch(host):
        raise InvalidInput("host")
    return host


def _time(row: Mapping[str, Any]) -> float:
    value = row.get("_time")
    if not isinstance(value, str) or not EPOCH_RE.fullmatch(value.strip()):
        raise InvalidInput("_time")
    return float(value)


def _guid(row: Mapping[str, Any], *names: str) -> str:
    for name in names:
        value = row.get(name)
        if isinstance(value, str) and GUID_RE.fullmatch(value.strip()):
            return value.strip()
    raise InvalidInput(names[0])


def _nearest(t: float, max_rows: int) -> str:
    return f" | eval soc_dist=abs(_time-{t:.3f}) | sort 0 soc_dist | head {max_rows}"


def ps001_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """PowerShell 4104 -> ProcessID (by ScriptBlockId) -> Sysmon events of that process.

    PIDs are reused, so the process itself must be PowerShell and created before the
    alert; children and process-access events must come from a PowerShell parent/source.
    """
    if str(row.get("EventCode")) != "4104":
        raise InvalidInput("EventCode")
    host, t, sbid = _host(row), _time(row), _guid(row, "ScriptBlockId")
    pid_lookup = (
        f'[search index=windows_powershell host="{host}" EventCode=4104 ScriptBlockId="{sbid}"'
        f" earliest={t - 2:.3f} latest={t + 2:.3f}"
        " | eval pid=trim(ProcessID, \"'\") | where match(pid, \"^[0-9]+$\") | head 1"
        ' | appendpipe [stats count | where count=0 | eval pid="-1"] | head 1'
        ' | eval search="\\"".pid."\\"" | fields search]'
    )
    spl = (
        f'search index=windows_sysmon host="{host}" EventCode IN (1,3,10,11)'
        f" | eval soc_pid={pid_lookup}"
        f" | eval soc_rel=case("
        f"EventCode=1 AND ProcessId=soc_pid AND match(Image, {POWERSHELL}) AND _time<={t:.3f}, \"process\", "
        f"EventCode=1 AND ParentProcessId=soc_pid AND match(ParentImage, {POWERSHELL}), \"child_process\", "
        f"EventCode=10 AND SourceProcessId=soc_pid AND match(SourceImage, {POWERSHELL}), \"process_access\", "
        f"EventCode IN (3,11) AND ProcessId=soc_pid AND match(Image, {POWERSHELL}), \"process_io\")"
        " | where isnotnull(soc_rel)"
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, t - cfg.window_seconds, t + cfg.window_seconds,
                 frozenset({"windows_sysmon", "windows_powershell"}))


def cd001_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """Draft. Sysmon 10 on lsass -> the source process by GUID, its file writes and
    debug-library loads. GUIDs are not reused, unlike PIDs."""
    if str(row.get("EventCode")) != "10":
        raise InvalidInput("EventCode")
    host, t = _host(row), _time(row)
    guid = _guid(row, "SourceProcessGUID", "SourceProcessGuid")
    spl = (
        f'search index=windows_sysmon host="{host}" EventCode IN (1,7,11) ProcessGuid="{guid}"'
        " | eval soc_rel=case("
        "EventCode=1, \"process\", "
        "EventCode=11, \"file_write\", "
        "EventCode=7 AND match(ImageLoaded, \"(?i)\\\\\\\\(dbghelp|dbgcore)\\\\.dll$\"), \"debug_library\")"
        " | where isnotnull(soc_rel)"
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, t - cfg.window_seconds, t + cfg.window_seconds, frozenset({"windows_sysmon"}))


QUERIES: dict[str, Callable[[Mapping[str, Any], EnrichmentConfig], Query]] = {
    "PS-001": ps001_query,
    "CD-001": cd001_query,
}


def clean_value(value: Any, limit: int) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    text = CONTROL_RE.sub(" ", unicodedata.normalize("NFC", str(value)))
    # Unicode format characters (bidi overrides, zero-width joiners/spaces) can hide or
    # reorder text for a human reader while the model still sees it. Drop them.
    text = "".join(c for c in text if unicodedata.category(c) != "Cf").strip()
    return text[:limit] if text else None


def _cd_key(cd: str) -> tuple[int, int]:
    try:
        bucket, offset = cd.split(":", 1)
        return int(bucket), int(offset)
    except ValueError:
        return (0, 0)


def to_rows(results: list[dict[str, Any]], cfg: EnrichmentConfig) -> tuple[list[ContextRow], list[dict[str, str]]]:
    parsed = []
    for raw in results:
        code = str(raw.get("EventCode", ""))
        allowed = FIELD_ALLOWLIST.get(code)
        epoch = raw.get("soc_epoch") or raw.get("_time")
        if not allowed or epoch is None:
            continue
        fields = {}
        for name in allowed:
            value = clean_value(raw.get(name), cfg.max_field_chars)
            if value is not None:
                fields[name] = value
        parsed.append((str(epoch), str(raw.get("_cd", "")), str(raw.get("index", "")), code,
                       clean_value(raw.get("soc_rel"), 32) or "related", fields))

    parsed.sort(key=lambda p: (float(p[0]), _cd_key(p[1]), p[2]))
    rows, trace = [], []
    for n, (epoch, cd, index, code, rel, fields) in enumerate(parsed[: cfg.max_rows], start=1):
        rows.append(ContextRow(id=f"ctx-{n}", time=epoch, event_code=code, relation=rel, fields=fields))
        trace.append({"id": f"ctx-{n}", "index": index, "_time": epoch, "_cd": cd})
    return rows, trace


def fetch_context(
    rule_id: str,
    row: Mapping[str, Any],
    cfg: EnrichmentConfig,
    *,
    client: httpx2.Client | None = None,
    remaining_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> EnrichmentResult:
    """Never raises for expected failures; the status says what happened."""
    if not cfg.enabled:
        return EnrichmentResult("disabled")

    builder = QUERIES.get(rule_id)
    if builder is None:
        return EnrichmentResult("invalid_input", reason="unsupported_rule")
    try:
        query = builder(row, cfg)
    except InvalidInput as error:
        return EnrichmentResult("invalid_input", reason=f"invalid_{error}")
    if not query.indexes <= cfg.indexes:
        return EnrichmentResult("invalid_input", reason="index_not_allowed")
    if not cfg.username or not cfg.password:
        return EnrichmentResult("rest_error", reason="missing_credentials")

    timeout = cfg.timeout_seconds if remaining_seconds is None else min(cfg.timeout_seconds, remaining_seconds)
    if timeout <= 0:
        return EnrichmentResult("timeout", reason="no_time_left")

    owns_client = client is None
    if owns_client:
        try:
            client = httpx2.Client(verify=cfg.ssl_context())
        except (OSError, ssl.SSLError):
            return EnrichmentResult("rest_error", reason="tls_config")

    started = clock()
    try:
        response = client.post(
            f"{cfg.base_url.rstrip('/')}/services/search/jobs",
            data={
                "search": query.spl + " | eval soc_epoch=printf(\"%.3f\", _time)" + RESULT_FIELDS,
                "exec_mode": "oneshot",
                "output_mode": "json",
                "earliest_time": f"{query.earliest:.3f}",
                "latest_time": f"{query.latest:.3f}",
                "count": str(cfg.max_rows),
                "max_time": str(max(1, int(timeout))),
            },
            auth=(cfg.username, cfg.password),
            timeout=timeout,
        )
        latency = int((clock() - started) * 1000)
        if response.status_code != 200:
            return EnrichmentResult("rest_error", reason=f"http_{response.status_code}",
                                    rest_called=True, rest_latency_ms=latency)
        results = response.json().get("results", [])
        if not isinstance(results, list):
            raise ValueError("results is not a list")
    except httpx2.TimeoutException:
        return EnrichmentResult("timeout", rest_called=True, rest_latency_ms=int((clock() - started) * 1000))
    except httpx2.HTTPError:
        return EnrichmentResult("rest_error", reason="transport", rest_called=True,
                                rest_latency_ms=int((clock() - started) * 1000))
    except (ValueError, AttributeError):
        return EnrichmentResult("rest_error", reason="bad_json", rest_called=True,
                                rest_latency_ms=int((clock() - started) * 1000))
    finally:
        if owns_client:
            client.close()

    rows, trace = to_rows([r for r in results if isinstance(r, dict)], cfg)
    status: Status = "ok" if rows else "empty"
    return EnrichmentResult(status, rows=rows, rest_called=True, rest_latency_ms=latency, trace=trace)
