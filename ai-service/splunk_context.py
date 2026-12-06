"""Read-only Splunk REST context lookup for alert triage (week 7).

One alert in, at most one oneshot search out. Inputs taken from the alert are
validated before they reach SPL; time bounds travel as REST parameters, never
inside the SPL text. Every outcome is an EnrichmentResult with a status, so the
caller can always fall back to the original payload.
"""

import html
import ipaddress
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

# Only these fields can reach the prompt, per event code (Sysmon 1-13, Security 46xx/47xx).
FIELD_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "1": ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "IntegrityLevel"),
    "3": ("Image", "DestinationIp", "DestinationPort", "Protocol"),
    "7": ("Image", "ImageLoaded"),
    # access_count: CD-001 folds repeated accesses with the same target and rights into one row.
    "10": ("SourceImage", "TargetImage", "GrantedAccess", "access_count"),
    "11": ("Image", "TargetFilename"),
    "13": ("Image", "EventType", "TargetObject", "Details"),
    # TaskContent is ~2 KB of entity-escaped XML; 512 characters would cut off the action,
    # so the query extracts the Exec command and arguments instead.
    "4698": ("TaskName", "task_command", "task_arguments", "SubjectUserName", "SubjectDomainName"),
    "4624": ("TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "WorkstationName",
             "AuthenticationPackageName"),
    # Aggregated row: failed logons per target account from the alert's source address.
    "4625": ("TargetUserName", "failure_count"),
    # On a 4740, TargetDomainName holds the caller computer (Microsoft schema v0).
    "4740": ("TargetUserName", "TargetDomainName"),
}
# Entity-escaped in TaskContent; unescaped before they reach the prompt.
UNESCAPE_FIELDS = frozenset({"task_command", "task_arguments"})
POWERSHELL = r'"(?i)\\\\(powershell|pwsh)\\.exe$"'
RUN_KEY = r'"(?i)\\\\currentversion\\\\(run|runonce)\\\\"'
PERSIST_CREATOR = r'"(?i)\\\\(schtasks|reg)\\.exe$"'
USER_RE = re.compile(r"^[A-Za-z0-9._$@-]{1,64}$")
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
    indexes: frozenset[str] = frozenset(
        {"windows_sysmon", "windows_powershell", "windows_security", "external_validation"})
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


def _window(t: float, cfg: EnrichmentConfig) -> tuple[float, float]:
    return t - cfg.window_seconds, t + cfg.window_seconds


def _process_relations(guid: str, *, file_rel: str = "process_io") -> str:
    """case() arms for the Sysmon events of one process, joined on its GUID.
    GUIDs are unique per boot, unlike PIDs, so no image or time guard is needed."""
    g = guid.lower()
    return (
        f'EventCode=1 AND lower(ProcessGuid)="{g}", "process", '
        f'EventCode=1 AND lower(ParentProcessGuid)="{g}", "child_process", '
        f'EventCode=10 AND lower(SourceProcessGUID)="{g}", "process_access", '
        f'EventCode IN (3,11) AND lower(ProcessGuid)="{g}", "{file_rel}"'
    )


def ps001_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """PS-001 has two alert sources: 4104 script blocks and Sysmon 1 process creation."""
    if str(row.get("EventCode")) == "1":
        return ps001_process_query(row, cfg)
    return ps001_script_block_query(row, cfg)


def ps001_process_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """Week 8: Sysmon 1 PowerShell alert -> events of that process by its own ProcessGuid."""
    host, t, guid = _host(row), _time(row), _guid(row, "ProcessGuid")
    spl = (
        f'search index=windows_sysmon host="{host}" EventCode IN (1,3,10,11)'
        f" | eval soc_rel=case({_process_relations(guid)})"
        " | where isnotnull(soc_rel)"
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, *_window(t, cfg), frozenset({"windows_sysmon"}))


def ps001_script_block_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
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
    """CD-001 has two alert sources: Sysmon 10 on lsass (the accessing process is
    SourceProcessGUID) and Sysmon 1 dump commands (the process is the event's own
    ProcessGuid). Either way: that process, its children, its process accesses, file
    writes and debug-library loads (the lab has no Sysmon 7 yet; the arm stays for OTRF).

    A source process can open lsass thousands of times; repeated accesses with the same
    target and rights are folded into one row with access_count, so they cannot crowd
    the process and file rows out of the row budget."""
    code = str(row.get("EventCode"))
    if code == "10":
        guid = _guid(row, "SourceProcessGUID", "SourceProcessGuid")
    elif code == "1":
        guid = _guid(row, "ProcessGuid")
    else:
        raise InvalidInput("EventCode")
    host, t = _host(row), _time(row)
    g = guid.lower()
    spl = (
        f'search index=windows_sysmon host="{host}" EventCode IN (1,7,10,11)'
        f" | eval soc_rel=case({_process_relations(guid, file_rel='file_write')}, "
        f'EventCode=7 AND lower(ProcessGuid)="{g}" AND match(ImageLoaded, "(?i)\\\\\\\\(dbghelp|dbgcore)\\\\.dll$"), "debug_library")'
        " | where isnotnull(soc_rel)"
        ' | eval soc_fold=if(soc_rel="process_access", lower(TargetImage)."|".GrantedAccess, _cd)'
        " | eventstats count AS soc_n min(_time) AS soc_first BY soc_fold"
        ' | where _time=soc_first | dedup soc_fold'
        ' | eval access_count=if(soc_rel="process_access", tostring(soc_n), null())'
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, *_window(t, cfg), frozenset({"windows_sysmon"}))


def persist_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """PERSIST-REVIEW alerts come from Sysmon 1 (schtasks /create, reg add ...\\Run),
    Sysmon 13 (Run key written) or Security 4698 (task registered). The payload has no
    ProcessGuid, so the query first finds the alert's own event at its _time (the anchor)
    with eventstats, then joins on the anchor's GUIDs and PID. No string taken from the
    alert (task name, registry path) is ever placed in the SPL.

    Relations by alert source:
      Sysmon 1:  alert_event, parent_process, child_process, registry_set (reg add),
                 task_created (4698 whose ClientProcessId is the alert's process; unverified
                 in the lab, which only creates tasks through Register-ScheduledTask);
      Sysmon 13: writer_process, registry_set (other Run key writes of that process);
      4698:      task_created (the alert's own event, with the Exec command and arguments),
                 creator_process (Sysmon 1 of ClientProcessId, latest before the alert since
                 PIDs are reused; for Register-ScheduledTask this is WmiPrvSE.exe, not the
                 PowerShell that called it).
    """
    code = str(row.get("EventCode"))
    host, t = _host(row), _time(row)
    at = f"abs(_time-{t:.3f})<=0.5"
    run_key_write = f"EventCode=13 AND lower(ProcessGuid)=soc_guid AND match(TargetObject, {RUN_KEY})"
    if code == "1":
        anchor = f"EventCode=1 AND {at} AND match(Image, {PERSIST_CREATOR})"
        arms = [
            ("soc_anchor=1", "alert_event"),
            ("EventCode=1 AND lower(ProcessGuid)=soc_pguid", "parent_process"),
            ("EventCode=1 AND lower(ParentProcessGuid)=soc_guid", "child_process"),
            (run_key_write, "registry_set"),
            (f"EventCode=4698 AND ClientProcessId=soc_pid AND _time>={t - 1:.3f}", "task_created"),
        ]
    elif code == "13":
        anchor = f"EventCode=13 AND {at} AND match(TargetObject, {RUN_KEY})"
        arms = [
            ("EventCode=1 AND lower(ProcessGuid)=soc_guid", "writer_process"),
            (run_key_write, "registry_set"),
        ]
    elif code == "4698":
        anchor = f"EventCode=4698 AND {at}"
        arms = [
            ("soc_anchor=1", "task_created"),
            (f"EventCode=1 AND ProcessId=soc_pid AND _time<={t:.3f}", "creator_process"),
        ]
    else:
        raise InvalidInput("EventCode")
    case = ", ".join(f'{cond}, "{rel}"' for cond, rel in arms)
    spl = (
        f'search (index=windows_sysmon host="{host}" EventCode IN (1,13))'
        f' OR (index=windows_security host="{host}" EventCode=4698)'
        f" | eval soc_anchor=if({anchor}, 1, 0)"
        " | eventstats max(eval(if(soc_anchor=1, lower(ProcessGuid), null()))) AS soc_guid"
        " max(eval(if(soc_anchor=1, lower(ParentProcessGuid), null()))) AS soc_pguid"
        " max(eval(if(soc_anchor=1, coalesce(ProcessId, ClientProcessId), null()))) AS soc_pid"
        f" | eval soc_rel=case({case})"
        " | where isnotnull(soc_rel)"
        # PID reuse: keep only the latest creator_process before the alert.
        ' | eventstats max(eval(if(soc_rel="creator_process", _time, null()))) AS soc_last'
        ' | where soc_rel!="creator_process" OR _time=soc_last'
        ' | rex field=TaskContent "(?s)(?:<|&lt;)Command(?:>|&gt;)(?<task_command>.*?)(?:<|&lt;)/Command"'
        ' | rex field=TaskContent "(?s)(?:<|&lt;)Arguments(?:>|&gt;)(?<task_arguments>.*?)(?:<|&lt;)/Arguments"'
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, *_window(t, cfg), frozenset({"windows_sysmon", "windows_security"}))


def bf001_query(row: Mapping[str, Any], cfg: EnrichmentConfig) -> Query:
    """BF-001 bucket -> what happened around it: successful 4624 logons from the same
    source, 4740 lockouts of the targeted account (logged on the DC, so on any host),
    and failed 4625 logons per target account from that source (password spraying shows
    up as many accounts). src_ip and User go into the SPL, so both are validated strictly."""
    if str(row.get("EventCode")) != "4625":
        raise InvalidInput("EventCode")
    host, t = _host(row), _time(row)
    src = row.get("src_ip")
    try:
        ip = ipaddress.ip_address(src.strip()) if isinstance(src, str) else None
    except ValueError:
        ip = None
    if ip is None:
        raise InvalidInput("src_ip")
    user = row.get("User")
    if not isinstance(user, str) or not USER_RE.fullmatch(user.strip()):
        raise InvalidInput("User")
    user = user.strip().lower()
    first, last = t, t
    for name in ("first_seen", "last_seen"):
        value = row.get(name)
        if value is not None:
            if not isinstance(value, str) or not EPOCH_RE.fullmatch(value.strip()):
                raise InvalidInput(name)
            first, last = min(first, float(value)), max(last, float(value))
    # The role caps a search at one hour (srchTimeWin); a BF bucket spans five minutes.
    if last - first + 2 * cfg.window_seconds > 3600:
        raise InvalidInput("first_seen")
    norm_ip = 'replace(lower(coalesce(IpAddress,"")),"^::ffff:","")'
    spl = (
        f'search index=windows_security ((host="{host}" EventCode IN (4624,4625)) OR EventCode=4740)'
        f" | eval soc_ip={norm_ip}, soc_user=lower(coalesce(TargetUserName,\"\"))"
        " | eval soc_rel=case("
        f'EventCode=4624 AND soc_ip="{ip}" AND (LogonType=3 OR LogonType=10), "logon_success_same_source", '
        f'EventCode=4740 AND soc_user="{user}", "account_lockout")'
        " | appendpipe ["
        f' where EventCode=4625 AND soc_ip="{ip}"'
        " | stats count AS failure_count min(_time) AS _time BY soc_user"
        ' | eval EventCode="4625", soc_rel="failures_by_account", TargetUserName=soc_user,'
        ' index="windows_security", failure_count=tostring(failure_count)]'
        " | where isnotnull(soc_rel)"
        + _nearest(t, cfg.max_rows)
    )
    return Query(spl, first - cfg.window_seconds, last + cfg.window_seconds, frozenset({"windows_security"}))


QUERIES: dict[str, Callable[[Mapping[str, Any], EnrichmentConfig], Query]] = {
    "PS-001": ps001_query,
    "CD-001": cd001_query,
    "PERSIST-REVIEW": persist_query,
    "BF-001": bf001_query,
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
            value = raw.get(name)
            if name in UNESCAPE_FIELDS and isinstance(value, str):
                value = html.unescape(value)
            value = clean_value(value, cfg.max_field_chars)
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
