"""Pseudonymize lab identifiers before alert data reaches an LLM provider (week 8).

DeepSeek processes data in China (docs/threat-model.md, section 3). Before a request
is built, host names, accounts, user profile folders, domain SIDs and IP addresses are
replaced with tokens: HOST-n, USER-n, DOMAIN-n, SID-n, IP-n.

- One mapping covers the alert payload and its Splunk context rows, so a value seen in
  both gets the same token and evidence is checked against exactly what the model saw.
- Names are learned from structured fields first (host, User, src_ip, row fields), then
  every string is rewritten in one regex pass, so a learned name is also replaced inside
  CommandLine, paths and UNC shares.
- The mapping stays on this machine. The report is restored to real values after the
  evidence check, so the analyst-facing contract of weeks 6-7 does not change.
"""

import ipaddress
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping

from schemas import Evidence, TriageInput, TriageOutput, is_missing
from splunk_context import ContextRow, EnrichmentResult


REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_DIR = REPO_ROOT / ".local"
DEFAULT_NAMES_FILE = LOCAL_DIR / "redact-names.json"

KINDS = ("HOST", "USER", "DOMAIN", "IP", "SID")
# Tokens this module issues. Case-sensitive on restore; reservation scans ignore case.
# A token can sit right after - or _ ("Task-DOMAIN-1"), so only letters and digits bound it.
TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(HOST|USER|DOMAIN|IP|SID)-([0-9]+)(?![0-9])")
RESERVED_RE = re.compile(TOKEN_RE.pattern, re.IGNORECASE)

# Field names (case-insensitive) whose whole value is an identifier of one kind.
HOST_FIELDS = frozenset({
    "host", "computer", "computername", "workstationname", "workstation", "caller_computer",
    "callercomputername", "src_host", "dest_host", "dvc",
})
USER_FIELDS = frozenset({
    "user", "sourceuser", "targetuser", "subjectusername", "targetusername", "username",
    "accountname", "account_name", "src_user", "dest_user",
})
DOMAIN_FIELDS = frozenset({"domain", "subjectdomainname", "targetdomainname", "userdomain"})
IP_FIELDS = frozenset({
    "src_ip", "dest_ip", "sourceip", "destinationip", "ipaddress", "clientaddress", "src",
    "dest", "source_network_address",
})

# Built-in principals identify no person or organisation and tell the analyst a lot
# (SYSTEM vs. a user account), so they stay readable.
BUILTIN_DOMAINS = frozenset({
    "nt authority", "nt service", "builtin", "font driver host", "window manager",
    "nt virtual machine",
})
BUILTIN_USERS = frozenset({
    "system", "local service", "network service", "anonymous logon", "localsystem",
    "localservice", "networkservice",
})
PUBLIC_PROFILES = frozenset({"public", "default", "default user", "all users"})

# - and _ separate words here: a name glued into a task name, run tag or file name
# ("Task-LAB", "dump_WIN10-CLIENT.zip") is still that name. Part of a longer word is not.
BOUNDARY_L = r"(?<![A-Za-z0-9])"
BOUNDARY_R = r"(?![A-Za-z0-9])"
NAME = r"[^\\/\"'\s<>|:*?,;=()\[\]{}&+%`]+"
PROFILE = (
    r"(?P<prof>(?:\b[A-Za-z]:|\b[A-Za-z]\$)[\\/]+(?:Users|Documents and Settings)[\\/]+)"
    rf"(?P<pname>{NAME})"
)
SID = r"(?P<sid>(?<![A-Za-z0-9])S-1-5-21(?:-[0-9]+)+)"
OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
IPV4 = rf"(?P<ip>(?<![0-9.]){OCTET}(?:\.{OCTET}){{3}}(?![0-9]|\.[0-9]))"
SID_ONLY = re.compile(r"(?i)^(?:SID:)?S-1-[0-9-]+$")
# A Splunk row value cut at ENRICHMENT_MAX_FIELD_CHARS can end in part of a name
# ("WIN10-CLI"). Trailing pieces of a known name at least this long are masked too.
MIN_TAIL = 3


def _keep_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.version == 4 and str(ip) == "255.255.255.255":
        return True
    return ip.is_loopback or ip.is_unspecified or ip.is_multicast


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    return True


def split_account(value: str) -> tuple[str | None, str | None] | None:
    """(domain, name) of an account value, or None for SIDs and built-in principals."""
    text = value.strip()
    if not text or SID_ONLY.match(text):
        return None
    if "\\" in text:
        domain, name = text.rsplit("\\", 1)
        domain = domain.strip("\\")
    elif "@" in text:
        name, domain = text.split("@", 1)
    else:
        domain, name = "", text
    if domain.casefold() in BUILTIN_DOMAINS or (not domain and name.casefold() in BUILTIN_USERS):
        return None
    return domain or None, name or None


class Redactor:
    """Token table for one alert (payload plus its context rows)."""

    def __init__(self, reserved: Mapping[str, int]):
        self._next = {kind: reserved.get(kind, 0) + 1 for kind in KINDS}
        self._tokens: dict[tuple[str, str], str] = {}
        self.originals: dict[str, str] = {}
        self._literals: dict[str, str] = {}  # casefolded name -> kind
        self._pattern: re.Pattern[str] | None = None

    # -- token table ---------------------------------------------------------------
    def token(self, kind: str, value: str) -> str:
        key = value.casefold()
        if kind == "DOMAIN" and ("HOST", key) in self._tokens:
            kind = "HOST"  # a local account's "domain" is the machine name
        if (kind, key) not in self._tokens:
            token = f"{kind}-{self._next[kind]}"
            self._next[kind] += 1
            self._tokens[(kind, key)] = token
            self.originals[token] = value
        return self._tokens[(kind, key)]

    def learn(self, kind: str, value: str) -> None:
        value = value.strip()
        if not value or is_missing(value):
            return
        self.token(kind, value)
        self._literals.setdefault(value.casefold(), kind)
        self._pattern = None

    def learn_host(self, value: str) -> None:
        value = value.strip()
        if _is_ip(value):
            self.learn_ip(value)
            return
        self.learn("HOST", value)
        if "." in value:
            self.learn("HOST", value.split(".", 1)[0])  # short name of an FQDN

    def learn_ip(self, value: str) -> None:
        value = value.strip()
        if _is_ip(value) and not _keep_ip(value.split("%", 1)[0]):
            # IPv4 is also caught by pattern; IPv6 only by literal.
            self.learn("IP", value)

    def learn_account(self, value: str) -> None:
        parts = split_account(value)
        if parts is None:
            return
        domain, name = parts
        if domain:
            self.learn("DOMAIN", domain)
        if name and name.endswith("$"):
            if name[:-1]:
                self.learn_host(name[:-1])  # machine account DC-SERVER$
        elif name:
            self.learn("USER", name)

    # -- rewriting -----------------------------------------------------------------
    def _compiled(self) -> re.Pattern[str]:
        if self._pattern is None:
            parts = [PROFILE]
            prefixes = sorted(
                (re.escape(k) for k, kind in self._literals.items() if kind in ("DOMAIN", "HOST")),
                key=len, reverse=True,
            )
            if prefixes:
                # LAB\bob or WIN10-CLIENT\bob; a leading backslash means a UNC share, not an account.
                parts.append(rf"(?<![A-Za-z0-9\\])(?P<qdom>{'|'.join(prefixes)})\\+(?P<qname>{NAME})")
            parts += [SID, IPV4]
            literals = sorted((re.escape(k) for k in self._literals), key=len, reverse=True)
            if literals:
                parts.append(rf"{BOUNDARY_L}(?P<lit>{'|'.join(literals)}){BOUNDARY_R}")
            self._pattern = re.compile("|".join(parts), re.IGNORECASE)
        return self._pattern

    def _name_token(self, name: str) -> str:
        if name.endswith("$") and name[:-1]:
            return self.token("HOST", name[:-1]) + "$"
        return self.token("USER", name)

    def _replace(self, match: re.Match[str]) -> str:
        if match.group("prof") is not None:
            name = match.group("pname")
            if name.casefold() in PUBLIC_PROFILES:
                return match.group(0)
            return match.group("prof") + self._name_token(name)
        if "qdom" in match.re.groupindex and match.group("qdom") is not None:
            name = match.group("qname")
            if name.casefold() in BUILTIN_USERS:
                return match.group(0)
            return self._name_token(name)
        if match.group("sid") is not None:
            return self.token("SID", match.group("sid"))
        if match.group("ip") is not None:
            ip = match.group("ip")
            return ip if _keep_ip(ip) else self.token("IP", ip)
        literal = match.group("lit")
        return self.token(self._literals[literal.casefold()], literal)

    def _tail(self, text: str) -> tuple[int, str] | None:
        """Start of a cut-off known name at the very end of text, and that name."""
        folded = text.casefold()
        best: tuple[int, str] | None = None
        for name in self._literals:
            for size in range(len(name) - 1, MIN_TAIL - 1, -1):
                start = len(folded) - size
                if start < 0 or not folded.endswith(name[:size]):
                    continue
                if folded[start:] not in self._literals and (
                    start == 0 or not re.match(r"[A-Za-z0-9]", text[start - 1])
                ) and (best is None or start < best[0]):
                    best = (start, name)
                break  # longest piece of this name found; a complete name is the main pass's job
        return best

    def is_cut_name(self, piece: str) -> bool:
        folded = piece.casefold()
        return len(folded) >= MIN_TAIL and folded not in self._literals and any(
            name.startswith(folded) for name in self._literals)

    def text(self, value: str) -> str:
        tail = self._tail(value)
        head, suffix = value, ""
        if tail is not None:
            start, name = tail
            head, suffix = value[:start], self.token(self._literals[name], name)
        return self._compiled().sub(self._replace, head) + suffix

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return value if is_missing(value) else self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return {key: self.value(item) for key, item in value.items()}
        return value

    def restore_text(self, value: str) -> str:
        return TOKEN_RE.sub(lambda m: self.originals.get(m.group(0), m.group(0)), value)


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def _field_sets(alert: TriageInput, enrichment: EnrichmentResult | None) -> list[dict[str, Any]]:
    sets = [alert.context]
    if enrichment is not None:
        sets += [row.fields for row in enrichment.rows]
    return sets


@dataclass
class Redaction:
    """The alert and context rows as the provider sees them, plus the way back."""

    alert: TriageInput
    enrichment: EnrichmentResult | None
    redactor: Redactor

    def mapping(self) -> dict[str, str]:
        """Token -> original value. Local only; never commit or send this."""
        return dict(self.redactor.originals)

    def restore(self, report: TriageOutput, alert: TriageInput,
                enrichment: EnrichmentResult | None) -> TriageOutput:
        """Real values for the analyst. Call only after evidence matched the redacted data."""
        evidence = []
        for item in report.evidence:
            if item.source is None:
                value = alert.context[item.field]
            else:
                row = next(r for r in enrichment.rows if r.id == item.ref)
                value = row.fields[item.field]
            evidence.append(Evidence(field=item.field, value=value, source=item.source, ref=item.ref))
        return report.model_copy(update={
            "summary": self.redactor.restore_text(report.summary),
            "next_steps": [self.redactor.restore_text(step) for step in report.next_steps],
            "evidence": evidence,
        })


def redact(alert: TriageInput, enrichment: EnrichmentResult | None,
           known: Mapping[str, list[str]] | None = None) -> Redaction:
    field_sets = _field_sets(alert, enrichment)
    reserved: dict[str, int] = {}
    for fields in field_sets:
        for text in _strings(fields):
            for match in RESERVED_RE.finditer(text):
                kind = match.group(1).upper()
                reserved[kind] = max(reserved.get(kind, 0), int(match.group(2)))
    redactor = Redactor(reserved)

    def by_kind(names: frozenset[str]):
        for fields in field_sets:
            for key, value in fields.items():
                if key.casefold() in names and isinstance(value, str) and not is_missing(value):
                    yield value

    # Hosts and IPs first so a local account's domain part resolves to its HOST token.
    for value in by_kind(HOST_FIELDS):
        redactor.learn_host(value)
    for value in by_kind(IP_FIELDS):
        if _is_ip(value.strip()):
            redactor.learn_ip(value)
        else:
            redactor.learn_host(value)
    for value in by_kind(DOMAIN_FIELDS):
        redactor.learn("DOMAIN", value)
    for value in by_kind(USER_FIELDS):
        redactor.learn_account(value)
    known = known or {}
    for value in known.get("hosts", []):
        redactor.learn_host(value)
    for value in known.get("domains", []):
        redactor.learn("DOMAIN", value)
    for value in known.get("users", []):
        redactor.learn_account(value)
    for value in known.get("ips", []):
        redactor.learn_ip(value)
    # Profile folders name a user even when no User field does (C:\Users\bob\...).
    profile = re.compile(PROFILE, re.IGNORECASE)
    for fields in field_sets:
        for text in _strings(fields):
            for match in profile.finditer(text):
                name = match.group("pname")
                if name.casefold() in PUBLIC_PROFILES or name.endswith("$"):
                    continue
                if match.end() == len(text) and redactor.is_cut_name(name):
                    continue  # C:\Users\tran.b cut at the field limit: the tail check maps it
                redactor.learn("USER", name)

    sent_alert = alert.model_copy(update={"context": redactor.value(alert.context)})
    sent_enrichment = enrichment
    if enrichment is not None and enrichment.rows:
        sent_enrichment = replace(enrichment, rows=[
            ContextRow(id=r.id, time=r.time, event_code=r.event_code, relation=r.relation,
                       fields={k: redactor.value(v) for k, v in r.fields.items()})
            for r in enrichment.rows
        ])
    return Redaction(sent_alert, sent_enrichment, redactor)


# -- configuration -----------------------------------------------------------------

def _flag(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def redaction_required(provider: str, env: Mapping[str, str] = os.environ) -> bool:
    """Always on for a real provider; LLM_REDACT=true also applies it to the mock."""
    return provider not in ("mock", "", "changeme") or _flag(env, "LLM_REDACT")


def _repo_path(raw: str) -> Path:
    path = Path(raw)
    return path if path.is_absolute() else REPO_ROOT / path


def load_known_names(env: Mapping[str, str] = os.environ) -> dict[str, list[str]]:
    """Extra names to mask even when no structured field carries them (e.g. another lab
    host mentioned only inside a CommandLine). Kept in .local/, outside git.

    A missing default file is fine; a file that was named explicitly must load, or the
    request is not sent (ValueError -> LLM_UNAVAILABLE)."""
    raw = env.get("LLM_REDACT_NAMES_FILE", "").strip()
    path = _repo_path(raw) if raw else DEFAULT_NAMES_FILE
    if not path.is_file():
        if raw:
            raise ValueError("LLM_REDACT_NAMES_FILE not found")
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not set(data) <= {"hosts", "users", "domains", "ips"}:
        raise ValueError("Unexpected names file layout")
    for names in data.values():
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise ValueError("Names must be lists of strings")
    return data


def write_mapping(redaction: Redaction, event_key: str, env: Mapping[str, str] = os.environ) -> None:
    """Append token -> original for one alert to LLM_REDACT_MAP_FILE, which must sit
    under .local/ so the mapping cannot land in a tracked folder."""
    raw = env.get("LLM_REDACT_MAP_FILE", "").strip()
    if not raw:
        return
    path = _repo_path(raw).resolve()
    if not path.is_relative_to(LOCAL_DIR.resolve()):
        raise ValueError("LLM_REDACT_MAP_FILE must be inside .local/")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event_key": event_key, "map": redaction.mapping()}, ensure_ascii=False) + "\n")
