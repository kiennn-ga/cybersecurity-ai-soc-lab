"""Week 11: triage the selected Splunk Attack Data alerts with the week 9 external runner.

evaluation/run_external_eval.py is used unchanged; only its alert file is pointed at
.local/eval/alerts-external-sad-selected.jsonl: the at most 5 matching target-rule alerts per
dataset that build_external_alerts_sad.py marked selected_for_triage (rules committed before
the download, EXTERNAL-VALIDATION.md, week 11).

One deviation, decided after the mock run and before any provider call: the leak check
(run_triage_eval.leak_terms) gets two narrow exceptions for this round only. The mock run
blocked 12 of 48 B/Bp requests, all false alarms of the checker, not of the redactor:
  * account name equal to a field name or token word ("user", ...): the redactor had
    replaced it with USER-n, but the check matched the JSON key "user" and the token
    "USER-1" itself;
  * User = SID:S-1-5-18/19/20 (LocalSystem, LocalService, NetworkService): well-known
    Windows SIDs, not personal data; the redactor keeps them readable by design and only
    tokenises domain SIDs (S-1-5-21-...).
Host, address, domain part of the account, other account names and every name in
.local/redact-names.json are still checked exactly as before. run_triage_eval.py itself is
not changed.

    python -B evaluation/run_external_eval_sad.py --name external-sad-mock --branches A,B,Bp --seed 8 --mock
    python -B evaluation/run_external_eval_sad.py --name external-sad --branches A,B,Bp --seed 8
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
sys.path.insert(0, str(ROOT / "ai-service"))
import run_external_eval as ree  # noqa: E402
import run_triage_eval as rte  # noqa: E402

ree.ALERTS = ROOT / ".local" / "eval" / "alerts-external-sad-selected.jsonl"

WELL_KNOWN_SIDS = {"s-1-5-18", "s-1-5-19", "s-1-5-20"}
STRUCTURE_WORDS = {"user", "host", "domain", "ip", "sid"}


def leak_terms(payload: dict, names: dict) -> re.Pattern | None:
    """run_triage_eval.leak_terms with the two exceptions above; everything else identical."""
    from redaction import split_account

    row = payload["result"]
    terms = {str(row.get(k, "")) for k in ("host", "src_ip")}
    user = str(row.get("User", ""))
    if user.upper().startswith("SID:"):
        if user[4:].strip().casefold() not in WELL_KNOWN_SIDS:
            terms.add(user[4:])
    else:
        parts = split_account(user)
        if parts is not None:
            terms.update(p for p in parts if p and p.strip().casefold() not in STRUCTURE_WORDS)
    for values in names.values():
        terms.update(values)
    terms = {t.strip() for t in terms
             if len(t.strip()) >= rte.MIN_LEAK_LEN and t.strip().casefold() not in ("n/a", "none")}
    if not terms:
        return None
    alternatives = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return re.compile(rf"(?<![A-Za-z0-9])(?:{alternatives})(?![A-Za-z0-9])", re.IGNORECASE)


rte.leak_terms = leak_terms

if __name__ == "__main__":
    sys.exit(ree.main())
