"""Flag attack variants whose payload is harmless by design ("inert"), from script content.

Some lab variants only imitate a technique: the encoded command decodes to Write-Host,
the scheduled task runs 'cmd /c echo', IEX is a string assigned to $null. Their label
is still 'attack' (the scenario ran), but a correct analyst may well answer
needs_context, while a rule that matches the surface concludes. C1 is therefore
reported with and without these alerts, for A and B alike (docs/week8-eval-protocol.md,
section 5.4). The flag is decided here, mechanically, before the holdout run.

    python -B evaluation/inert_payloads.py           # write evaluation/inert_variants.csv
    python -B evaluation/inert_payloads.py --check   # fail if the CSV no longer matches the scripts
"""

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "evaluation" / "inert_payloads.json"
OUTPUT = ROOT / "evaluation" / "inert_variants.csv"
COLUMNS = ("scenario", "variant", "script", "script_sha256", "payload", "inert", "basis")
LITERAL = r"(?:'[^']*'|\"[^\"]*\")"
INERT_STATEMENT = re.compile(
    rf"Write-(?:Host|Output)\s+{LITERAL}"
    rf"|\$null\s*=\s*{LITERAL}"
    r"|(?:cmd(?:\.exe)?\s+)?/c\s+echo(?:\s+[^&|<>^;]*)?",
    re.IGNORECASE)


def is_inert(payload: str) -> bool:
    """Every ';'-separated statement is a literal print, a literal to $null, or an echo."""
    text = payload.replace("`", "")  # PowerShell escape inside a double-quoted string
    statements = [s.strip() for s in text.split(";") if s.strip()]
    return bool(statements) and all(INERT_STATEMENT.fullmatch(s) for s in statements)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def classify(root: Path = ROOT, config: Path = CONFIG) -> list[dict]:
    rows = []
    for entry in json.loads(config.read_text(encoding="utf-8"))["variants"]:
        script = root / entry["script"]
        if not script.is_file():
            raise SystemExit(f"{entry['script']} not found")
        row = {"scenario": entry["scenario"], "variant": entry["variant"], "script": entry["script"],
               "script_sha256": sha256(script)}
        if entry["locator"] is None:
            row.update(payload="", inert="false", basis="no placeholder payload: a framework or real tool acts")
        else:
            found = re.findall(entry["locator"], script.read_text(encoding="utf-8"))
            if len(found) != 1:
                raise SystemExit(f"{entry['script']}: locator must match exactly once, matched {len(found)}")
            payload = " ".join(found[0]) if isinstance(found[0], tuple) else found[0]
            inert = is_inert(payload)
            row.update(payload=payload, inert=str(inert).lower(),
                       basis="payload is only literal output, echo or $null" if inert
                       else "payload performs the technique's action")
        rows.append(row)
    return rows


def render(rows: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def load(path: Path = OUTPUT) -> dict[tuple[str, str], bool]:
    """(scenario, variant) -> inert. Empty when the file does not exist."""
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8") as handle:
        return {(r["scenario"], r["variant"]): r["inert"] == "true" for r in csv.DictReader(handle)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with the committed CSV, write nothing")
    args = parser.parse_args(argv)
    text = render(classify())
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8").replace("\r\n", "\n") if OUTPUT.is_file() else ""
        if current != text:
            print(f"{OUTPUT.relative_to(ROOT)} does not match the scripts; regenerate it before the tag.")
            return 1
        print("INERT_CHECK_PASS")
        return 0
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
