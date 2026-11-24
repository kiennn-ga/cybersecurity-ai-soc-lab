"""Read-only offline checks of the disabled soc_lab package, not an SPL compiler."""
import argparse
import csv
import importlib.util
import io
import json
from pathlib import Path


SPEC = importlib.util.spec_from_file_location("build_splunk_app", Path(__file__).with_name("build_splunk_app.py"))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


def parse_conf(text):
    """Doc subset .conf cua app, gom dong continuation va chan key/stanza trung."""
    sections, current, pending = {}, None, ""
    for raw in text.splitlines():
        if raw.endswith(" \\"):
            pending += raw[:-2] + "\n"
            continue
        line, pending = pending + raw, ""
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            if name in sections:
                raise ValueError("duplicate stanza")
            current = sections[name] = {}
        else:
            if current is None or " = " not in line:
                raise ValueError("unsupported conf line")
            key, value = line.split(" = ", 1)
            if key in current:
                raise ValueError("duplicate setting")
            current[key] = value
    if pending:
        raise ValueError("unterminated continuation")
    return sections


def verify(root):
    errors = BUILD.snapshot_errors(root)
    app = root / BUILD.APP
    try:
        expected = BUILD.expected_files(root)
    except (OSError, ValueError) as exc:
        return {"status": "FAIL", "errors": errors + [str(exc)]}
    for relative, content in expected.items():
        path = app / relative
        if not path.is_file() or path.read_bytes() != content.encode("utf-8"):
            errors.append("generated_file_drift:" + relative)
    if any(app.rglob("local/*.conf")) or (app / "metadata/local.meta").exists():
        errors.append("unexpected_local_override_in_package")
    allowed = set(expected) | {"README.md", "templates/savedsearches.conf.example"}
    for path in app.rglob("*"):
        if path.is_file() and path.relative_to(app).as_posix() not in allowed:
            errors.append("unexpected_package_file:" + path.relative_to(app).as_posix())
    try:
        searches = parse_conf((app / "default/savedsearches.conf").read_text(encoding="utf-8"))
        core = BUILD.scope(root)
        if set(searches) != {row["saved_search_name"] for row in core}:
            errors.append("search_scope_mismatch")
        for row in core:
            settings = searches.get(row["saved_search_name"], {})
            if "actions" in settings:
                errors.append("invalid_conf_setting:" + row["rule_id"] + ":actions")
            for key, value in {"disabled": "1", "enableSched": "0", "action.webhook": "0",
                               "alert.digest_mode": "0", "alert.suppress": "0",
                               "action.webhook.param.url": BUILD.ENDPOINT}.items():
                if settings.get(key) != value:
                    errors.append("unsafe_or_wrong_setting:" + row["rule_id"] + ":" + key)
            # Khong cho source selection bi chen/bo where, stats hoac dedup.
            source = (root / row["source_query"]).read_text(encoding="utf-8").splitlines()
            selection = "\n".join(line for line in source if not line.startswith("| table "))
            if not settings.get("search", "").startswith(selection + "\n| eval rule_id="):
                errors.append("selection_prefix_changed:" + row["rule_id"])
        manifests = list(csv.DictReader(io.StringIO((app / "rule-manifest.csv").read_text(encoding="utf-8"))))
    except (OSError, ValueError, KeyError) as exc:
        errors.append("invalid_package:" + str(exc))
        manifests = []
    files = {relative: BUILD.sha256((app / relative).read_bytes()) for relative in expected if (app / relative).is_file()}
    # Bundle hash khac config_hash tung stanza; ca hai chua bao gom config live.
    bundle_material = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return {"status": "FAIL" if errors else "PASS_OFFLINE", "errors": errors,
            "app": "soc_lab", "core_rules": len(manifests), "generated_file_hashes": files,
            "bundle_hash": BUILD.sha256(bundle_material),
            "bundle_hash_scope": "SHA256 compact sorted JSON map of generated relative file paths to SHA256; no README/template/local/effective config",
            "live_acceptance": "Chưa kiểm thử", "spl_compiled": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=BUILD.ROOT)
    args = parser.parse_args()
    report = verify(args.root)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    raise SystemExit(0 if report["status"] == "PASS_OFFLINE" else 1)


if __name__ == "__main__":
    main()
