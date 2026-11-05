"""Fixed lab hostname runner. Direct backend only: no NetExec CLI/credential DB."""
import argparse
import contextlib
import datetime as dt
import getpass
import hashlib
import importlib.metadata
import importlib.util
import inspect
import io
import json
import logging
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
from types import SimpleNamespace

TARGET = "192.168.53.20"
DOMAIN = "lab.local"
EXPECTED_HOST = "WIN10-CLIENT"
COMMAND = "hostname"


class Deadline(BaseException):
    pass


@contextlib.contextmanager
def deadline(seconds):
    def expired(*_args):
        raise Deadline()
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class QuietLogger:
    def debug(self, *_args, **_kwargs):
        pass
    info = fail = success = display = highlight = error = warning = debug


def validate_environment(env):
    target, domain, user = (env.get(k, "") for k in ("TARGET_IP", "TARGET_DOMAIN", "TARGET_USER"))
    if target != TARGET or target not in env.get("LAB_ALLOWED_TARGETS", "").split():
        raise ValueError("Only the allowlisted WIN10 lab IP is supported.")
    if domain.lower() != DOMAIN or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user):
        raise ValueError("Expected lab.local and one explicit account name.")
    if Path(COMMAND).exists():
        raise ValueError("Local file named hostname would change backend interpretation; use a different working directory.")
    return target, domain.lower(), user


def load_backend():
    spec = importlib.util.find_spec("nxc")
    if spec is None or not spec.submodule_search_locations:
        raise RuntimeError("Use Python from the installed NetExec environment.")
    backend_path = Path(next(iter(spec.submodule_search_locations))) / "protocols/smb/smbexec.py"
    backend_spec = importlib.util.spec_from_file_location("soc_lab_smbexec_backend", backend_path)
    module = importlib.util.module_from_spec(backend_spec)
    backend_spec.loader.exec_module(module)
    parameters = tuple(inspect.signature(module.SMBEXEC.__init__).parameters)
    if parameters != ("self", "connection", "share", "logger", "tries"):
        raise RuntimeError("Unsupported backend API; do not fall back to another execution method.")
    from impacket.smbconnection import SMBConnection
    metadata = {
        "netexec_version": importlib.metadata.version("netexec"),
        "backend_sha256": hashlib.sha256(backend_path.read_bytes()).hexdigest(),
        "backend_api": "SMBEXEC(connection, share, logger, tries)",
    }
    return module.SMBEXEC, SMBConnection, metadata


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def owned_names(backend):
    result = {}
    for key, suffix in (("service_name", "serviceName"), ("output_name", "output"), ("batch_name", "batchFile")):
        value = getattr(backend, "_SMBEXEC__" + suffix, None)
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}(?:[.]bat)?", value):
            result[key] = value
    return result


def execute_once(backend_class, smb_class, target, domain, user, password):
    connection = backend = None
    completed = False
    result = {"outcome": "ERROR_VERIFY_TARGET", "cleanup": "NOT_INDEPENDENTLY_VERIFIED"}
    # Never print backend output, exception messages, argv or credential-bearing objects.
    # The backend treats an existing local file as a command list. Use our own
    # empty working directory so the fixed string cannot select a user's file.
    with tempfile.TemporaryDirectory(prefix="soc-lab-hostname-") as command_dir, \
            contextlib.chdir(command_dir), \
            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            with deadline(45):
                connection = smb_class(target, target, sess_port=445, timeout=5)
                connection.login(user, password, domain)  # One login call; no retry loop.
                if connection.getServerName().upper() != EXPECTED_HOST:
                    result["outcome"] = "HOSTNAME_MISMATCH_STOP"
                    return result
                context = SimpleNamespace(conn=connection, host=target, kerberos=False)
                backend = backend_class(context, share="C$", logger=QuietLogger(), tries=3)
                output = backend.execute(COMMAND, output=True)  # Fixed method and command.
                completed = True
                observed = output.decode("utf-8", errors="replace").strip() if isinstance(output, bytes) else str(output).strip()
                result["outcome"] = "HOSTNAME_OBSERVED_VERIFY_EVENTS" if observed.upper() == EXPECTED_HOST else "OUTPUT_NOT_CONFIRMED_VERIFY_TARGET"
                if observed.upper() == EXPECTED_HOST:
                    result["observed_hostname"] = EXPECTED_HOST
        except Deadline:
            result["outcome"] = "TIMEOUT_STOP_VERIFY_TARGET"
        except Exception as error:
            result["error_type"] = type(error).__name__
        finally:
            if backend is not None:
                result.update(owned_names(backend))
            with contextlib.suppress(Exception, Deadline):
                with deadline(10):
                    if connection is not None:
                        connection.setTimeout(3)
                    if backend is not None and not completed:
                        backend.finish()  # Best effort only, same backend; no command retry.
                    if connection is not None:
                        connection.close()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("check", "execute"))
    parser.add_argument("session", nargs="?")
    args = parser.parse_args(argv)
    target, domain, user = validate_environment(os.environ)
    if os.name != "posix":
        raise ValueError("Use WSL/Linux; execution deadlines require POSIX signals.")
    if args.phase == "execute" and not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", args.session or ""):
        raise ValueError("Provide one stable session ID; do not change it to retry after an error.")
    previous_nxc_path = os.environ.get("NXC_PATH")
    previous_log_level = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        with tempfile.TemporaryDirectory(prefix="soc-lab-lateral-") as temporary:
            os.environ["NXC_PATH"] = temporary
            (Path(temporary) / "tmp").mkdir()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                backend_class, smb_class, metadata = load_backend()
            if args.phase == "check":
                print(json.dumps({"phase": "OFFLINE_CHECK", "target": target, "domain": domain,
                                  "account": user, "command": COMMAND, **metadata}))
                return 0
            if not sys.stdin.isatty():
                raise ValueError("Use an interactive terminal for the hidden password prompt.")
            evidence_dir = Path(os.environ["LAB_LOG_DIR"]).resolve() / "lateral"
            evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            evidence = evidence_dir / (args.session + ".json")
            record = {"start_utc": now(), "target": target, "domain": domain, "account": user,
                      "method": "NetExec SMBEXEC backend", "command": COMMAND, **metadata,
                      "outcome": "RESERVED_NO_RETRY"}
            with evidence.open("x", encoding="utf-8") as handle:
                json.dump(record, handle, indent=2)
            print("START " + record["start_utc"] + " evidence=" + str(evidence))
            password = None
            try:
                password = getpass.getpass("Lab SMB password (hidden): ")
                if not password:
                    raise ValueError("Empty password is not allowed.")
                record.update(execute_once(backend_class, smb_class, target, domain, user, password))
            except KeyboardInterrupt:
                record["outcome"] = "INTERRUPTED_STOP_VERIFY_TARGET"
            except Exception as error:
                record.update(outcome="LOCAL_ERROR_STOP", error_type=type(error).__name__)
            finally:
                password = None
                record["end_utc"] = now()
                evidence.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            print("END " + json.dumps(record))
            return 0 if record["outcome"] == "HOSTNAME_OBSERVED_VERIFY_EVENTS" else 1
    finally:
        logging.disable(previous_log_level)
        if previous_nxc_path is None:
            os.environ.pop("NXC_PATH", None)
        else:
            os.environ["NXC_PATH"] = previous_nxc_path


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, FileExistsError) as failure:
        # These locally generated messages contain no password or backend exception text.
        print("STOP: " + str(failure), file=sys.stderr)
        raise SystemExit(1)
