"""Week 7: export the Splunk management certificate for pinning.

Splunk's default certificate (CN=SplunkServerDefaultCert, issued by SplunkCommonCA)
has no SAN, and SplunkCommonCA ships with every Splunk install, so trusting that CA
proves little. Instead the triage service pins this exact leaf certificate:
SPLUNK_CA_FILE points to the exported file and SPLUNK_TLS_CHECK_HOSTNAME=false.

Trust on first use: run this only on the lab host, against the local container.
Re-run after Splunk's certificate changes; verification fails until you do.

Usage (from the repo root):
  python -B tools/week7_pin_splunk_cert.py              # writes .local/splunk-mgmt.pem
"""

import argparse
import hashlib
import socket
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8089)
    parser.add_argument("--out", type=Path, default=ROOT / ".local" / "splunk-mgmt.pem")
    args = parser.parse_args()

    context = ssl._create_unverified_context()  # fetching the cert to pin; nothing else is sent
    with socket.create_connection((args.host, args.port), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=args.host) as tls:
            der = tls.getpeercert(binary_form=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
    print(f"Pinned certificate SHA-256: {hashlib.sha256(der).hexdigest()}")
    print(f"Saved: {args.out}")
    print("Set in .env:  SPLUNK_CA_FILE=" + str(args.out.relative_to(ROOT)).replace("\\", "/")
          + "  and  SPLUNK_TLS_CHECK_HOSTNAME=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
