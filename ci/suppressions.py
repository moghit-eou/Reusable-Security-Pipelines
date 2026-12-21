"""Turn one TOML list of findings to ignore into the two files the scanners read.

Usage: python3 suppressions.py OUT_DIR [IGNORE_FILE]

Writes OUT_DIR/trivy.yaml and OUT_DIR/osv-scanner.toml, ready for
TRIVY_IGNOREFILE and OSV_IGNOREFILE. Without IGNORE_FILE both files are empty.

IGNORE_FILE needs Python 3.11 or newer (tomllib), one block per finding:

    [[ignore]]
    id = "CVE-2026-54515"
    until = 2027-03-31
    reason = "Fix not released yet"
"""
import datetime
import json
import logging
import os
import sys

RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger("suppressions")


def fail(message):
    logger.error(f"{RED}[!] {message}{RESET}")
    sys.exit(1)


def load(path):
    if sys.version_info < (3, 11):
        fail("the ignore file needs Python 3.11 or newer")
    import tomllib

    try:
        with open(path, "rb") as f:
            entries = tomllib.load(f).get("ignore", [])
    except OSError as err:
        fail(f"cannot read {path}: {err}")
    except tomllib.TOMLDecodeError as err:
        fail(f"{path} is not valid TOML: {err}")

    today = datetime.date.today()
    for n, e in enumerate(entries, 1):
        if not all(e.get(k) for k in ("id", "until", "reason")):
            fail(f"{path}: entry {n} needs id, until and reason")
        if type(e["until"]) is not datetime.date:
            fail(f"{path}: entry {n}, until must be a date like 2027-03-31")
        if e["until"] < today:
            logger.warning(f"{YELLOW}{e['id']} expired on {e['until']} and is reported again{RESET}")
    return entries


def write(entries, out):
    q = json.dumps  # a JSON string is also a valid YAML and TOML string
    trivy = "vulnerabilities:\n" if entries else "vulnerabilities: []\n"
    osv = ""
    for e in entries:
        trivy += f"  - id: {q(e['id'])}\n    expired_at: {e['until']}\n    statement: {q(e['reason'])}\n"
        osv += f"[[IgnoredVulns]]\nid = {q(e['id'])}\nignoreUntil = {e['until']}\nreason = {q(e['reason'])}\n\n"

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "trivy.yaml"), "w") as f:
        f.write(trivy)
    with open(os.path.join(out, "osv-scanner.toml"), "w") as f:
        f.write(osv)


def main():
    if len(sys.argv) not in (2, 3):
        fail("usage: suppressions.py OUT_DIR [IGNORE_FILE]")
    path = sys.argv[2] if len(sys.argv) == 3 else ""
    entries = load(path) if path else []
    write(entries, sys.argv[1])
    logger.info(f"[suppressions] {len(entries)} finding(s) ignored")


if __name__ == "__main__":
    main()
