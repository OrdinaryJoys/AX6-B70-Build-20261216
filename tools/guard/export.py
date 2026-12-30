"""Offline one-record projection. Hand ONLY its output to the analysis agent."""
import json
import re
import signal
import sys

SLOTS = ("openclash", "storage", "journal", "review", "publisher", "channel",
         "password_db", "wireless", "zerotier", "ssh_ed25519", "ssh_rsa",
         "ssh_ecdsa", "ssh_allowlist", "https_key")
VALUES = ("ok", "absent", "exposed", "unsafe", "unknown")
FORMAT = re.compile((r'{"schema":"ax6-guard-1"' + ''.join(
    ',"' + slot + '":"(' + '|'.join(VALUES) + ')"' for slot in SLOTS) + '}\n').encode("ascii"))


def project(raw):
    """Untrusted bytes to fixed vocabulary only. No fields convey authorization."""
    m = FORMAT.fullmatch(raw) if len(raw) <= 768 else None
    if not m:
        raise ValueError("invalid guard record")
    row = dict(zip(SLOTS, (value.decode("ascii") for value in m.groups())))
    known_private = ("openclash", "password_db", "wireless", "zerotier",
                     "ssh_ed25519", "ssh_rsa", "ssh_ecdsa", "https_key")
    unsafe = {"unsafe", "exposed", "unknown"}

    def describe(keys):
        if any(row[k] in unsafe for k in keys):
            return "review"
        if any(row[k] == "absent" for k in keys):
            return "partial"
        return "no_mode_alert"

    return {"schema": "ax6-advisory-1", "authority": "none",
            "credential_metadata": describe(known_private),
            "trust_metadata": describe(("publisher", "channel", "ssh_allowlist")),
            "transaction": "review" if row["review"] != "absent" or
            row["journal"] != "absent" or row["storage"] in unsafe else "no_marker"}


def main():
    if len(sys.argv) != 1:
        return 64
    signal.alarm(3)
    try:
        summary = project(sys.stdin.buffer.read(769))
    except (OSError, ValueError):
        return 65
    signal.alarm(0)
    sys.stdout.write(json.dumps(summary, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
