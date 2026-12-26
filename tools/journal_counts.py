#!/usr/bin/python3 -ISB
"""Publish only priority 0–3 counts for the last hour. 1001 means at least 1001."""

import os
import re
import subprocess
import sys
import time


UNITS = (None, "ssh.service", "tailscaled.service")


def query(end, *, probe=False, unit=None):
    limit = 1 if probe else 1001
    command = [
        "/usr/bin/journalctl", "--system", "--quiet", "--no-pager",
        "-o", "cat", "--output-fields=PRIORITY", "-n", str(limit), "-r",
        f"--since=@{end - 3600}", f"--until=@{end}",
    ]
    if not probe:
        command.extend(["-p", "err"])
    if unit:
        command.append("_SYSTEMD_UNIT=" + unit)
    result = subprocess.run(
        command, stdin=subprocess.DEVNULL, capture_output=True,
        env={"LC_ALL": "C", "SYSTEMD_COLORS": "0"}, timeout=3, check=True,
    )
    data = result.stdout
    if result.stderr or len(data) > limit * 2:
        raise ValueError
    if probe:
        # --quiet can report success with no output when no journal is readable.
        if not re.fullmatch(rb"[0-7]\n", data):
            raise ValueError
    elif not re.fullmatch(rb"(?:[0-3]\n)*", data):
        raise ValueError
    return len(data) // 2


def main():
    if len(sys.argv) != 1:
        return 2
    try:
        end = int(time.time())
        if not 3600 <= end < 10**12:
            return 1
        query(end, probe=True)
        total, ssh, vpn = (query(end, unit=unit) for unit in UNITS)
        if total < min(1001, ssh + vpn):
            raise ValueError
        line = f"{end:012d} {total:04d} {ssh:04d} {vpn:04d}\n".encode("ascii")
        # systemd opens a dedicated regular file at offset zero. Prevent a
        # short write from combining a fresh timestamp with the old counts.
        os.ftruncate(1, 0)
        if os.write(1, line) != len(line):
            return 1
    except (OSError, subprocess.SubprocessError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
