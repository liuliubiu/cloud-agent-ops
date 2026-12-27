#!/usr/bin/python3 -ISB
"""Linux login shell template. Render the identity before installation."""

import os
import socket
import subprocess
import sys
import time


SOCKET = "/run/cloud-ops-audit.sock"
PROVIDER = "/usr/local/lib/cloud-health/readonly_provider.py"
DISABLED = "/etc/cloud-ops.disabled"


def operation(args):
    if args == ["-c", "status"]:
        return "status"
    if args == ["-c", "health"]:
        return "health"
    return None


def record(action, result, start):
    elapsed = min(999999, max(0, (time.monotonic_ns() - start) // 1000000))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
        endpoint.settimeout(3)
        endpoint.connect(SOCKET)
        endpoint.sendall(f"{action} {result} {elapsed}".encode("ascii"))
        endpoint.shutdown(socket.SHUT_WR)
        return endpoint.recv(1) == b"1"


def dispatch(args):
    start = time.monotonic_ns()
    action = operation(args)
    if action is None or os.path.lexists(DISABLED):
        record("other" if action is None else action, "denied", start)
        return 126

    try:
        query = subprocess.run(
            ["/usr/bin/python3", "-ISB", PROVIDER, "-c", action],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={}, timeout=15, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        record(action, "error", start)
        return 1
    if not record(action, "ok", start):
        return 1
    sys.stdout.buffer.write(query.stdout)
    return 0


def main():
    import pwd

    os.environ.clear()
    uid = os.getuid()
    if (not uid or uid != os.geteuid() or str(uid) != "@UID@"
            or pwd.getpwuid(uid).pw_name != "@ACCOUNT@"):
        return 126
    return dispatch(sys.argv[1:])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError):
        sys.exit(1)
