"""One local, authenticated request per systemd socket activation."""

import datetime
import os
import re
import socket
import struct
import sys


def event(raw, target):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", target):
        return None
    match = re.fullmatch(
        rb"((?:status|health) (?:ok|error|denied)|other denied) ([0-9]{1,6})", raw
    )
    if not match:
        return None
    action, result = match[1].decode("ascii").split()
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
    return (f"{timestamp} target={target} action={action} result={result} "
            f"ms={int(match[2])}\n").encode("ascii")


def handle(conn, uid, target):
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if uid <= 0 or struct.unpack("3i", cred)[1] != uid:
        return
    conn.settimeout(2)
    data = bytearray()
    while len(data) < 64:
        chunk = conn.recv(64 - len(data))
        if not chunk:
            break
        data.extend(chunk)
    line = event(bytes(data), target)
    if line and os.write(1, line) == len(line):
        os.fsync(1)
        conn.sendall(b"1")


if __name__ == "__main__":
    with socket.socket(fileno=0) as client:
        handle(client, int(sys.argv[1]), sys.argv[2])
