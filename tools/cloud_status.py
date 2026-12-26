"""One read-only status request through the managed Linux CONNECT proxy."""

import base64
import ipaddress
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Failure(Exception):
    """Only fixed, safe messages may be displayed."""


def validate(args, env):
    alias, host, key, user = (env.get("OPS_" + name, "")
                              for name in ("ALIAS", "HOST", "HOST_KEY", "USER"))
    if args != [alias] or not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,62}", alias, re.ASCII):
        raise Failure("Configuration: expected one authorized alias")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) or user == "root":
        raise Failure("Configuration: invalid restricted user")
    try:
        ip = ipaddress.IPv4Address(host)
        if str(ip) != host or ip not in ipaddress.IPv4Network("100.64.0.0/10"):
            raise ValueError
    except ValueError:
        raise Failure("Configuration: invalid private target") from None
    match = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]{68})", key)
    if not match or not base64.b64decode(match[1]).startswith(
            b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
        raise Failure("Configuration: invalid Ed25519 pin")
    return host, key, user


def connect(sock, host):
    target = (host + ":22").encode("ascii")
    sock.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
    response = bytearray()
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk or len(response) >= 32768:
            raise Failure("CONNECT: incomplete or oversized response")
        response.extend(chunk)
    head, _, banner = response.partition(b"\r\n\r\n")
    status = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?",
                          head.split(b"\r\n", 1)[0])
    if len(head) > 32768 or not status:
        raise Failure("CONNECT: invalid response")
    if status[1] != b"200":
        raise Failure("CONNECT rejected: HTTP " + status[1].decode("ascii"))
    return banner


def send_input(sock):
    try:
        while chunk := os.read(0, 65536):
            sock.sendall(chunk)
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def relay():
    # Separate local progress from stderr, which may include arbitrary server text.
    progress = Path(os.environ["CHECK_PROGRESS"])
    stage = "Proxy: connection failed"
    try:
        with socket.create_connection(("proxy", 8088), timeout=8) as sock:
            stage = "CONNECT: transport failed"
            banner = connect(sock, os.environ["CHECK_HOST"])
            progress.write_text("CONNECT 200", encoding="ascii")
            sock.settimeout(None)
            threading.Thread(target=send_input, args=(sock,), daemon=True).start()
            output = sys.stdout.buffer
            while True:
                output.write(banner)
                output.flush()
                banner = sock.recv(65536)
                if not banner:
                    break
    except Failure as exc:
        progress.write_text(str(exc), encoding="ascii")
    except OSError:
        if not progress.exists():
            progress.write_text(stage, encoding="ascii")


def ssh_command(pin, host, user):
    # No target, path or user input is interpolated into the shell command.
    proxy = ('"$CHECK_PYTHON" -I -B -S -c "import os,runpy; '
             "runpy.run_path(os.environ['CHECK_SCRIPT'])['relay']()\"")
    options = [
        "BatchMode=yes", "ConnectTimeout=15", "ConnectionAttempts=1",
        "IdentityAgent=none", "IdentityFile=none", "PubkeyAuthentication=no",
        "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
        "GSSAPIAuthentication=no", "HostbasedAuthentication=no",
        "ClearAllForwardings=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
        "HostKeyAlgorithms=ssh-ed25519", "GlobalKnownHostsFile=/dev/null",
        "UserKnownHostsFile=" + pin.as_posix(), "ProxyCommand=" + proxy,
    ]
    cmd = ["ssh", "-F", "none", "-T", "-a", "-x", "-n", "-p", "22"]
    for item in options:
        cmd.extend(["-o", item])
    return cmd + [user + "@" + host, "status"]


def read_result(proc):
    """Drain both pipes under one deadline and a shared 64 KiB budget."""
    deadline = time.monotonic() + 30
    budget = 65536
    out, err = bytearray(), bytearray()
    with selectors.DefaultSelector() as pipes:
        pipes.register(proc.stdout, selectors.EVENT_READ, out)
        pipes.register(proc.stderr, selectors.EVENT_READ, err)
        while pipes.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not (ready := pipes.select(remaining)):
                raise Failure("SSH: timeout")
            for key, _ in ready:
                chunk = os.read(key.fd, min(8192, budget + 1))
                if not chunk:
                    pipes.unregister(key.fd)
                    continue
                budget -= len(chunk)
                if budget < 0:
                    raise Failure("SSH: output limit exceeded")
                key.data.extend(chunk)
    proc.wait(timeout=max(0, deadline - time.monotonic()))
    return bytes(out), bytes(err)


def request(host, key, user):
    with tempfile.TemporaryDirectory(prefix=".status-", dir=".") as folder:
        work = Path(Path(folder).name)
        pin, progress = work / "known_hosts", work / "progress"
        pin.write_text(f"{host} {key}\n", encoding="ascii")
        env = {"PATH": os.defpath, "LC_ALL": "C", "SHELL": "/bin/sh",
               "CHECK_HOST": host, "CHECK_PROGRESS": str(progress),
               "CHECK_PYTHON": sys.executable,
               "CHECK_SCRIPT": str(Path(__file__).resolve())}
        with subprocess.Popen(ssh_command(pin, host, user), env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                out, err = read_result(proc)
            except BaseException:
                # The proxy helper shares SSH's process group and its stderr pipe.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                raise
        if not progress.exists():
            raise Failure("SSH: proxy helper unavailable")
        stage = progress.read_bytes()[:128].decode("ascii", "replace")
        if stage != "CONNECT 200":
            if stage in {"Proxy: connection failed", "CONNECT: transport failed",
                         "CONNECT: incomplete or oversized response", "CONNECT: invalid response"}:
                raise Failure(stage)
            if re.fullmatch(r"CONNECT rejected: HTTP [1-5][0-9]{2}", stage):
                raise Failure(stage)
            raise Failure("CONNECT: invalid progress")
        print("CONNECT 200")
        if proc.returncode:
            for marker, label in (
                (b"host key verification failed", "host key mismatch"),
                (b"remote host identification has changed", "host key mismatch"),
                (b"no matching host key type", "host key algorithm rejected"),
                (b"permission denied", "authentication denied"),
                (b"timed out", "timeout"),
                (b"connection closed", "connection closed"),
            ):
                if marker in err.lower():
                    raise Failure("SSH: " + label)
            raise Failure("SSH: status request failed")
        print("SSH 0")
        return out


REQUIRED = ("uptime_seconds", "memory_available_mib", "root_available_mib")
METRICS = REQUIRED + ("logical_cpus", "memory_total_mib", "root_total_mib", "load_1m_5m_15m")


def parse_status(raw, user):
    fields = {}
    for line in raw.decode("ascii", "replace").splitlines():
        name, _, value = line.partition("=")
        if name not in METRICS and name != "account":
            continue
        if name in fields:
            raise Failure("Status: duplicate field")
        fields[name] = value
    if fields.pop("account", None) != user or not all(k in fields for k in REQUIRED):
        raise Failure("Status: unexpected account or missing fields")
    for name, value in fields.items():
        number = r"[0-9]{1,12}(?:\.[0-9]{1,6})?"
        pattern = number + r"(?:[, ]" + number + r"){2}" if name == "load_1m_5m_15m" else r"[0-9]{1,20}"
        if not re.fullmatch(pattern, value):
            raise Failure("Status: invalid metric")
    return fields


def main(args):
    try:
        host, key, user = validate(args, os.environ)
        if sys.platform != "linux":
            raise Failure("Environment: Linux required")
        metrics = parse_status(request(host, key, user), user)
        for name in METRICS:
            if name in metrics:
                print(f"{name}={metrics[name]}")
        return 0
    except Failure as exc:
        error = str(exc)
    except subprocess.TimeoutExpired:
        error = "SSH: timeout"
    except OSError:
        error = "Environment: check OpenSSH and workspace access"
    print(error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
