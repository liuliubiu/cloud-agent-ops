"""Unprivileged Linux metrics appended to the fixed status response."""

import os
from pathlib import Path
import re
import subprocess
import sys
import time


def cpu_sample():
    with open("/proc/stat", encoding="ascii") as stream:
        # Guest ticks are already counted in user/nice. Treat iowait as idle.
        ticks = list(map(int, stream.readline().split()[1:9]))
    return sum(ticks), ticks[3] + ticks[4]


def resources():
    total, idle = cpu_sample()
    time.sleep(1)
    end, idle_end = cpu_sample()
    if end <= total:
        raise ValueError("No sample")
    busy = 1 - (idle_end - idle) / (end - total)
    disk = os.statvfs("/")
    used = disk.f_blocks - disk.f_bfree
    fields = {"cpu_busy_pct": f"{100 * min(1, max(0, busy)):.1f}"}
    if used + disk.f_bavail:
        fields["root_used_pct"] = f"{100 * used / (used + disk.f_bavail):.1f}"
    with open("/proc/meminfo", encoding="ascii") as stream:
        swap = {key: int(value) // 1024 for key, value, *_ in map(str.split, stream)
                if key in ("SwapTotal:", "SwapFree:")}
    fields.update(swap_total_mib=swap["SwapTotal:"], swap_free_mib=swap["SwapFree:"])
    return fields


def interfaces():
    # Count administratively up interfaces, including tunnels with operstate unknown.
    flags = [int((p / "flags").read_text(encoding="ascii"), 16)
             for p in Path("/sys/class/net").iterdir() if p.name != "lo"]
    return {"interfaces_total": len(flags), "interfaces_up": sum(f & 1 for f in flags)}


def ports(proto):
    selected = set()
    for suffix in ("", "6"):
        path = Path("/proc/net") / (proto + suffix)
        if suffix and not path.exists():
            continue
        with path.open(encoding="ascii") as stream:
            next(stream)
            for line in stream:
                row = line.split()
                if row[3] == ("0A" if proto == "tcp" else "07"):
                    port = int(row[1].split(":")[1], 16)
                    if port:
                        selected.add(port)
    return {
        "tcp_listen_count" if proto == "tcp" else "udp_bound_count": len(selected),
        proto + "_ports": ",".join(map(str, sorted(selected)[:32])) or "none",
        proto + "_ports_truncated": int(len(selected) > 32),
    }


def systemctl(*args):
    return subprocess.run(
        ["/usr/bin/systemctl", "--system", "--no-pager", "--no-legend", "--plain", *args],
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=2,
    ).stdout.decode("ascii", "replace").splitlines()


def unit_state(name):
    rows = systemctl("show", "-p", "LoadState", "-p", "ActiveState", name)
    data = dict(line.split("=", 1) for line in rows if "=" in line)
    if data.get("LoadState") == "not-found":
        return "not_found"
    state = data.get("ActiveState")
    if state in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
        return state
    return "unknown"


def journal():
    with open("/run/cloud-health-metrics/counts", "rb") as stream:
        raw = stream.read(100)
    if not re.fullmatch(rb"[0-9]{12}(?: [0-9]{4}){3}\n", raw):
        return {}
    timestamp, errors, ssh, vpn = map(int, raw.split())
    age = int(time.time()) - timestamp
    if (not 0 <= age <= 300 or max(errors, ssh, vpn) > 1001
            or errors < min(1001, ssh + vpn)):
        return {}
    return dict(journal_errors_1h=errors, journal_ssh_errors_1h=ssh,
                journal_vpn_errors_1h=vpn, journal_age_seconds=age)


def collect():
    fields = resources()
    for probe, args in ((interfaces, ()), (ports, ("tcp",)), (ports, ("udp",)), (journal, ())):
        try:
            fields.update(probe(*args))
        except (OSError, ValueError, IndexError, StopIteration):
            pass  # Optional probes report unknown by omission.
    for state in ("running", "failed"):
        try:
            rows = systemctl("list-units", "--type=service", "--state=" + state)
            fields["services_" + state] = sum(bool(r.strip()) for r in rows)
        except (OSError, subprocess.SubprocessError):
            pass
    for key, unit in (("ssh", "ssh.service"), ("vpn", "tailscaled.service"),
                      ("docker", "docker.service")):
        try:
            fields[key + "_state"] = unit_state(unit)
        except (OSError, subprocess.SubprocessError):
            fields[key + "_state"] = "unknown"
    return fields


if __name__ == "__main__":
    if len(sys.argv) != 1 or os.getuid() == 0 or os.getuid() != os.geteuid():
        sys.exit(126)
    try:
        metrics = collect()
    except (KeyError, OSError, ValueError, IndexError):
        sys.exit(1)
    print("profile=health")
    for name, value in metrics.items():
        print(f"{name}={value}")
