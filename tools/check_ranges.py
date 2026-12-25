"""Offline overlap check for one numeric IP address or prefix per input line."""

import sys
from ipaddress import ip_network
from typing import Iterable, TextIO


TAILSCALE_RANGES = {
    4: ip_network("100.64.0.0/10"),
    6: ip_network("fd7a:115c:a1e0::/48"),
}


def check(lines: Iterable[str], output: TextIO) -> int:
    checked = overlaps = invalid = defaults = 0
    for number, line in enumerate(lines, 1):
        value = line.partition("#")[0].strip()
        if not value:
            continue
        try:
            # An interface address such as 192.0.2.5/24 covers its entire subnet.
            network = ip_network(value, strict=False)
        except ValueError:
            invalid += 1
            print(f"line {number}: invalid IP or CIDR", file=output)
            continue
        if network.prefixlen == 0:
            defaults += 1
            print(f"line {number}: default route, review separately", file=output)
            continue
        checked += 1
        if network.overlaps(TAILSCALE_RANGES[network.version]):
            overlaps += 1
            print(f"line {number}: IPv{network.version} overlap", file=output)

    print(
        f"checked={checked} overlaps={overlaps} invalid={invalid} defaults={defaults}",
        file=output,
    )
    if invalid or not checked:
        return 2
    return 1 if overlaps else 0


if __name__ == "__main__":
    sys.exit(check(sys.stdin, sys.stdout))
