import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from tools import host_health as health


class ResourceTests(unittest.TestCase):
    def test_cpu_delta_excludes_guest_and_counts_iowait_as_idle(self):
        streams = [
            io.StringIO("cpu 100 10 20 400 10 5 6 1 50 3\ncpu0 hidden\n"),
            io.StringIO("cpu 117 10 20 460 20 8 11 6 65 3\n"),
            io.StringIO("MemTotal: 1024 kB\nSwapTotal: 4096 kB\nSwapFree: 2047 kB\n"),
        ]
        disk = Mock(f_blocks=110, f_bfree=30, f_bavail=20)
        with patch.object(health, "open", create=True, side_effect=streams), \
                patch.object(health.time, "sleep") as sleep, \
                patch.object(health.os, "statvfs", create=True, return_value=disk):
            self.assertEqual(health.resources(), {
                "cpu_busy_pct": "30.0", "root_used_pct": "80.0",
                "swap_total_mib": 4, "swap_free_mib": 1,
            })
        sleep.assert_called_once_with(1)

    def test_invalid_sample_stops_collection(self):
        for end in (99, 100):
            with patch.object(health, "cpu_sample", side_effect=[(100, 10), (end, 10)]), \
                    patch.object(health.time, "sleep"), self.assertRaises(ValueError):
                health.resources()

    def test_interfaces_only_publish_counts(self):
        paths = [Path(name) for name in ("lo", "hidden0", "hidden1")]
        with patch.object(Path, "iterdir", return_value=paths), \
                patch.object(Path, "read_text", side_effect=["0x1001", "0x1000"]):
            self.assertEqual(health.interfaces(), {"interfaces_total": 2, "interfaces_up": 1})


class PortTests(unittest.TestCase):
    @staticmethod
    def socket_table(rows):
        return io.StringIO("header\n" + "".join(
            f"0: hidden:{port:04X} hidden:0000 {state} hidden\n" for port, state in rows))

    def test_tcp_unique_sorted_and_bounded_across_address_families(self):
        for count in (32, 33):
            ipv4 = self.socket_table([(i, "0A") for i in range(count - 1, 0, -1)]
                                     + [(0, "0A"), (34, "01")])
            ipv6 = self.socket_table([(1, "0A"), (count, "0A")])
            with patch.object(Path, "exists", return_value=True), \
                    patch.object(Path, "open", side_effect=[ipv4, ipv6]):
                self.assertEqual(health.ports("tcp"), {
                    "tcp_listen_count": count,
                    "tcp_ports": ",".join(map(str, range(1, 33))),
                    "tcp_ports_truncated": int(count > 32),
                })

    def test_udp_no_ipv6_and_no_connected_sockets(self):
        for rows, expected in (([], "none"), ([(65535, "07"), (1, "01")], "65535")):
            with patch.object(Path, "exists", return_value=False), \
                    patch.object(Path, "open", return_value=self.socket_table(rows)):
                self.assertEqual(health.ports("udp"), {
                    "udp_bound_count": int(bool(rows)), "udp_ports": expected,
                    "udp_ports_truncated": 0,
                })


class JournalTests(unittest.TestCase):
    def read_cache(self, raw):
        with patch.object(health, "open", create=True, return_value=io.BytesIO(raw)), \
                patch.object(health.time, "time", return_value=2000):
            return health.journal()

    def test_fresh_count_at_limits(self):
        self.assertEqual(self.read_cache(b"000000001700 1001 1001 0000\n"), {
            "journal_errors_1h": 1001, "journal_ssh_errors_1h": 1001,
            "journal_vpn_errors_1h": 0, "journal_age_seconds": 300,
        })

    def test_stale_future_or_malformed_counts_omitted(self):
        for raw in (b"000000001699 0001 0000 0000\n", b"000000002001 0001 0000 0000\n",
                    b"000000002000 1002 0000 0000\n", b"000000002000 0001 0001 0001\n",
                    b"2000 2 0\n", b"000000002000 0001 0000 0000\nhidden\n", b"hidden", b""):
            with self.subTest(raw=raw):
                self.assertEqual(self.read_cache(raw), {})


class ServiceTests(unittest.TestCase):
    def test_unit_states_are_allowlisted(self):
        for load, state, expected in [
            ("not-found", "inactive", "not_found"), ("loaded", "hidden", "unknown"),
            ("loaded", "active", "active"), ("loaded", "failed", "failed"),
        ]:
            rows = [f"LoadState={load}", f"ActiveState={state}", "Description=hidden"]
            with patch.object(health, "systemctl", return_value=rows):
                self.assertEqual(health.unit_state("fixture.service"), expected)

    def test_collect_redacts_unit_names_and_omits_unavailable_probes(self):
        replies = [
            Mock(stdout=b"hidden.service running\n\nother.service running\n"),
            Mock(stdout=b""),
            Mock(stdout=b"LoadState=loaded\nActiveState=active\n"),
            subprocess.TimeoutExpired("hidden", 2),
            subprocess.CalledProcessError(1, "hidden", stderr=b"hidden"),
        ]
        with patch.object(health, "resources", return_value={"cpu_busy_pct": "0.0"}), \
                patch.object(health, "interfaces", side_effect=OSError("hidden")), \
                patch.object(health, "ports", side_effect=ValueError("hidden")), \
                patch.object(health, "journal", side_effect=FileNotFoundError("hidden")), \
                patch.object(subprocess, "run", side_effect=replies) as run:
            self.assertEqual(health.collect(), {
                "cpu_busy_pct": "0.0", "services_running": 2, "services_failed": 0,
                "ssh_state": "active", "vpn_state": "unknown", "docker_state": "unknown",
            })
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], [
            "--state=running", "--state=failed", "ssh.service", "tailscaled.service", "docker.service",
        ])
        for invocation in run.call_args_list:
            self.assertEqual(invocation.args[0][0], "/usr/bin/systemctl")
            self.assertEqual(invocation.kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(invocation.kwargs["timeout"], 2)
