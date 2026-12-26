import base64
import contextlib
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from tools import cloud_status as client


KEY = "ssh-ed25519 " + base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
).decode("ascii")
ENV = dict(OPS_ALIAS="fixture-1", OPS_HOST="100.64.0.7", OPS_HOST_KEY=KEY, OPS_USER="fixture_user")
STATUS = (b"account=fixture_user\nuptime_seconds=471\nmemory_available_mib=32\n"
          b"root_available_mib=100\nload_1m_5m_15m=0.1,0.2,0.3\nother=hidden\n")


class ConfigTests(unittest.TestCase):
    def test_private_target_and_pin(self):
        for host in ("100.64.0.0", "100.127.255.255"):
            self.assertEqual(client.validate(["fixture-1"], dict(ENV, OPS_HOST=host)),
                             (host, KEY, "fixture_user"))

    def test_reject_before_launch(self):
        for args in ([], ["Fixture-1"], ["fixture-1", "extra"], ["--help"]):
            with self.assertRaises(client.Failure):
                client.validate(args, ENV)
        invalid = {
            "OPS_HOST": ["100.63.255.255", "100.128.0.0", "localhost", "::1",
                         "100.64.0.7:22", "100.64.0.7\n", "100.64.0.7/32"],
            "OPS_USER": ["root", "-option", "name@other", "name\n", "a;bad"],
            "OPS_ALIAS": ["-option", "a b", "../x"],
            "OPS_HOST_KEY": [KEY + "\n", KEY + " comment", KEY[:-1],
                             "ssh-ed25519 " + "A" * 68, KEY.replace("ed25519", "rsa")],
        }
        for field, values in invalid.items():
            for value in values + [""]:
                env = dict(ENV, **{field: value})
                with self.subTest(field=field), self.assertRaises(client.Failure):
                    client.validate([env["OPS_ALIAS"]], env)


class ProxyTests(unittest.TestCase):
    def test_chunked_header_preserves_ssh_banner(self):
        sock = Mock()
        sock.recv.side_effect = [b"HTTP/1.1 20", b"0 OK\r\nX: y\r\n\r", b"\nSSH-2.0-test\r\n"]
        self.assertEqual(client.connect(sock, ENV["OPS_HOST"]), b"SSH-2.0-test\r\n")
        sock.sendall.assert_called_once_with(
            b"CONNECT 100.64.0.7:22 HTTP/1.1\r\nHost: 100.64.0.7:22\r\n\r\n")

    def test_reject_incomplete_oversized_and_untrusted_responses(self):
        for header in (b"", b"HTTP/1.1 200", b"HTTP/1.1 200 OK\r\n" + b"x" * 32768 + b"\r\n\r\n",
                       b"HTTP/2 200\r\n\r\n", b"HTTP/1.1 2000\r\n\r\n",
                       b"HTTP/1.0 403 hidden\r\n\r\n", b"HTTP/1.1 503 hidden\r\n\r\n"):
            sock = Mock()
            sock.recv.side_effect = [header, b""]
            with self.assertRaises(client.Failure) as caught:
                client.connect(sock, ENV["OPS_HOST"])
            self.assertNotIn("hidden", str(caught.exception))

    def test_managed_proxy_only(self):
        with patch.dict(os.environ, {"CHECK_PROGRESS": "synthetic", "CHECK_HOST": ENV["OPS_HOST"]},
                        clear=True), patch.object(Path, "write_text") as write, \
                patch.object(client.socket, "create_connection") as open_socket:
            sock = open_socket.return_value.__enter__.return_value
            sock.recv.return_value = b"HTTP/1.1 403 forbidden\r\n\r\n"
            client.relay()
            open_socket.assert_called_once_with(("proxy", 8088), timeout=8)
            write.assert_called_once_with("CONNECT rejected: HTTP 403", encoding="ascii")


class RequestTests(unittest.TestCase):
    def run_mock(self, code=0, out=STATUS, err=b"", stage="CONNECT 200", timeout=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        proc = Mock(pid=12345, returncode=code)
        streams = {10: io.BytesIO(out), 11: io.BytesIO(err)}
        proc.stdout, proc.stderr = streams
        active = {}
        pipes = Mock()
        pipes.register.side_effect = lambda fd, _, data: active.update({fd: Mock(fd=fd, data=data)})
        pipes.unregister.side_effect = active.pop
        pipes.get_map.return_value = active
        pipes.select.side_effect = lambda _: [] if timeout else [(k, 1) for k in active.values()]

        def launch(cmd, **kwargs):
            self.assertEqual(cmd[:4], ["ssh", "-F", "none", "-T"])
            self.assertEqual(cmd[-2:], ["fixture_user@100.64.0.7", "status"])
            self.assertEqual(cmd[cmd.index("-p") + 1], "22")
            for option in ("StrictHostKeyChecking=yes", "HostKeyAlgorithms=ssh-ed25519",
                           "IdentityAgent=none", "IdentityFile=none", "PubkeyAuthentication=no",
                           "ClearAllForwardings=yes", "UpdateHostKeys=no", "BatchMode=yes",
                           "GlobalKnownHostsFile=/dev/null", "PasswordAuthentication=no"):
                self.assertIn(option, cmd)
            self.assertTrue(kwargs["start_new_session"])
            env = kwargs["env"]
            proxy = next(item for item in cmd if item.startswith("ProxyCommand="))
            self.assertIn('"$CHECK_PYTHON" -I -B -S', proxy)
            self.assertNotIn(ENV["OPS_HOST"], proxy)
            self.assertNotIn("OPS_HOST_KEY", env)
            progress = Path(env["CHECK_PROGRESS"])
            self.work = progress.parent
            pin = self.work / "known_hosts"
            self.assertIn("UserKnownHostsFile=" + pin.as_posix(), cmd)
            self.assertEqual(pin.read_text(encoding="ascii"), "100.64.0.7 " + KEY + "\n")
            if stage:
                progress.write_text(stage, encoding="ascii")
            return contextlib.nullcontext(proc)

        with patch.dict(os.environ, ENV, clear=True), patch.object(client.sys, "platform", "linux"), \
                patch.object(subprocess, "Popen", side_effect=launch), \
                patch.object(client.selectors, "DefaultSelector", return_value=contextlib.nullcontext(pipes)), \
                patch.object(os, "read", side_effect=lambda fd, n: streams[fd].read(n)), \
                patch.object(os, "killpg", create=True) as kill, \
                patch.object(client.signal, "SIGKILL", 9, create=True), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = client.main(["fixture-1"])
        self.assertFalse(self.work.exists())
        if timeout or len(out) + len(err) > 65536:
            kill.assert_called_once_with(proc.pid, 9)
            proc.wait.assert_called_once_with()
        else:
            kill.assert_not_called()
        for private in [*ENV.values(), "hidden", "account="]:
            self.assertNotIn(private, stdout.getvalue() + stderr.getvalue())
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_combined_output_limit(self):
        exact = b"x" * (65536 - len(STATUS))
        self.assertEqual(self.run_mock(err=exact)[0], 0)
        for opts in (dict(err=exact + b"x"), dict(out=b"x" * 65537)):
            rc, out, err = self.run_mock(**opts)
            self.assertEqual((rc, out), (1, ""))
            self.assertIn("output limit exceeded", err)

    def test_success(self):
        rc, out, err = self.run_mock()
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(out, "CONNECT 200\nSSH 0\nuptime_seconds=471\nmemory_available_mib=32\n"
                              "root_available_mib=100\nload_1m_5m_15m=0.1,0.2,0.3\n")

    def test_failure_layers_and_timeout(self):
        for options, expected in [
            (dict(stage="CONNECT rejected: HTTP 403"), "HTTP 403"),
            (dict(stage="CONNECT rejected: HTTP 403 hidden"), "invalid progress"),
            (dict(stage=None, err=b"CONNECT 200"), "proxy helper"),
            (dict(err=b"Host key verification failed. hidden"), "host key mismatch"),
            (dict(err=b"fixture_user@100.64.0.7: Permission denied."), "authentication denied"),
            (dict(timeout=True), "timeout"),
        ]:
            rc, out, err = self.run_mock(code=255, **options)
            self.assertNotEqual(rc, 0)
            self.assertNotIn("uptime_seconds", out)
            self.assertIn(expected, err)

    def test_invalid_status_never_prints_partial_metrics(self):
        for raw in (STATUS.replace(b"fixture_user", b"other"), STATUS.replace(b"471", b"-1"),
                    STATUS.replace(b"32", b"hidden"), STATUS.replace(b"0.1", b"hidden"),
                    STATUS.replace(b"root_available_mib", b"unexpected"),
                    STATUS + b"uptime_seconds=1\n", STATUS + b"account=other\n"):
            rc, out, err = self.run_mock(out=raw)
            self.assertNotEqual(rc, 0)
            self.assertNotIn("uptime_seconds", out)
            self.assertIn("Status:", err)
