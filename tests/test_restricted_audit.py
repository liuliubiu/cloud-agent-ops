import io
import struct
import subprocess
import unittest
from unittest.mock import Mock, patch

from tools import audit_sink as sink, audited_login as login


class EntryTests(unittest.TestCase):
    def setUp(self):
        for name, target in (("log", "record"), ("provider", "subprocess.run"),
                             ("disabled", "os.path.lexists"), ("output", "sys.stdout")):
            obj = patch("tools.audited_login." + target)
            setattr(self, name, obj.start())
            self.addCleanup(obj.stop)
        self.disabled.return_value = False
        self.output.buffer = io.BytesIO()
        self.provider.return_value.stdout = b"sample"

    def test_fixed_operations_only(self):
        for op in ("status", "health"):
            self.assertEqual(login.dispatch(["-c", op]), 0)
            args, kwargs = self.provider.call_args
            self.assertEqual(args[0], ["/usr/bin/python3", "-ISB", login.PROVIDER, "-c", op])
            self.assertEqual(kwargs["env"], {})
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(self.log.call_args.args[:2], (op, "ok"))
        self.assertEqual(self.output.buffer.getvalue(), b"samplesample")

    def test_no_raw_text_in_rejections(self):
        for args in ([], ["-c"], ["health"], ["-c", "status "], ["-c", "health", "extra"],
                     ["-c", "unknown"], ["-c", "status\n"], ["-c", "HEALTH"]):
            self.assertEqual(login.dispatch(args), 126)
            self.assertEqual(self.log.call_args.args[:2], ("other", "denied"))
        self.provider.assert_not_called()

    def test_revocation_blocks_both(self):
        self.disabled.return_value = True
        for op in ("status", "health"):
            self.assertEqual(login.dispatch(["-c", op]), 126)
            self.assertEqual(self.log.call_args.args[:2], (op, "denied"))
        self.provider.assert_not_called()

    def test_no_release_without_ack_or_on_query_error(self):
        self.log.return_value = False
        self.assertEqual(login.dispatch(["-c", "health"]), 1)
        self.provider.side_effect = subprocess.TimeoutExpired("fixed", 15)
        self.assertEqual(login.dispatch(["-c", "status"]), 1)
        self.assertEqual(self.log.call_args.args[:2], ("status", "error"))
        self.assertEqual(self.output.buffer.getvalue(), b"")


class AuditTests(unittest.TestCase):
    def test_fixed_schema(self):
        for raw in (b"status ok 0", b"health error 15000", b"other denied 3"):
            self.assertRegex(sink.event(raw, "test-node"), rb"\+00:00 target=test-node action=")
        for raw in (b"other ok 1", b"status ok 1234567", b"status ok 0\n", b"unknown error 3",
                    b"health ok 42 extra", b"status denied -3"):
            self.assertIsNone(sink.event(raw, "test-node"))
        self.assertIsNone(sink.event(b"status ok 0", "test\nnode"))

    @patch.object(sink.socket, "SO_PEERCRED", 17, create=True)
    @patch.object(sink.os, "fsync")
    @patch.object(sink.os, "write")
    def test_peer_uid_and_durable_receipt(self, write, sync):
        sock = Mock()
        sock.getsockopt.return_value = struct.pack("3i", 177, 101, 102)
        sink.handle(sock, 103, "test-node")
        sock.recv.assert_not_called()
        write.assert_not_called()
        sock.recv.side_effect = [b"health ", b"ok 14", b""]
        write.side_effect = lambda fd, buf: len(buf)
        sink.handle(sock, 101, "test-node")
        self.assertTrue(write.call_args.args[1].endswith(b"action=health result=ok ms=14\n"))
        sync.assert_called_once_with(1)
        sock.sendall.assert_called_once_with(b"1")
