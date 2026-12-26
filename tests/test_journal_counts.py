import os
import subprocess
import unittest
from unittest.mock import patch

from tools import journal_counts as counts


def result(data=b"", stderr=b""):
    return subprocess.CompletedProcess([], 0, data, stderr)


class JournalCountsTests(unittest.TestCase):
    def setUp(self):
        self.truncate = self.start(patch.object(os, "ftruncate"))
        self.start(patch.object(counts.sys, "argv", ["journal_counts.py"]))
        self.start(patch.object(counts.time, "time", return_value=10000.9))
        self.run_command = self.start(patch.object(subprocess, "run"))
        self.write = self.start(patch.object(os, "write", return_value=28))

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_fixed_queries_and_counts(self):
        steps = []
        self.truncate.side_effect = lambda *args: steps.append("truncate")
        self.write.side_effect = lambda fd, line: steps.append("write") or len(line)
        self.run_command.side_effect = [
            result(b"6\n"), result(b"0\n1\n2\n3\n"), result(b"3\n"), result()]
        self.assertEqual(counts.main(), 0)
        self.truncate.assert_called_once_with(1, 0)
        self.assertEqual(steps, ["truncate", "write"])
        self.write.assert_called_once_with(1, b"000000010000 0004 0001 0000\n")
        calls = self.run_command.call_args_list
        self.assertEqual(len(calls), 4)
        for i, call in enumerate(calls):
            expected = [
                "/usr/bin/journalctl", "--system", "--quiet", "--no-pager",
                "-o", "cat", "--output-fields=PRIORITY",
                "-n", "1001" if i else "1", "-r", "--since=@6400", "--until=@10000"]
            if i:
                expected.extend(["-p", "err"])
            if i >= 2:
                expected.append("_SYSTEMD_UNIT=" + ("ssh" if i == 2 else "tailscaled") + ".service")
            self.assertEqual(call.args[0], expected)
            self.assertTrue(call.kwargs["check"])
            self.assertEqual(call.kwargs["timeout"], 3)
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)

    def test_empty_error_set_with_readable_journal(self):
        self.run_command.side_effect = [result(b"7\n")] + [result()] * 3
        self.assertEqual(counts.main(), 0)
        self.write.assert_called_once_with(1, b"000000010000 0000 0000 0000\n")

    def test_saturated_counts(self):
        self.run_command.side_effect = [result(b"3\n")] + [result(b"3\n" * 1001)] * 3
        self.assertEqual(counts.main(), 0)
        self.write.assert_called_once_with(1, b"000000010000 1001 1001 1001\n")

    def test_preserve_previous_on_failure(self):
        for bad in [result(b"8\n"), result(b"4\n"), result(b"2"), result(b"unexpected\n"),
                    result(b"3\n" * 1002), result(stderr=b"warning"),
                    subprocess.TimeoutExpired([], 3), subprocess.CalledProcessError(1, []),
                    PermissionError()]:
            with self.subTest(bad=type(bad)):
                self.run_command.side_effect = [result(b"5\n"), bad, result(), result()]
                self.assertEqual(counts.main(), 1)
                self.truncate.assert_not_called()
                self.write.assert_not_called()

    def test_missing_journal_or_inconsistent_totals(self):
        for replies in [[result()], [result(b"6\n"), result(), result(), result(b"2\n")]]:
            self.run_command.side_effect = replies
            self.assertEqual(counts.main(), 1)
            self.write.assert_not_called()

    def test_write_failure_or_short_write(self):
        for outcome in (OSError(), 27):
            self.write.reset_mock()
            self.write.side_effect = [outcome]
            self.run_command.side_effect = [result(b"5\n")] + [result()] * 3
            self.assertEqual(counts.main(), 1)
            self.write.assert_called_once_with(1, b"000000010000 0000 0000 0000\n")

    def test_timestamp_overflow(self):
        with patch.object(counts.time, "time", return_value=10**12):
            self.assertEqual(counts.main(), 1)
        self.write.assert_not_called()

    def test_no_arguments(self):
        with patch.object(counts.sys, "argv", ["journal_counts.py", "--help"]):
            self.assertEqual(counts.main(), 2)
        self.run_command.assert_not_called()
        self.write.assert_not_called()
