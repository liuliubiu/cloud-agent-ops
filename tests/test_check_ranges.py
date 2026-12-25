import unittest
from io import StringIO

from tools.check_ranges import check


class RangeCheckTests(unittest.TestCase):
    def run_check(self, data):
        output = StringIO()
        code = check(StringIO(data), output)
        return code, output.getvalue()

    def test_ipv4_edges(self):
        for address in ["100.64.0.0", "100.127.255.255", "100.64.0.0/10"]:
            with self.subTest(address=address):
                self.assertEqual(self.run_check(address)[0], 1)
        self.assertEqual(self.run_check("100.63.255.255\n100.128.0.0")[0], 0)

    def test_ipv6_edges(self):
        for address in ["fd7a:115c:a1e0::", "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff"]:
            with self.subTest(address=address):
                self.assertEqual(self.run_check(address)[0], 1)
        self.assertEqual(self.run_check("fd7a:115c:a1df::/48\nfd7a:115c:a1e1::")[0], 0)

    def test_covering_prefixes_and_interface_addresses(self):
        code, report = self.run_check("100.0.0.0/8\nfd00::/8\n100.65.1.2/24")
        self.assertEqual(code, 1)
        self.assertIn("overlaps=3", report)

    def test_defaults_require_manual_review(self):
        self.assertEqual(self.run_check("0.0.0.0/0\n::/0")[0], 2)
        code, report = self.run_check("::/0\n192.0.2.1")
        self.assertEqual(code, 0)
        self.assertIn("defaults=1", report)

    def test_missing_or_bad_input(self):
        for data in ["", "  \n# comment", "192.0.2.1/33", "example.invalid", "ip route"]:
            with self.subTest(data=data):
                self.assertEqual(self.run_check(data)[0], 2)

    def test_location_without_echoing_input(self):
        code, report = self.run_check("\n# note\n100.64.1.1 # private\nbad-value")
        self.assertEqual(code, 2)
        self.assertIn("line 3: IPv4 overlap", report)
        self.assertIn("line 4: invalid", report)
        for text in ["100.64.1.1", "private", "bad-value"]:
            self.assertNotIn(text, report)


if __name__ == "__main__":
    unittest.main()
