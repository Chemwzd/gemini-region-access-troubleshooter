import subprocess
import unittest
from unittest.mock import patch

from scripts import probe_network


class ProbeTests(unittest.TestCase):
    def run_probe(self, code, output, port=None):
        result = subprocess.CompletedProcess([], code, output, "synthetic stderr")
        with patch.object(probe_network.subprocess, "run", return_value=result) as command:
            report = probe_network.probe("curl", "aicode.googleapis.com", 5, port, "auto")
        return report, command.call_args.args[0]

    def test_unauthenticated_403_proves_https_reachability_only(self):
        report, command = self.run_probe(0, "403 000 0.001 0.002 0.020 0.025")
        self.assertEqual(report["result"], "https_reply")
        self.assertEqual(report["http_status"], 403)
        self.assertEqual(report["timings_ms"]["tls"], 20)
        self.assertEqual(command[:2], ["curl", "-q"])
        self.assertIn("--head", command)
        self.assertIn("--noproxy", command)
        self.assertNotIn("--insecure", command)
        self.assertNotIn("--location", command)

    def test_connect_rejection_is_not_origin_response(self):
        report, command = self.run_probe(56, "000 407 0.000 0.001 0.000 0.005", 7890)
        self.assertEqual(report["result"], "proxy_rejected")
        self.assertEqual(report["proxy_connect_status"], 407)
        self.assertIsNone(report["http_status"])
        self.assertIn("http://127.0.0.1:7890", command)

    def test_timeout_has_no_region_result_or_raw_error(self):
        report, _ = self.run_probe(28, "000 000 0.001 0.002 0.000 5.000")
        self.assertEqual(report["result"], "timeout")
        self.assertIsNone(report["http_status"])
        self.assertNotIn("synthetic stderr", str(report))

    def test_subprocess_timeout_is_sanitized(self):
        hanging = subprocess.TimeoutExpired("curl", 10, stderr="synthetic stderr")
        with patch.object(probe_network.subprocess, "run", side_effect=hanging) as command:
            report = probe_network.probe("curl", "aicode.googleapis.com", 5, None, "auto")
        self.assertEqual(report["result"], "timeout")
        self.assertEqual(command.call_args.kwargs["timeout"], 10)
        self.assertNotIn("synthetic stderr", str(report))


if __name__ == "__main__":
    unittest.main()
