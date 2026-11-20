import json
import unittest
from unittest.mock import Mock, patch

from scripts import audit_mihomo


PROXIES = {
    "GLOBAL": {"type": "Selector", "all": ["DIRECT", "Example selector"], "now": "Example selector"},
    "Example selector": {"type": "Selector", "all": ["Example Japan node"], "now": "Example Japan node"},
    "Example Japan node": {"type": "Shadowsocks"},
    "DIRECT": {"type": "Direct"},
}


class MihomoAuditTests(unittest.TestCase):
    def test_global_can_be_enabled_and_still_select_direct(self):
        proxies = {**PROXIES, "GLOBAL": {**PROXIES["GLOBAL"], "now": "DIRECT"}}
        result = audit_mihomo.global_selection(proxies, "Example Japan node", False)
        self.assertEqual(result["exit_kind"], "direct")
        self.assertFalse(result["expected_exit_matches"])
        self.assertTrue(result["direct_option_in_chain"])

    def test_nested_selection_is_redacted_and_reports_dynamic_groups(self):
        proxies = {**PROXIES, "Example selector": {**PROXIES["Example selector"], "type": "Fallback"}}
        result = audit_mihomo.global_selection(proxies, "Example Japan node", False)
        self.assertTrue(result["expected_exit_matches"])
        self.assertTrue(result["dynamic_group_in_chain"])
        self.assertNotIn("Example Japan node", json.dumps(result))
        detail = audit_mihomo.global_selection(proxies, "Example Japan node", True)
        self.assertEqual(detail["chain"], ["GLOBAL", "Example selector", "Example Japan node"])

    def test_missing_or_cyclic_group_is_not_proof_of_proxy(self):
        proxies = {**PROXIES, "Example selector": {"type": "Selector", "all": ["GLOBAL"], "now": "GLOBAL"}}
        result = audit_mihomo.global_selection(proxies, "Example Japan node", False)
        self.assertEqual(result["resolution"], "cycle")
        self.assertIsNone(result["expected_exit_matches"])
        result = audit_mihomo.global_selection({"GLOBAL": {"type": "Selector", "all": []}}, None, False)
        self.assertEqual(result["resolution"], "no_confirmed_selection")

    def test_report_preserves_real_direct_evidence_without_raw_values(self):
        rows = [
            {"id": "first", "chains": ["DIRECT"], "metadata": {"destinationIP": "8.8.8.8"}},
            {"id": "second", "chains": ["DIRECT"], "metadata": {"destinationIP": "192.0.2.4"}},
            {"id": "third", "chains": ["DIRECT"], "metadata": {"destinationIP": "198.18.0.5"}},
            {"id": "fourth", "chains": ["Example Japan node", "GLOBAL"], "metadata": {
                "host": "aicode.googleapis.com", "processPath": "/example/private/agy",
            }},
            {"id": "fifth", "chains": ["DIRECT"], "metadata": {"host": "gemini.google.com"}},
        ]
        responses = {"/configs": {"mode": "global", "tun": {"enable": True}},
                     "/proxies": {"proxies": PROXIES}, "/connections": {"connections": rows}}
        result = audit_mihomo.run(responses.__getitem__, 0, "Example Japan node", False)
        self.assertEqual(result["observed_direct_destination_counts"], {"global": 1, "non_global": 1, "unknown": 2})
        self.assertTrue(result["tun_enabled_at_start"])
        self.assertEqual(result["observed_target_connections"][0], {
            "host": "aicode.googleapis.com", "client": "agy", "exit_kind": "proxy",
            "expected_node_observed": True, "count": 1,
        })
        for value in ("8.8.8.8", "/example/private/agy", "Example Japan node", '"first"'):
            self.assertNotIn(value, json.dumps(result))

    def test_fake_addresses_remain_unknown_unless_real_address_is_available(self):
        original = {"destinationIP": "fd00::42", "dnsMode": "fake-ip"}
        self.assertEqual(audit_mihomo.destination_kind(original), "unknown")
        self.assertEqual(audit_mihomo.destination_kind({**original, "remoteDestination": "8.8.8.8"}), "global")

    def test_known_adapter_type_takes_priority_over_its_display_name(self):
        self.assertEqual(audit_mihomo.adapter_kind("direct", {"type": "Shadowsocks"}), "proxy")
        self.assertEqual(audit_mihomo.adapter_kind("reject", {"type": "Selector", "all": []}), "unknown")
        self.assertEqual(audit_mihomo.adapter_kind("DIRECT", {}), "direct")

    def test_public_direct_counts_distinguish_pre_switch_sessions(self):
        rows = [
            {"id": str(i), "chains": ["DIRECT"], "metadata": {"destinationIP": "8.8.8.8"}, "start": stamp}
            for i, stamp in enumerate(("2026-01-15T08:59:59.763113739+09:00",
                                       "2026-01-15T00:00:00Z", None))
        ]
        responses = {"/configs": {"mode": "global", "tun": {"enable": True}},
                     "/proxies": {"proxies": PROXIES}, "/connections": {"connections": rows}}
        boundary = audit_mihomo.parse_timestamp("2026-01-15T09:00:00+09:00")
        report = audit_mihomo.run(responses.__getitem__, 0, None, False, boundary)
        self.assertEqual(report["public_direct_by_start"],
                         {"before_change": 1, "at_or_after_change": 1, "unknown": 1})
        self.assertNotIn("2026-01-15", json.dumps(report))

    def test_connection_samples_deduplicate_and_report_missing_ids(self):
        get = Mock(side_effect=[
            {"connections": [{"id": "alpha"}]},
            {"connections": [{"id": "alpha", "chains": ["DIRECT"]}, {"chains": []}]},
        ])
        with patch.object(audit_mihomo.time, "monotonic", side_effect=[0, 0.2, 1]), \
                patch.object(audit_mihomo.time, "sleep"):
            rows, samples, unidentified = audit_mihomo.sample_connections(get, 1)
        self.assertEqual(rows, [{"id": "alpha", "chains": ["DIRECT"]}])
        self.assertEqual((samples, unidentified), (2, 1))

    def test_controller_uses_only_get_and_rejects_redirects(self):
        response = Mock(status=302)
        with patch.object(audit_mihomo.http.client, "HTTPConnection") as http:
            connection = http.return_value
            connection.getresponse.return_value = response
            with self.assertRaisesRegex(audit_mihomo.AuditError, "HTTP 302"):
                audit_mihomo.get_json("/configs", 9090, None, "synthetic-controller-value")
        http.assert_called_once_with("127.0.0.1", 9090, timeout=3)
        connection.request.assert_called_once_with(
            "GET", "/configs", headers={"Authorization": "Bearer synthetic-controller-value"}
        )
        response.read.assert_not_called()
        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
