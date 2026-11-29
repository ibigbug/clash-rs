import unittest

from format_throughput import pair_results, render_results
from run_proxy_throughput import core_config, receiver_mbps
from throughput_fixtures import make_suite


class ProxyThroughputTest(unittest.TestCase):
    def test_full_config_binds_every_case_to_its_outbound(self):
        servers, cases = make_suite("test-id", "test-password", "test-key", "public")
        addresses = {name: f"192.0.2.{i}" for i, name in enumerate(servers, 2)}
        config = core_config(cases, addresses, "192.0.2.1:5201")
        names = [p["name"] for p in config["proxies"]]
        self.assertEqual(len(names), 33)
        self.assertEqual(len(set(names)), len(names))
        self.assertEqual(names, [c.label for c in cases])
        self.assertEqual(names, [listener["proxy"] for listener in config["listeners"]])
        self.assertEqual(len({i["port"] for i in config["listeners"]}), len(names))
        for listener, proxy, case in zip(config["listeners"], config["proxies"], cases):
            self.assertEqual(listener["type"], "tunnel")
            self.assertEqual(listener["target"], "192.0.2.1:5201")
            self.assertEqual(proxy["server"], addresses[case.server])
            self.assertIn(case.egress, addresses)
            self.assertEqual(servers[case.server].netem, case.label.endswith("-netem"))

    def test_receiver_rate_requires_expected_egress(self):
        server = {"start": {"connected": [{"remote_host": "192.0.2.3"}]},
                  "end": {"sum_received": {"bits_per_second": 12_500_000, "bytes": 4}}}
        client = {"end": {"sum_received": {"bits_per_second": 25_000_000, "bytes": 8}}}
        self.assertEqual(receiver_mbps(client, server, "192.0.2.3", False), 12.5)
        self.assertEqual(receiver_mbps(client, server, "192.0.2.3", True), 25)
        eof = {"error": "the client has unexpectedly closed the connection"}
        self.assertEqual(receiver_mbps(client, server | eof, "192.0.2.3", False), 12.5)
        with self.assertRaisesRegex(ValueError, "closed"):
            receiver_mbps(client | eof, server, "192.0.2.3", False)
        with self.assertRaisesRegex(ValueError, "expected"):
            receiver_mbps(client, server, "192.0.2.2", False)
        with self.assertRaisesRegex(ValueError, "control socket"):
            receiver_mbps({"error": "control socket closed"}, server, "192.0.2.3", True)

    def test_only_matching_iperf_workloads_are_paired(self):
        row = {"core": "clash-rs", "label": "ss-plain", "runs": 3, "duration_seconds": 5,
               "upload_mbps": 10, "download_mbps": 20}
        peer = dict(row, core="mihomo")
        self.assertIn("5 s | 3 | 10.0 | 10.0 | 1.00×", render_results(pair_results([row, peer])))
        self.assertEqual(len(pair_results([row, dict(peer, duration_seconds=10)])), 2)
        del peer["duration_seconds"]
        self.assertEqual(len(pair_results([row, dict(peer, total_bytes=5)])), 2)
