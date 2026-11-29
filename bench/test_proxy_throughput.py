import unittest

import yaml

from format_throughput import pair_results, render_results
from run_proxy_throughput import load_config, receiver_mbps, render_config
from throughput_fixtures import make_servers


class ProxyThroughputTest(unittest.TestCase):
    def test_full_config_binds_every_case_to_its_outbound(self):
        template = load_config()
        servers = make_servers("test-id", "test-password", "public")
        bindings = {f"$docker.{name}": f"192.0.2.{i}" for i, name in enumerate(servers, 2)}
        bindings.update({"$iperf3_target": "192.0.2.1:5201", "$uuid": "test-id",
                         "$password": "true", "$ssh_private_key": "first line\nsecond: line\n"})
        config = yaml.safe_load(yaml.safe_dump(render_config(template, bindings)))
        proxies = {proxy["name"]: proxy for proxy in config["proxies"]}
        listeners = config["listeners"]
        self.assertEqual(len(config["proxies"]), 33)
        self.assertEqual(len(proxies), 33)
        self.assertCountEqual(proxies, [listener["proxy"] for listener in listeners])
        self.assertEqual(len({listener["port"] for listener in listeners}), len(listeners))
        self.assertEqual(len({listener["name"] for listener in listeners}), len(listeners))
        for listener in listeners:
            self.assertEqual(listener["type"], "tunnel")
            self.assertEqual(listener["target"], bindings["$iperf3_target"])
        for proxy in template["proxies"]:
            name = proxy["name"]
            server = proxy["server"].removeprefix("$docker.")
            self.assertEqual(proxies[name]["server"], bindings["$docker." + server])
            self.assertIn(servers[server].egress or server, servers)
            self.assertEqual(servers[server].netem, name.endswith("-netem"))
        self.assertEqual(proxies["ssh-ed25519"]["private-key"], bindings["$ssh_private_key"])
        self.assertEqual(proxies["ss-shadow-tls-v3"]["plugin-opts"]["password"], "true")

    def test_filtered_case_keeps_yaml_ports_and_settings(self):
        full = load_config()
        one = load_config(["tuic-cubic"])
        self.assertEqual(one["listeners"], [entry for entry in full["listeners"]
                                            if entry["proxy"] == "tuic-cubic"])
        self.assertEqual(one["proxies"], [entry for entry in full["proxies"]
                                          if entry["name"] == "tuic-cubic"])
        self.assertEqual(one["proxies"][0]["congestion-controller"], "cubic")
        with self.assertRaisesRegex(ValueError, "unknown cases"):
            load_config(["tuic-typo"])
        with self.assertRaisesRegex(ValueError, "unknown benchmark placeholder"):
            render_config(one, {})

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
