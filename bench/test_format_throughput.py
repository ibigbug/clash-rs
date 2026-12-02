import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from format_throughput import pair_results, render_results


def sample(core, **overrides):
    return dict(core=core, label="ss-plain", total_bytes=2**20, runs=3,
                upload_mbps=80.0, download_mbps=20.0) | overrides


class ThroughputReportTest(unittest.TestCase):
    def test_pairs_by_variant_not_input_order(self):
        cases = [
            sample("mihomo", label="ss-plain-netem"),
            sample("mihomo", upload_mbps=40.0, download_mbps=80.0),
            sample("clash-rs", upload_stdev_mbps=2.5),
            sample("clash-rs", label="ss-plain-netem"),
        ]
        report = render_results(pair_results(cases), "v1.2.3")
        self.assertIn("ClashRS vs Mihomo v1.2.3", report)
        self.assertIn("| `plain` | 1 MiB | 3 | 80.0 ±2.5 | 40.0 | 2.00× | 20.0 | 80.0 | 0.25× |", report)
        self.assertLess(report.index("| `plain`"), report.index("### Netem Tests"))
        self.assertIn("| `plain-netem` | 1 MiB | 3 | 80.0 | 80.0 | 1.00×", report)

    def test_unpaired_settings_and_zero_baseline(self):
        for difference in ({"runs": 2}, {"total_bytes": 2**21}, {"netem": "50ms 1%loss"}):
            with self.subTest(difference=difference):
                pairs = pair_results([sample("clash-rs"), sample("mihomo", **difference)])
                report = render_results(pairs)
                self.assertIn("| 80.0 | — | — |", report)
                self.assertIn("| — | 80.0 | — |", report)
        pairs = pair_results([sample("clash-rs"), sample("mihomo", upload_mbps=0)])
        self.assertIn("| 80.0 | 0.0 | — |", render_results(pairs))

    def test_legacy_single_core_and_duplicates(self):
        row = sample("clash-rs")
        del row["core"]
        report = render_results(pair_results([row]))
        self.assertNotIn("Mihomo", report)
        self.assertIn("| 83.9 | 21.0 |", report)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            pair_results([row, sample("clash-rs")])

    def test_incomplete_ci_run_writes_report_and_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.jsonl"
            output = Path(directory) / "summary.md"
            results.write_text(json.dumps(sample("mihomo")), encoding="utf-8")
            run = subprocess.run(
                [sys.executable, Path(__file__).with_name("format_throughput.py"),
                 results, "--compare-mihomo", "v1.2.3", "--output", output],
                capture_output=True,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("| — | 80.0 | — |", output.read_text(encoding="utf-8"))
