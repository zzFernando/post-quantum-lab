import csv
from pathlib import Path
import subprocess
import tempfile
import unittest

from pqlab.analyze import analyze, median_interval, summarize
from pqlab.benchmark import GROUPS, paired_orders, run_experiment


class ExperimentTest(unittest.TestCase):
    def test_both_groups_and_analysis(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "experiment"
            config = {"runs": 2, "warmup": 1, "samples": 5, "seed": 1}
            metadata = run_experiment(config, out, Path(".build/tls"))
            self.assertEqual(len(metadata["batches"]), 4)
            for batch in metadata["batches"]:
                self.assertEqual(batch["successful"], 5)
                self.assertEqual(batch["failed"], 0)
                self.assertEqual(batch["warmup_failed"], 0)
                self.assertGreater(batch["handshakes_per_second"], 0)
            with (out / "raw.csv").open(newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 20)
            self.assertEqual({row["group"] for row in rows}, set(GROUPS))
            for row in rows:
                self.assertEqual(row["negotiated_group"].casefold(), row["group"].casefold())
                self.assertEqual(row["resumed"], "0")
                self.assertGreater(float(row["handshake_ms"]), 0)
                self.assertGreaterEqual(float(row["connection_ms"]), float(row["handshake_ms"]))
            _, stats = summarize(out)
            for row in stats:
                self.assertLessEqual(row["handshake_p50_ms"], row["handshake_p95_ms"])
                self.assertLessEqual(row["handshake_p95_ms"], row["handshake_p99_ms"])
            analyze(out)
            self.assertTrue((out / "summary.csv").is_file())
            with (out / "paired_effects.csv").open(newline="") as stream:
                effects = list(csv.DictReader(stream))
            self.assertEqual(len(effects), 6)
            self.assertTrue(all(row["units"] == "1" and not row["ci_lower"] for row in effects))
            for figure in ("latency_distribution", "latency_ecdf", "relative_overhead", "throughput"):
                for extension in ("svg", "png"):
                    self.assertGreater((out / "figures" / f"{figure}.{extension}").stat().st_size, 0)

            rows[0]["resumed"] = "1"
            with (out / "raw.csv").open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ValueError, "Unverified successful sample"):
                summarize(out)

    def test_order_balance_and_exact_interval(self):
        orders = list(paired_orders(25, 203))
        self.assertEqual(orders, list(paired_orders(25, 203)))
        self.assertEqual(len(orders), 25)
        for i in range(0, 24, 2):
            self.assertEqual(orders[i], orders[i + 1][::-1])
        self.assertEqual(median_interval(range(5)), (None, None, None))
        self.assertEqual(median_interval(range(6)), (0, 5, 0.96875))
        self.assertEqual(median_interval(range(12)), (2, 9, 1 - 158 / 4096))

    def test_nonoverlapping_groups_and_wrong_hostname_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            cert, key = Path(temp) / "cert.pem", Path(temp) / "key.pem"

            def issue(host):
                subprocess.run([
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-sha256", "-noenc", "-days", "2",
                    "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                    "-keyout", key, "-out", cert,
                ], check=True, capture_output=True)

            issue("localhost")
            output = subprocess.check_output([
                ".build/tls", "X25519", cert, key, "0", "1", "X25519MLKEM768",
            ], text=True)
            self.assertEqual(output.splitlines()[1].split(",")[:3], ["tls_error", "", "-1"])
            issue("invalid.example")
            output = subprocess.check_output([
                ".build/tls", "X25519", cert, key, "0", "1",
            ], text=True)
            self.assertEqual(output.splitlines()[1].split(",")[:3], ["tls_error", "", "-1"])
