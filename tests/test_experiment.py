import csv
from pathlib import Path
import tempfile
import unittest

from pqlab.analyze import analyze, summarize
from pqlab.benchmark import GROUPS, run_experiment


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
