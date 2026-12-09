import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pqlab.readiness import assess, inventory_report, normalize_host


class ReadinessTests(unittest.TestCase):
    def test_out_of_scope_does_not_connect(self):
        with patch("pqlab.readiness.probe") as probe:
            with self.assertRaisesRegex(ValueError, "explicit authorization required|Explicit authorization required"):
                assess("example.com", 443, "example.com:8443")
            probe.assert_not_called()
        self.assertEqual(normalize_host("::1"), ("::1", True, True))

    def test_inventory_redaction_and_prioritization(self):
        report = inventory_report([
            {"use": "key_establishment", "family": "classical", "retention": "long",
             "hostname": "confidential.invalid"},
            {"use": "signature", "family": "classical", "retention": "long"},
        ])
        self.assertEqual(report["findings"][0]["priority"], "high")
        self.assertFalse(report["findings"][1]["potential_harvest_now_decrypt_later"])
        self.assertNotIn("confidential", str(report))

    def test_local_certificate_and_groups(self):
        with tempfile.TemporaryDirectory() as root:
            cert, key = Path(root)/"cert.pem", Path(root)/"key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                           capture_output=True, check=True)
            with subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:0",
                                   "-cert", cert, "-key", key, "-tls1_3",
                                   "-groups", "X25519MLKEM768:X25519", "-www"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
                try:
                    output = b""
                    port = None
                    for _ in range(5):
                        if not select.select([server.stdout], [], [], 2)[0]:
                            break
                        output += os.read(server.stdout.fileno(), 4096)
                        port = re.search(rb"ACCEPT .*:(\d+)", output)
                        if port:
                            break
                    self.assertIsNotNone(port, output)
                    report = assess("localhost", int(port[1]), cafile=cert)
                    self.assertEqual(report["compatibility_observed"],
                                     {"conventional_tls13": True, "hybrid_tls13": True})
                    self.assertEqual(report["tests"]["X25519"]["protocol"], "TLSv1.3")
                    self.assertEqual(report["tests"]["X25519"]["leaf_certificate"]["public_key_algorithm"],
                                     "id-ecPublicKey")
                    rejected = assess("127.0.0.1", int(port[1]), cafile=cert)
                    self.assertEqual(rejected["tests"]["default"]["status"], "certificate_validation_failed")
                finally:
                    server.terminate()
                    server.communicate(timeout=5)
