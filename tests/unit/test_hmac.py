"""HMAC test: RFC 4231 vectors + CLI verify + tamper detection."""

import os
import subprocess
import sys
import unittest

from cryptocore.mac import HMAC
from tests.vectors.rfc4231 import RFC_4231_VECTORS

class TestRFC4231(unittest.TestCase):
    def test_all_vectors(self):
        for v in RFC_4231_VECTORS:
            with self.subTest(name=v["name"]):
                key = bytes.fromhex(v["key"])
                data = bytes.fromhex(v["data"])
                self.assertEqual(HMAC.compute(key, data, "sha256"), v["expected"], f"Mismatch in {v['name']}")


def _run(args):
    return subprocess.run(
        [sys.executable, "-m", "cryptocore.cli_parser", "dgst", *args],
        capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": "src"},
    )


class TestHMACCli(unittest.TestCase):
    def test_generate_and_verify(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            msg = os.path.join(d, "m.txt")
            hf = os.path.join(d, "hmac.txt")
            with open(msg, "wb") as f:
                f.write(b"hello")
            r = _run(["--algorithm", "sha256", "--hmac",
                      "--key", "00" * 16, "--input", msg])
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(hf, "w") as f:
                f.write(r.stdout)
            r2 = _run(["--algorithm", "sha256", "--hmac",
                       "--key", "00" * 16, "--input", msg, "--verify", hf])
            self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_tampered_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            msg = os.path.join(d, "m.txt")
            hf = os.path.join(d, "hmac.txt")
            with open(msg, "wb") as f:
                f.write(b"original")
            r = _run(["--algorithm", "sha256", "--hmac",
                      "--key", "00" * 16, "--input", msg])
            with open(hf, "w") as f:
                f.write(r.stdout)
            with open(msg, "wb") as f:
                f.write(b"modified")
            r2 = _run(["--algorithm", "sha256", "--hmac",
                       "--key", "00" * 16, "--input", msg, "--verify", hf])
            self.assertNotEqual(r2.returncode, 0)

    def test_wrong_key(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            msg = os.path.join(d, "m.txt")
            hf = os.path.join(d, "hmac.txt")
            with open(msg, "wb") as f:
                f.write(b"data")
            r = _run(["--algorithm", "sha256", "--hmac",
                      "--key", "00" * 16, "--input", msg])
            with open(hf, "w") as f:
                f.write(r.stdout)
            r2 = _run(["--algorithm", "sha256", "--hmac",
                       "--key", "ff" * 16, "--input", msg, "--verify", hf])
            self.assertNotEqual(r2.returncode, 0)

    def test_hmac_requires_key(self):
        r = _run(["--algorithm", "sha256", "--hmac", "--input", "-"])
        self.assertNotEqual(r.returncode, 0)