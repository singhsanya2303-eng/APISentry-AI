import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from launcher import reserve, inspect_config


class LauncherTests(unittest.TestCase):
    def test_busy(self):
        with reserve() as a, reserve() as b:
            self.assertNotEqual(a.getsockname(), b.getsockname())
            self.assertEqual(b.getsockname()[0], "127.0.0.1")

    def test_first_run(self):
        with TemporaryDirectory() as folder:
            f = Path(folder) / "missing"
            self.assertEqual(inspect_config(f)[0], "NEW")
            self.assertFalse(f.exists())

    def test_redaction(self):
        with TemporaryDirectory() as folder:
            f = Path(folder) / "bad"
            for raw in [
                "private-example",
                json.dumps({"example": {"dsn": "private-example"}}),
            ]:
                f.write_text(raw)
                status, message = inspect_config(f)
                self.assertEqual(status, "FAIL")
                self.assertNotIn("private-example", message)
                self.assertEqual(raw, f.read_text())

    def test_valid(self):
        with TemporaryDirectory() as folder:
            f = Path(folder) / "sim"
            f.write_text(
                json.dumps({"team": {"simulation": True, "keys": {"a" * 64: "viewer"}}})
            )
            self.assertEqual(inspect_config(f)[0], "OK")
