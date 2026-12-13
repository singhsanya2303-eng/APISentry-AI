from unittest import TestCase
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
import json, hashlib
from manage import rotate, verify_source, save


class Manager(TestCase):
    def setUp(self):
        self.w = {
            "simulation": True,
            "keys": {"a" * 64: "analyst", "b" * 64: "viewer", "c" * 64: "analyst"},
        }
        self.cfg = {"team": self.w}

    def test_rotate(self):
        token = rotate(self.w, "analyst")
        self.assertEqual(
            self.w["keys"],
            {"b" * 64: "viewer", hashlib.sha256(token.encode()).hexdigest(): "analyst"},
        )
        self.assertNotIn(token, json.dumps(self.cfg))
        with self.assertRaises(ValueError):
            rotate(self.w, "root")

    def test_save(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "cfg"
            p.write_bytes(b"old")
            with self.assertRaises(ValueError):
                save(p, b"old", {})
            self.assertEqual(p.read_bytes(), b"old")
            with self.assertRaises(ValueError):
                save(p, b"other", self.cfg)
            self.assertEqual(p.read_bytes(), b"old")
            save(p, b"old", self.cfg)
            self.assertEqual(json.loads(p.read_bytes()), self.cfg)
            self.assertEqual(list(Path(d).iterdir()), [p])

    @patch("manage.postgres")
    def test_probe(self, db):
        self.assertIn("Simulation", verify_source(self.w))
        db.assert_not_called()
        db.return_value = []
        self.assertIn("No traffic", verify_source({"dsn": "example"}))
        db.return_value = [("private-marker",)]
        self.assertNotIn("private-marker", verify_source({"dsn": "example"}))
