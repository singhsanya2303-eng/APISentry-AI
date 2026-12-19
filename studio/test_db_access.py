import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import configure
from hosted import validate


def workspace(dsn, name):
    return {"dsn": dsn, "keys": {hashlib.sha256(name.encode()).hexdigest(): "viewer"}}


class DatabaseSetup(unittest.TestCase):
    def test_ambiguous_targets(self):
        first = workspace("host=db dbname=traffic", "a")
        for connection in (
            "host=DB. port=05432 dbname=traffic",
            "host=other hostaddr=127.0.0.1 dbname=traffic",
            "host=other,db dbname=traffic",
            "host=other port=70000 dbname=traffic",
            "service=other host=db dbname=traffic",
        ):
            with self.subTest(connection=connection), self.assertRaises(ValueError):
                validate({"one": first, "two": workspace(connection, "b")})
        validate({"one": first, "two": workspace("host=db dbname=other", "b")})

    def test_setup_fails_without_writing_or_exposing_dsn(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "workspaces.json"
            path.write_text("{}")
            for sdk in (True, False):
                responses = ["first", "y", "y", "project", "y"] if sdk else ["first", "y", "n", "y"]
                with patch("configure.Path", return_value=path), patch(
                    "builtins.input", side_effect=responses
                ), patch("configure.getpass", return_value="synthetic-secret"), patch(
                    "db_access.inspect_access", side_effect=RuntimeError("synthetic-secret")
                ) as inspect, patch.object(os, "umask", create=True):
                    with self.assertRaises(SystemExit) as failure:
                        configure.main()
                    inspect.assert_called_once_with("synthetic-secret", sdk)
                    self.assertNotIn("synthetic-secret", str(failure.exception))
                    self.assertEqual(path.read_text(), "{}")
                    self.assertFalse(path.with_suffix(".new").exists())
