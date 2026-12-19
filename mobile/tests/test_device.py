from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import device_check as device


class Device(unittest.TestCase):
    def setUp(self):
        self.read = self.enterContext(patch.object(device, "read"))
        self.inspect = self.enterContext(patch.object(device, "inspect"))
        self.pin = "a"*64
        self.apk = dict(certificate=self.pin,sha256="c"*64,code=5)
        self.inspect.return_value = self.apk
        self.read.side_effect = ["35", "", "package:/data/app/~~foo/pkg==/base.apk", ""]

    def test_match_is_not_acceptance(self):
        report = device.check("file",self.pin)
        self.assertTrue(report["installed_match"])
        self.assertFalse(report["functional_acceptance"])

    def test_different_build(self):
        self.inspect.side_effect = [self.apk, dict(self.apk,code=4)]
        with self.assertRaises(ValueError):
            device.check("file",self.pin)

    def test_unsafe_or_split(self):
        for path in ("package:/tmp/file", "package:/data/app/../base.apk", "package:/data/app/b/base.apk\nextra"):
            self.read.side_effect = ["35","",path]
            with self.assertRaises(ValueError):
                device.check("file",self.pin)
            self.assertNotEqual(self.read.call_args.args[0],"pull")


if __name__ == "__main__":
    unittest.main()
