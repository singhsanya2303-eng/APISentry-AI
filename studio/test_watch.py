import json
from pathlib import Path
import tempfile
import unittest
from pilot_watch import inspect, run
from test_pilot_report import sample


class Watch(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.log = Path(folder) / "day.jsonl"
        self.log.write_text(json.dumps(dict(sample(0), expected_errors=5)))

    def test_recent_does_not_prove_process_alive(self):
        end = sample(0)["end"]
        for age, state in [(0,"RECENT"), (-10,"CLOCK_ERROR"), (120,"STALE")]:
            self.assertEqual(inspect(self.log, end+age)["state"], state)

    def test_invalid_and_overwrite(self):
        with self.assertRaises(FileExistsError):
            run(self.log)
        self.log.write_text(self.log.read_text()+"\n"+self.log.read_text())
        self.assertEqual(inspect(self.log)["state"],"INVALID_OR_MISSING")
