import csv, json, tempfile, unittest
from pathlib import Path
from evidence import score, suite, sheet, read_labels, scenario_id


class Evidence(unittest.TestCase):
    def test_published_report(self):
        report = score()
        self.assertEqual(report, json.loads((Path(__file__).resolve().parents[1]/"docs/evidence18.json").read_text()))
        self.assertEqual(len({scenario_id(r,t) for r,t,_,_ in suite()}), report["cases"])
        self.assertEqual(report["cases"], 48)
        for row in report["rules"].values():
            self.assertEqual(row["FP"],len(row["false_alarms"]))
            self.assertEqual(row["FN"],len(row["misses"]))

    def test_label_reimport(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"review.csv"
            sheet(path)
            with self.assertRaises(ValueError):
                read_labels(path)
            with path.open() as stream:
                rows=list(csv.reader(stream))
            for row in rows[1:]:
                row[-1]="0"
            for invalid in [rows[:-1],rows+[rows[-1]],rows[:1]+[["bad","test","case","1"]]+rows[2:]]:
                with path.open("w",newline="") as stream:
                    csv.writer(stream).writerows(invalid)
                with self.assertRaises(ValueError):
                    read_labels(path)
            with path.open("w",newline="") as stream:
                csv.writer(stream).writerows(rows)
            self.assertTrue(all(r["recall"] is None for r in score(read_labels(path))["rules"].values()))
