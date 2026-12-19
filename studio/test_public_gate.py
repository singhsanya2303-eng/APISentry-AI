import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from public_gate import check, template, beta_gate


class Public(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.apk, self.source, self.pilot = [self.folder/n for n in ("apk","src","pilot")]
        self.apk.write_bytes(b"fixture")
        self.source.write_bytes(b"fixture-source")
        self.review = template(self.apk, self.source)

    def decision(self):
        return check(self.apk,self.source,self.pilot,self.review,self.folder)

    def test_default(self):
        report = self.decision()
        self.assertEqual(report["decision"],"HOLD")
        self.assertIn("missing_or_invalid_pilot",report["blockers"])
        self.assertIn("store_declarations",report["blockers"])
        self.assertIsNone(report["next_percent_for_review"])

    def complete_fixture(self):
        self.pilot.write_text("{}")
        self.enterContext(patch("beta_gate.evaluate",return_value={"status":"24h"}))
        self.review.update(owner="owner",critical_issues=[])
        for name,item in self.review["evidence"].items():
            path = self.folder/item["reference"]
            path.write_text("test only "+name)
            item.update(passed=True,reviewer="other",sha256=beta_gate.digest(path))

    def test_stages(self):
        self.complete_fixture()
        self.assertEqual(self.decision()["next_percent_for_review"],1)
        self.assertFalse(self.decision()["deployment_authorized"])
        self.review.update(stage_percent=5)
        self.assertIn("stage_history",self.decision()["blockers"])
        item = dict(self.review["evidence"]["rollout_approval"],percent=1,hours=24,
                    users=3,critical=0,data_loss=0,isolation_errors=0)
        self.review.update(stage_percent=1,completed_stages=[item])
        self.assertEqual(self.decision()["next_percent_for_review"],5)
        for key,value in (("hours",23),("users",0),("critical",1),("isolation_errors",1),("data_loss",1)):
            with patch.dict(item,{key:value}):
                self.assertIn("stop_at_stage_1",self.decision()["blockers"])

    def test_binding_and_scope(self):
        self.complete_fixture()
        self.review.update(remote_collectors=True,background_push=True)
        self.source.write_bytes(b"changed")
        self.review["evidence"]["independent_security"]["reviewer"]=" OWNER "
        self.review["evidence"]["privacy_notice"]["reference"]="../outside.txt"
        (self.folder/"store_declarations.pdf").write_text("edited")
        result = self.decision()
        for key in ("independent_security","candidate_mismatch","store_declarations","privacy_notice",
                    "native_push_delivery","remote_capacity_review","remote_isolation_review"):
            self.assertIn(key,result["blockers"])
