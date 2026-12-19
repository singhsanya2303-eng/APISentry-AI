import json, tempfile, unittest
from pathlib import Path
from beta_gate import assess, digest, REQUIRED
from pilot_report import pilot_digest
from test_pilot_report import sample


class Decision(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a,self.b,self.log = [Path(tmp.name)/n for n in ("a","b","log")]
        self.a.write_bytes(b"apk")
        self.b.write_bytes(b"src")
        self.review = dict(hashes={"apk":digest(self.a),"source":digest(self.b)},
                           critical_issues=[],background_push=False,
                           evidence={k:dict(passed=True,reference="test") for k in REQUIRED})

    def decision(self):
        return assess(self.a,self.b,self.log,self.review)

    def test_missing_log_and_unreviewed_evidence(self):
        self.review["evidence"] = {}
        self.review.pop("critical_issues")
        self.review["background_push"]=True
        self.a.write_bytes(b"changed")
        result=self.decision()
        self.assertEqual(result["decision"],"HOLD")
        for key in ("candidate_mismatch","missing_or_invalid_pilot","owner_signoff",
                    "critical_issues_unresolved_or_unknown","native_push_delivery"):
            self.assertIn(key,result["blockers"])

    def test_short_cannot_pass(self):
        self.log.write_text(json.dumps(dict(sample(0),expected_errors=5))+"\n"+
            json.dumps(dict(mode="short",samples=1,restored=True,restore_ms=1,
                            source_sha256=pilot_digest())))
        self.assertEqual(self.decision()["blockers"],["full_pilot_required"])

    def test_fixture_only_never_authorizes_release(self):
        # Simulated data exists only in this temporary unit test.
        rows=[dict(sample(i),expected_errors=sample(i)["errors"]) for i in range(1441)]
        rows.append(dict(mode="24h",samples=1441,restored=True,restore_ms=1,source_sha256=pilot_digest()))
        self.log.write_text("\n".join(map(json.dumps,rows)))
        self.assertEqual(self.decision()["decision"],"READY_FOR_HUMAN_REVIEW")
        self.assertFalse(self.decision()["deployment_authorized"])
        self.review["evidence"]["device_update"]["reference"]=" "
        self.assertEqual(self.decision()["decision"],"HOLD")
