import json, unittest
from pathlib import Path
from types import SimpleNamespace
import monitor as m
from quality import cases, evaluate, events, END
from studio_capture import record_access


class Quality(unittest.TestCase):
    def test_benchmark_matches_published_counts(self):
        artifact = Path(__file__).resolve().parents[1] / "docs" / "quality-17.json"
        self.assertEqual(evaluate(), json.loads(artifact.read_text()))
        self.assertEqual(sum(len(x) for _, x in cases()), 33)

    def test_policy_marker_bound_to_event(self):
        row = events()[0][:7]
        key = b"fixture"
        tag = m.signed_decision(key, "one", row, 2)
        self.assertEqual(m.verify_decision(key, "one", row, tag), 2)
        for k, uid, r, t in [
            (key, "one", row, "studio-allowed"),
            (key, "two", row, tag),
            (key, "one", row[:-1] + ("other",), tag),
            (b"other", "one", row, tag),
            (key, "one", row, tag.replace("sdk1.2", "sdk1.3")),
        ]:
            self.assertIsNone(m.verify_decision(k, uid, r, t))

    def test_missing_or_unverified_stays_distinct(self):
        rows = (
            events(3, distinct=True, policy=2)
            + events(3, distinct=True, policy=3)
            + events(2, distinct=True)
            + events(actor=None, policy=1)
        )
        s = m.analyze(rows, END, b"test")
        self.assertEqual(s["findings"], [])
        self.assertEqual(s["decisions"]["unverified"], 2)
        self.assertEqual(s["decisions"]["missingIdentity"], 1)
        self.assertEqual(sum(s["decisions"].values()), s["count"])

    def test_invalid_basis_and_changed_principal(self):
        request = SimpleNamespace(state=SimpleNamespace())
        for allowed, basis in [(False, "shared"), (True, "unknown")]:
            with self.assertRaises(ValueError):
                record_access(request, actor_id="a", allowed=allowed, basis=basis)
        record_access(request, actor_id="a", allowed=False)
        record_access(request, actor_id="a", allowed=True, basis="admin")
        self.assertFalse(request.state.apisentry_allowed)
        with self.assertRaises(ValueError):
            record_access(request, actor_id="b", allowed=True)
        self.assertIsNone(request.state.apisentry_principal)
