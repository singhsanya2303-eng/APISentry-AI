"""Synthetic records test the validator only. They are never pilot evidence."""

import unittest
from pilot_report import evaluate


def sample(i):
    return dict(
        started=100000,
        sample=i,
        elapsed=60 * i + 1,
        gap=60 if i else 1,
        end=100001 + 60 * i,
        utc_epoch=100001 + 60 * i,
        app_total=100 + i,
        count=100 if not i else 15,
        expected=100 if not i else 15,
        errors=5 if not i else 0,
        flags=int(not i),
        lost=0,
    )


class PilotValidation(unittest.TestCase):
    def test_partial(self):
        self.assertEqual(evaluate([sample(0)])["status"], "incomplete")

    def test_no_false_day(self):
        with self.assertRaises(ValueError):
            evaluate(
                [sample(0), dict(mode="24h", samples=1, restored=True, restore_ms=1)]
            )

    def test_gap_loss_mismatch(self):
        for change in [
            dict(gap=120),
            dict(lost=1),
            dict(count=0),
            dict(sample=2),
            dict(started=1),
        ]:
            with self.assertRaises(ValueError):
                evaluate([sample(0), dict(sample(1), **change)])

    def test_validator_requires_restore(self):
        rows = [sample(i) for i in range(1441)]
        self.assertEqual(evaluate(rows)["status"], "incomplete")
        end = dict(mode="24h", samples=1441, restored=True, restore_ms=1)
        self.assertEqual(evaluate(rows + [end])["status"], "24h")
        with self.assertRaises(ValueError):
            evaluate(rows + [dict(end, restored=False)])


class EvidenceIntegrity(unittest.TestCase):
    def test_invalid_restore(self):
        for ms in (float("inf"), True, -1, None):
            with self.subTest(ms=ms), self.assertRaises(ValueError):
                evaluate([sample(0), dict(mode="short", samples=1,
                                          restored=True, restore_ms=ms)])

    def test_impossible_window(self):
        for n in (1.5, 102):
            with self.assertRaises(ValueError):
                evaluate([sample(0), dict(sample(1), expected=n, count=n)])

    def test_repeated_clock(self):
        with self.assertRaises(ValueError):
            evaluate([sample(0), dict(sample(1), end=100001, utc_epoch=100001,
                                      elapsed=2, gap=1)])

class ReleaseEvidence(unittest.TestCase):
    def test_span_from_first_sample(self):
        rows = [sample(i) for i in range(1441)]
        rows[-1].update(elapsed=86400, gap=59, end=186400, utc_epoch=186400)
        with self.assertRaises(ValueError):
            evaluate(rows + [dict(mode="24h", samples=1441, restored=True, restore_ms=1)])

    def test_binding_and_errors(self):
        from pilot_report import pilot_digest
        row = dict(sample(0), expected_errors=5)
        summary = dict(mode="short", samples=1, restored=True, restore_ms=1,
                       source_sha256=pilot_digest())
        self.assertEqual(evaluate([row, summary], True)["status"], "short")
        for invalid in ([row, dict(summary, source_sha256="other")],
                        [dict(row, expected_errors=4), summary]):
            with self.assertRaises(ValueError):
                evaluate(invalid, True)
