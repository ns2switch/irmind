import unittest

from qualify_seal_memory import METRICS, SIZES, score


def readings(increase, series="default"):
    return [
        {"sources": size, "pair": pair, "binary": binary, "series": series,
         "RssAnon": 10_000 + (increase if binary == "B" and size == 80_000 else 0),
         "VmRSS": 20_000}
        for size in SIZES
        for pair in range(1, 9)
        for binary in ("AB" if pair % 2 else "BA")
    ]


class SealMemoryTest(unittest.TestCase):
    def test_exact_limit_passes_and_one_kib_above_fails(self):
        outcome = score(readings(300), "default")
        self.assertTrue(outcome["passes"])
        result = outcome["sizes"][80_000]["RssAnon"]
        self.assertEqual(result["bootstrap_95_percentile_KiB"], [300, 300])
        self.assertEqual(result["exact_sign_permutation_p"], 186 / 256)
        self.assertFalse(score(readings(301), "default")["passes"])

    def test_upper_endpoint_can_fail_when_median_passes(self):
        rows = readings(0)
        for row in rows:
            if row["sources"] == 80_000 and row["binary"] == "B" and row["pair"] <= 3:
                row["VmRSS"] += 1_000
        outcome = score(rows, "default")
        self.assertFalse(outcome["passes"])
        self.assertEqual(outcome["sizes"][80_000]["VmRSS"]["paired_median_KiB"], 0)

    def test_rejects_reordered_and_incomplete_series(self):
        rows = readings(0)
        with self.assertRaisesRegex(ValueError, "complete pairs"):
            score(rows[:-1], "default")
        rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaisesRegex(ValueError, "alternating"):
            score(rows, "default")

    def test_allocator_diagnostic_has_no_release_verdict(self):
        result = score(readings(301, "fixed-allocator"), "fixed-allocator")
        self.assertIsNone(result["passes"])
        self.assertEqual(set(result["sizes"][20_000]), set(METRICS))


if __name__ == "__main__":
    unittest.main()
