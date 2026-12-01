import unittest
from experiments.jnsm.analyze_evidence import percentile, describe, grid, truth


class AnalysisTests(unittest.TestCase):
    def test_quantile_interpolation(self):
        self.assertEqual(percentile([1, 2, 3, 4], .5), 2.5)
        self.assertEqual(percentile([1, 2, 3, 4], .25), 1.75)

    def test_bootstrap_seed(self):
        a = describe([1, 2, 3, 4], 20)
        self.assertEqual(a, describe([1, 2, 3, 4], 20))
        self.assertEqual(a["n"], 4)

    def test_grid_rejects_duplicate_and_missing(self):
        with self.assertRaises(ValueError):
            grid([{"x":"1"},{"x":"1"}], ("x",), [("1",)])
        with self.assertRaises(ValueError):
            grid([{"x":"1"}], ("x",), [("1",),("2",)])

    def test_invalid_boolean_and_nonfinite(self):
        with self.assertRaises(ValueError):
            truth("yes")
        with self.assertRaises(ValueError):
            describe([float("nan")], 1)
