"""
Tệp: tests/test_tv4.py
Tác giả: Lê Văn Mạnh - 3120224094 (@let351862-max) - TV4, Nhóm 06 (ĐT08)
MSSV: 3120224094
Lớp: 24CNTT1
Nhóm: 06 - Thành viên 4 (TV4)
Đề tài: ĐT08
Mô tả: Kiểm thử riêng của TV4 trên dữ liệu học tập.
"""
import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from src import benchmark
from src.attacks.factoring import demo_fermat_close_primes, pollards_p_minus_1


class TestTV4(unittest.TestCase):
    def test_small_factor(self):
        d = pollards_p_minus_1(299)
        self.assertIn(d, (13, 23))
        self.assertEqual(299 % d, 0)

    def test_prime(self):
        self.assertIsNone(pollards_p_minus_1(101, 20))

    def test_even(self):
        self.assertEqual(pollards_p_minus_1(22), 2)

    def test_limits(self):
        for n, bound in [(1, 5), (99, 1), (2**128, 10)]:
            with self.assertRaises(ValueError):
                pollards_p_minus_1(n, bound)
        with self.assertRaises(ValueError):
            demo_fermat_close_primes(63)

    def test_fermat(self):
        data = demo_fermat_close_primes()
        self.assertTrue(data["success"])
        self.assertEqual(data["n"].bit_length(), 64)
        self.assertEqual(data["p"] * data["q"], data["n"])
        self.assertLess(data["p"], data["q"])

    def test_skipped(self):
        with patch.object(benchmark, "factor_modulus", return_value=SimpleNamespace(success=False)):
            rows = benchmark.run_factoring_benchmark([32, 40, 48], 1, verbose=False)
        self.assertEqual(rows[-1].status, "SKIPPED")
        self.assertEqual(rows[-1].trials, 0)

    def test_paired_samples_and_csv(self):
        outcomes = [("OK", .1), ("TIMEOUT", None), ("TIMEOUT", None), ("TIMEOUT", None)]
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(benchmark, "HAS_SYMPY", True),
            patch.object(benchmark, "_plot_tv4"),
            patch.object(benchmark, "_tv4_trial", side_effect=outcomes) as trial,
        ):
            rows = benchmark.compare_tv4([32], 2, 5, Path(tmp))
            calls = trial.call_args_list
            for i in (0, 2):
                self.assertEqual(calls[i].args[0], calls[i+1].args[0])
            self.assertEqual([r.status for r in rows], ["PARTIAL", "TIMEOUT"])
            self.assertEqual(rows[0].avg_seconds, .1)
            with (Path(tmp)/"benchmark_results.csv").open() as f:
                self.assertEqual(list(csv.DictReader(f))[1]["avg_seconds"], "")


if __name__ == "__main__":
    unittest.main()
